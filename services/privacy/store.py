"""The privacy index: SQLite, one transaction per block.

Every block is applied whole or not at all, together with the height it
brings the index to, so a crash at any point resumes cleanly at the next
block and applying a block twice is a no-op. Blocks must arrive in order.

Applying checks what the chain guarantees, and refuses the block (halting
the indexer) when it does not hold, rather than serving a tree that cannot
match the chain's roots:

- note positions are exactly the next ones, in order;
- an identity leaf event either appends at the next index or zeroes one
  already written;
- a nullifier is never seen twice;
- a root event's tree_size equals the indexed size at that block.

The stake note tree (x/shieldedstaking) is held the same way, in its own
tables: stake note positions in sequence, stake root sizes equal to the
indexed stake tree. Stake nullifiers carry their leaf index in the stake
nullifier tree, which must be exactly the next one (1, 2, 3, ...), each
nullifier once; a proposal snapshot is recorded once and never names a tree
size past what is indexed.

The slash debt tree's rows (shieldedstaking_debt_row) are kept as rows
(debt_rows, the latest retained of each) and as writes (debt_writes, each
with the root the chain emitted after it): a new move key must take exactly
the next leaf (1, 2, ...), a known one its own leaf, and a row's retained
never rises.

Groundworks votes are not indexed: wallets read them from the chain whole
(Query/GroundworksVotes).

The handle directory is not built from events: it is a snapshot of the
chain's Handles query at one height (services/privacy/handles), replaced
whole by replace_handles. A block with a handle event records its height
(meta handles_changed_height) so the indexer knows the snapshot is behind,
and the first such height since the snapshot (handles_pending_height) so
/privacy can say how long it has been behind.

Readers (the API) use their own connections; WAL keeps them from blocking the
writer.
"""
import sqlite3
import threading
from contextlib import contextmanager

from .events import ZERO32, BlockDelta
from .schema import SCHEMA, schema_columns

_COLUMNS = schema_columns()


class Inconsistent(Exception):
    """A block contradicts what is indexed. The index stops rather than diverge."""


def connect(path: str, *, readonly: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    # An index written for an earlier format cannot be served or extended:
    # refused, to be wiped.
    for table, want in _COLUMNS.items():
        have = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
        if have and have != want:
            conn.close()
            raise RuntimeError(f"{path}: table {table} is from an earlier index format; "
                               f"wipe INDEX_DB and index again")
    # An index built before a table existed is missing that table's
    # history (the positions of blocks it applied without reading them).
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if "meta" in tables and conn.execute("SELECT 1 FROM meta WHERE key = 'last_height'").fetchone():
        missing = sorted(set(_COLUMNS) - tables)
        if missing:
            conn.close()
            raise RuntimeError(f"{path}: no {', '.join(missing)} table (an earlier index format); "
                               f"wipe INDEX_DB and index again")
    # Readers create the schema too, so an API started before the indexer
    # serves empty streams rather than errors.
    conn.executescript(SCHEMA)
    if readonly:
        conn.execute("PRAGMA query_only=1")
    return conn


def stake_nf_size(c: sqlite3.Connection) -> int:
    """The stake nullifier tree's leaf count as the chain reports it: the
    values plus the sentinel, 0 before the first insert."""
    (n,) = c.execute("SELECT COALESCE(MAX(idx) + 1, 0) FROM stake_nullifiers").fetchone()
    return n


def stake_counts(c: sqlite3.Connection) -> tuple[int, int]:
    """(stake notes, stake nullifiers) indexed."""
    (n,) = c.execute("SELECT COALESCE(MAX(position) + 1, 0) FROM stake_notes").fetchone()
    (f,) = c.execute("SELECT COUNT(*) FROM stake_nullifiers").fetchone()
    return n, f


def debt_size(c: sqlite3.Connection) -> int:
    """The slash debt tree's leaf count as the chain reports it: the rows plus
    the sentinel, 0 before the first row."""
    (n,) = c.execute("SELECT COALESCE(MAX(idx) + 1, 0) FROM debt_rows").fetchone()
    return n


def debt_root(c: sqlite3.Connection) -> tuple[bytes, int] | None:
    """(root, height) the chain emitted with the last debt row write, None before the first."""
    row = c.execute("SELECT root, height FROM debt_writes ORDER BY seq DESC LIMIT 1").fetchone()
    return (row[0], row[1]) if row else None


def counts(c: sqlite3.Connection) -> tuple[int, int, int]:
    """(notes, identity leaves, nullifiers) indexed."""
    (n,) = c.execute("SELECT COALESCE(MAX(position) + 1, 0) FROM notes").fetchone()
    (i,) = c.execute("SELECT COALESCE(MAX(idx) + 1, 0) FROM identity_leaves").fetchone()
    (f,) = c.execute("SELECT COUNT(*) FROM nullifiers").fetchone()
    return n, i, f


class Store:
    def __init__(self, path: str):
        self.path = path
        self.conn = connect(path)
        self._lock = threading.Lock()
        # Keep only the blocks rows apply() would have kept (see SCHEMA).
        self.conn.execute("DELETE FROM blocks WHERE height < (SELECT MAX(height) FROM blocks)"
                          " AND height NOT IN (SELECT height FROM identity_leaves)")

    def close(self) -> None:
        self.conn.close()

    # --- meta -------------------------------------------------------------

    def meta(self, key: str) -> str | None:
        with self._lock:
            row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
            return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, str(value)))

    def last_height(self) -> int:
        v = self.meta("last_height")
        return int(v) if v is not None else 0

    def block_hash(self, height: int) -> str | None:
        with self._lock:
            row = self.conn.execute("SELECT hash FROM blocks WHERE height = ?", (height,)).fetchone()
            return row[0] if row else None

    def counts(self) -> tuple[int, int, int]:
        with self._lock:
            return counts(self.conn)

    def stake_counts(self) -> tuple[int, int]:
        with self._lock:
            return stake_counts(self.conn)

    def stake_nf_size(self) -> int:
        with self._lock:
            return stake_nf_size(self.conn)

    def debt_size(self) -> int:
        with self._lock:
            return debt_size(self.conn)

    def debt_root(self) -> tuple[bytes, int] | None:
        with self._lock:
            return debt_root(self.conn)

    # --- writing ----------------------------------------------------------

    @contextmanager
    def _tx(self):
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            else:
                self.conn.execute("COMMIT")

    @staticmethod
    def _apply_block_header(c: sqlite3.Connection, d: BlockDelta, last: int) -> None:
        c.execute("INSERT INTO blocks (height, hash, time) VALUES (?, ?, ?)", (d.height, d.hash, d.time))
        if last:
            # The block before is no longer the last; keep it only if
            # the identity stream joins against it.
            c.execute("DELETE FROM blocks WHERE height = ? AND NOT EXISTS"
                      " (SELECT 1 FROM identity_leaves WHERE height = ?)", (last, last))

    @staticmethod
    def _apply_pool(c: sqlite3.Connection, d: BlockDelta, last: int) -> None:
        (notes,) = c.execute("SELECT COALESCE(MAX(position) + 1, 0) FROM notes").fetchone()
        for n in d.notes:
            if n.position != notes:
                raise Inconsistent(
                    f"block {d.height}: note at position {n.position}, expected {notes}"
                    + (" (history before the start height is missing)" if not last and notes == 0 else "")
                )
            c.execute("INSERT INTO notes (position, cm, ciphertext, height, amount, owner_pk, rho, rcm, cv, out_ciphertext)"
                      " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      (n.position, n.cm, n.ciphertext, d.height, n.amount, n.owner_pk, n.rho, n.rcm, n.cv, n.out_ciphertext))
            notes += 1

        for nf in d.nullifiers:
            try:
                c.execute("INSERT INTO nullifiers (nf, height) VALUES (?, ?)", (nf, d.height))
            except sqlite3.IntegrityError as exc:
                raise Inconsistent(f"block {d.height}: nullifier {nf.hex()} spent twice") from exc

        if d.note_root is not None:
            if d.note_root.tree_size != notes:
                raise Inconsistent(f"block {d.height}: note root at size {d.note_root.tree_size}, indexed {notes}")
            c.execute("INSERT INTO note_roots (height, root, tree_size, time) VALUES (?, ?, ?, ?)",
                      (d.height, d.note_root.root, d.note_root.tree_size, d.time))

    @staticmethod
    def _apply_identity(c: sqlite3.Connection, d: BlockDelta, last: int) -> None:
        (ids,) = c.execute("SELECT COALESCE(MAX(idx) + 1, 0) FROM identity_leaves").fetchone()
        for w in d.identity:
            zero = w.leaf == ZERO32
            if w.index == ids:
                c.execute("INSERT INTO identity_leaves (idx, leaf, height, zeroed_height) VALUES (?, ?, ?, ?)",
                          (w.index, w.leaf, d.height, d.height if zero else None))
                ids += 1
                zeroing = False
            elif w.index < ids and zero:
                c.execute("UPDATE identity_leaves SET zeroed_height = COALESCE(zeroed_height, ?) WHERE idx = ?",
                          (d.height, w.index))
                zeroing = True
            elif w.index < ids:
                raise Inconsistent(f"block {d.height}: identity leaf {w.index} rewritten with a non-zero value")
            else:
                raise Inconsistent(
                    f"block {d.height}: identity leaf at index {w.index}, expected {ids}"
                    + (" (history before the start height is missing)" if not last and ids == 0 else "")
                )
            c.execute("INSERT INTO identity_writes (idx, leaf, height, zeroed) VALUES (?, ?, ?, ?)",
                      (w.index, w.leaf, d.height, 1 if zeroing else 0))

        if d.identity_root is not None:
            if d.identity_root.tree_size != ids:
                raise Inconsistent(f"block {d.height}: identity root at size {d.identity_root.tree_size}, indexed {ids}")
            c.execute("INSERT INTO identity_roots (height, root, tree_size, time) VALUES (?, ?, ?, ?)",
                      (d.height, d.identity_root.root, d.identity_root.tree_size, d.time))

    @staticmethod
    def _apply_stake(c: sqlite3.Connection, d: BlockDelta, last: int) -> None:
        (stakes,) = c.execute("SELECT COALESCE(MAX(position) + 1, 0) FROM stake_notes").fetchone()
        for n in d.stake_notes:
            if n.position != stakes:
                raise Inconsistent(
                    f"block {d.height}: stake note at position {n.position}, expected {stakes}"
                    + (" (history before the start height is missing)" if not last and stakes == 0 else "")
                )
            c.execute("INSERT INTO stake_notes (position, cm, height, ciphertext) VALUES (?, ?, ?, ?)",
                      (n.position, n.cm, d.height, n.ciphertext))
            stakes += 1

        # Leaf indexes exactly in sequence from 1 (leaf 0 is the sentinel).
        (nf_next,) = c.execute("SELECT COALESCE(MAX(idx) + 1, 1) FROM stake_nullifiers").fetchone()
        for n in d.stake_nullifiers:
            if n.index != nf_next:
                raise Inconsistent(
                    f"block {d.height}: stake nullifier {n.nf.hex()} at leaf {n.index}, expected {nf_next}"
                    + (" (history before the start height is missing)" if not last and nf_next == 1 else "")
                )
            try:
                c.execute("INSERT INTO stake_nullifiers (idx, nf, height) VALUES (?, ?, ?)", (n.index, n.nf, d.height))
            except sqlite3.IntegrityError as exc:
                raise Inconsistent(f"block {d.height}: stake nullifier {n.nf.hex()} spent twice") from exc
            nf_next += 1

        for sn in d.snapshots:
            if sn.nf_size > nf_next or sn.nf_size == 1:
                raise Inconsistent(f"block {d.height}: proposal {sn.proposal_id} snapshot at nullifier tree size "
                                   f"{sn.nf_size}, indexed {nf_next if nf_next > 1 else 0}")
            if sn.tree_size > stakes:
                raise Inconsistent(f"block {d.height}: proposal {sn.proposal_id} snapshot at stake tree size "
                                   f"{sn.tree_size}, indexed {stakes}")
            try:
                c.execute("INSERT INTO stake_snapshots (proposal_id, height, root, tree_size, nf_root, nf_size)"
                          " VALUES (?, ?, ?, ?, ?, ?)",
                          (sn.proposal_id, d.height, sn.root, sn.tree_size, sn.nf_root, sn.nf_size))
            except sqlite3.IntegrityError as exc:
                raise Inconsistent(f"block {d.height}: proposal {sn.proposal_id} snapshotted twice") from exc

        if d.stake_root is not None:
            if d.stake_root.tree_size != stakes:
                raise Inconsistent(f"block {d.height}: stake root at size {d.stake_root.tree_size}, indexed {stakes}")
            c.execute("INSERT INTO stake_roots (height, root, tree_size, time) VALUES (?, ?, ?, ?)",
                      (d.height, d.stake_root.root, d.stake_root.tree_size, d.time))

    @staticmethod
    def _apply_debt_rows(c: sqlite3.Connection, d: BlockDelta, last: int) -> None:
        # Debt rows: a new key at exactly the next leaf (1, 2, ...), a known key
        # at its own leaf with a retained that has not risen (zk/debt Set).
        (debt_next,) = c.execute("SELECT COALESCE(MAX(idx) + 1, 1) FROM debt_rows").fetchone()
        for r in d.debt_rows:
            row = c.execute("SELECT idx, retained FROM debt_rows WHERE key = ?", (r.key,)).fetchone()
            if row is None:
                if r.index != debt_next:
                    raise Inconsistent(
                        f"block {d.height}: debt row {r.key.hex()} at leaf {r.index}, expected {debt_next}"
                        + (" (history before the start height is missing)" if not last and debt_next == 1 else ""))
                c.execute("INSERT INTO debt_rows (idx, key, retained, height, updated_height) VALUES (?, ?, ?, ?, ?)",
                          (r.index, r.key, r.retained, d.height, d.height))
                debt_next += 1
            else:
                if r.index != row[0]:
                    raise Inconsistent(f"block {d.height}: debt row {r.key.hex()} rewritten at leaf {r.index}, "
                                       f"indexed at {row[0]}")
                if r.retained > row[1]:
                    raise Inconsistent(f"block {d.height}: debt row {r.key.hex()} rose from {row[1]} to {r.retained}")
                c.execute("UPDATE debt_rows SET retained = ?, updated_height = ? WHERE idx = ?",
                          (r.retained, d.height, r.index))
            c.execute("INSERT INTO debt_writes (idx, key, retained, height, root) VALUES (?, ?, ?, ?, ?)",
                      (r.index, r.key, r.retained, d.height, r.root))

    @staticmethod
    def _apply_rates_and_meta(c: sqlite3.Connection, d: BlockDelta, last: int) -> None:
        row = c.execute("SELECT value FROM meta WHERE key = 'sweep_epoch'").fetchone()
        sweep = d.epoch_ended if d.epoch_ended is not None else (int(row[0]) if row else None)
        for r in d.rates:
            c.execute(
                "INSERT OR REPLACE INTO rates (height, validator, epoch, rate, supply, rewards, delegated, undelegated)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (d.height, r.validator, r.epoch if r.epoch is not None else sweep,
                 r.rate, r.supply, r.rewards, r.delegated, r.undelegated),
            )
        if d.epoch_ended is not None:
            c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('sweep_epoch', ?)", (str(d.epoch_ended),))

        if d.handles_changed:
            c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('handles_changed_height', ?)", (str(d.height),))
            # The first handle event the snapshot has not caught up with:
            # staleness is measured from it (audit-6 L2).
            c.execute("INSERT OR IGNORE INTO meta (key, value) VALUES ('handles_pending_height', ?)",
                      (str(d.height),))

        if not last:
            c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('start_height', ?)", (str(d.height),))
        c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('last_height', ?)", (str(d.height),))
        c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('last_time', ?)", (str(d.time),))

    def apply(self, d: BlockDelta) -> bool:
        """Applies one block atomically. False (and nothing written) if already applied."""
        with self._tx() as c:
            last = int((c.execute("SELECT value FROM meta WHERE key = 'last_height'").fetchone() or [0])[0])
            if last and d.height <= last:
                return False
            if last and d.height != last + 1:
                raise Inconsistent(f"block {d.height} after {last}: blocks must be applied in order")
            self._apply_block_header(c, d, last)
            self._apply_pool(c, d, last)
            self._apply_identity(c, d, last)
            self._apply_stake(c, d, last)
            self._apply_debt_rows(c, d, last)
            self._apply_rates_and_meta(c, d, last)
        return True

    def handles_due(self, max_age: int) -> bool:
        """Whether the handle snapshot is behind the indexed chain: never taken,
        older than a handle event, past a status change by time, or older
        than max_age seconds of block time."""
        with self._lock:
            def _m(k: str) -> str | None:
                row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (k,)).fetchone()
                return row[0] if row else None
            h, last_s = _m("handles_height"), _m("last_height")
            last = int(last_s) if last_s is not None else 0
            if not last:
                return False
            if h is None:
                return True
            if int(h) >= last:
                return False
            if int(_m("handles_changed_height") or 0) > int(h):
                return True
            now = int(_m("last_time") or 0)
            nxt = _m("handles_next_change")
            if nxt is not None and now >= int(nxt):
                return True
            return now - int(_m("handles_time") or 0) >= max_age

    def replace_handles(self, height: int, time: int, entries, next_change: int | None) -> None:
        """Replaces the handle directory with entries (in handle order), the chain's at height."""
        self.stage_handles(0, entries, fresh=True)
        self.commit_handles(height, time, next_change)

    def stage_handles(self, offset: int, entries, *, fresh: bool = False) -> None:
        """Adds one page of a directory being read at places offset.. (fresh: the first page)."""
        with self._tx() as c:
            if fresh:
                c.execute("DELETE FROM handles_staging")
            c.executemany("INSERT INTO handles_staging (idx, handle, address, status, expires_at, renewal_until, owner)"
                          " VALUES (?, ?, ?, ?, ?, ?, ?)",
                          [(offset + i, e.handle, e.address, e.status, e.expires_at, e.renewal_until, e.owner)
                           for i, e in enumerate(entries)])

    def commit_handles(self, height: int, time: int, next_change: int | None) -> None:
        """Makes the staged directory the served one, whole, in one transaction."""
        with self._tx() as c:
            c.execute("DELETE FROM handles")
            c.execute("INSERT INTO handles SELECT * FROM handles_staging")
            (size,) = c.execute("SELECT COUNT(*) FROM handles_staging").fetchone()
            c.execute("DELETE FROM handles_staging")
            for k, v in (("handles_height", height), ("handles_time", time), ("handles_size", size)):
                c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (k, str(v)))
            row = c.execute("SELECT value FROM meta WHERE key = 'handles_changed_height'").fetchone()
            if row and int(row[0]) > height:
                c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('handles_pending_height', ?)",
                          (str(height + 1),))
            else:
                c.execute("DELETE FROM meta WHERE key = 'handles_pending_height'")
            if next_change is None:
                c.execute("DELETE FROM meta WHERE key = 'handles_next_change'")
            else:
                c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('handles_next_change', ?)",
                          (str(next_change),))

    def discard_staged_handles(self) -> None:
        with self._tx() as c:
            c.execute("DELETE FROM handles_staging")


def handles_stale(c: sqlite3.Connection, stale_blocks: int) -> bool:
    """Whether the served handle directory is known to be behind (audit-5 L5):
    the first handle event no snapshot has caught up with is at least
    stale_blocks old. A payer resolving a handle from it may pay an address
    the handle no longer names.

    Measured from the first pending event, not the latest (audit-6 L2), so a
    handle event every block cannot keep the flag down while refreshes fail.
    Without handles_pending_height it falls back to the latest event."""
    def meta(key):
        row = c.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return int(row[0]) if row else 0
    changed, taken, last = meta("handles_changed_height"), meta("handles_height"), meta("last_height")
    pending = meta("handles_pending_height")
    since = pending if taken < pending <= changed else changed
    return changed > taken and last - since >= stale_blocks
