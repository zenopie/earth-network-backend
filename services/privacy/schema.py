"""SQLite schema for the privacy index (services/privacy/store)."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- Only the blocks something reads (audit-5 L7): the last applied one (its
-- hash is what the next block must name as parent) and every height that
-- appended an identity leaf (the identity stream serves its time). Every
-- other row is deleted once the next block is applied (a row a block would
-- be several hundred MB a year on the volume the replay DB shares).
CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY,
    hash   TEXT NOT NULL,
    time   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    position       INTEGER PRIMARY KEY,
    cm             BLOB NOT NULL,
    ciphertext     BLOB NOT NULL,       -- empty for an open note
    height         INTEGER NOT NULL,
    amount         TEXT,
    owner_pk       BLOB,                -- an open note's public opening (the
    rho            BLOB,                -- referral note): all three or none
    rcm            BLOB,
    cv             BLOB,                -- bundle output value commitment (64B)
    out_ciphertext BLOB                 -- bundle output outgoing ciphertext (80B)
);
CREATE INDEX IF NOT EXISTS notes_by_height ON notes (height);
CREATE TABLE IF NOT EXISTS nullifiers (
    seq    INTEGER PRIMARY KEY,
    nf     BLOB NOT NULL UNIQUE,
    height INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nullifiers_by_height ON nullifiers (height, seq);
CREATE TABLE IF NOT EXISTS identity_leaves (
    idx           INTEGER PRIMARY KEY,
    leaf          BLOB NOT NULL,
    height        INTEGER NOT NULL,
    zeroed_height INTEGER
);
CREATE INDEX IF NOT EXISTS identity_leaves_by_height ON identity_leaves (height);
CREATE TABLE IF NOT EXISTS identity_writes (
    seq    INTEGER PRIMARY KEY,
    idx    INTEGER NOT NULL,
    leaf   BLOB NOT NULL,
    height INTEGER NOT NULL,
    zeroed INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_zeroings ON identity_writes (zeroed, height, seq);
CREATE TABLE IF NOT EXISTS note_roots (
    height    INTEGER PRIMARY KEY,
    root      BLOB NOT NULL,
    tree_size INTEGER NOT NULL,
    time      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS identity_roots (
    height    INTEGER PRIMARY KEY,
    root      BLOB NOT NULL,
    tree_size INTEGER NOT NULL,
    time      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rates (
    height      INTEGER NOT NULL,
    validator   TEXT NOT NULL,
    epoch       INTEGER,
    rate        TEXT NOT NULL,
    supply      TEXT NOT NULL,
    rewards     TEXT NOT NULL,
    delegated   TEXT NOT NULL,
    undelegated TEXT NOT NULL,
    PRIMARY KEY (height, validator)
);
-- Every stake note is a stake proof output with its 201-byte wallet stake
-- ciphertext (the chain mints none).
CREATE TABLE IF NOT EXISTS stake_notes (
    position   INTEGER PRIMARY KEY,
    cm         BLOB NOT NULL,
    height     INTEGER NOT NULL,
    ciphertext BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS stake_notes_by_height ON stake_notes (height);
-- The stake nullifier tree's values: idx is the leaf index the chain gave
-- each (1, 2, 3, ... in insertion order; leaf 0 is the sentinel).
CREATE TABLE IF NOT EXISTS stake_nullifiers (
    idx    INTEGER PRIMARY KEY,
    nf     BLOB NOT NULL UNIQUE,
    height INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS stake_nullifiers_by_height ON stake_nullifiers (height, idx);
CREATE TABLE IF NOT EXISTS stake_snapshots (
    proposal_id INTEGER PRIMARY KEY,
    height      INTEGER NOT NULL,
    root        BLOB NOT NULL,      -- empty when the stake note tree had no root yet
    tree_size   INTEGER NOT NULL,
    nf_root     BLOB NOT NULL,
    nf_size     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS stake_snapshots_by_height ON stake_snapshots (height, proposal_id);
-- The slash debt tree (zk/debt): one row per slashed private redelegation,
-- idx its leaf (1, 2, ... in insertion order; leaf 0 is the sentinel), with
-- its latest retained. height: the block that wrote it first; updated_height:
-- the last (a later slash of the same move rewrites it, retained falling).
CREATE TABLE IF NOT EXISTS debt_rows (
    idx            INTEGER PRIMARY KEY,
    key            BLOB NOT NULL UNIQUE,
    retained       INTEGER NOT NULL,
    height         INTEGER NOT NULL,
    updated_height INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS debt_rows_by_updated ON debt_rows (updated_height);
-- Every debt row write in chain order, with the root the chain emitted after
-- it (bin/verify-trees.py replays them).
CREATE TABLE IF NOT EXISTS debt_writes (
    seq      INTEGER PRIMARY KEY,
    idx      INTEGER NOT NULL,
    key      BLOB NOT NULL,
    retained INTEGER NOT NULL,
    height   INTEGER NOT NULL,
    root     BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS stake_roots (
    height    INTEGER PRIMARY KEY,
    root      BLOB NOT NULL,
    tree_size INTEGER NOT NULL,
    time      INTEGER NOT NULL
);
-- The handle directory at meta handles_height (block time handles_time), in
-- handle order; idx is the row's place in it (0, 1, 2, ...).
CREATE TABLE IF NOT EXISTS handles (
    idx           INTEGER PRIMARY KEY,
    handle        TEXT NOT NULL UNIQUE,
    address       TEXT NOT NULL,
    status        TEXT NOT NULL,
    expires_at    INTEGER NOT NULL,
    renewal_until INTEGER NOT NULL,
    owner         TEXT NOT NULL      -- 64 lowercase hex, "" for a handle never claimed
);
-- A directory being read (services/privacy/indexer), page by page; swapped
-- into handles whole once every page has arrived.
CREATE TABLE IF NOT EXISTS handles_staging (
    idx           INTEGER PRIMARY KEY,
    handle        TEXT NOT NULL UNIQUE,
    address       TEXT NOT NULL,
    status        TEXT NOT NULL,
    expires_at    INTEGER NOT NULL,
    renewal_until INTEGER NOT NULL,
    owner         TEXT NOT NULL      -- 64 lowercase hex, "" for a handle never claimed
);
CREATE INDEX IF NOT EXISTS rates_by_epoch ON rates (epoch, validator);
CREATE INDEX IF NOT EXISTS rates_by_validator ON rates (validator, height);
"""


def schema_columns() -> dict[str, list[str]]:
    """Each SCHEMA table's columns, in order."""
    mem = sqlite3.connect(":memory:")
    mem.executescript(SCHEMA)
    tables = [r[0] for r in mem.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    out = {t: [r[1] for r in mem.execute(f"PRAGMA table_info({t})")] for t in tables}
    mem.close()
    return out
