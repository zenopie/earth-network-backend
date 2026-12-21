"""The chain's domain-tagged derivations (zk/privacy), as far as the backend needs
them: field encodings, the registration binding, note and stake commitments,
identity, succession, nullifier-tree and debt-tree leaves. Every function must match its
Go twin exactly; tests/test_zk.py pins them to vectors produced by the Go
code.
"""
from .poseidon2 import P, hash_fields


def tag(s: str) -> int:
    return int.from_bytes(s.encode(), "big") % P


TAG_ID = tag("earth.id")
TAG_OWNER = tag("earth.owner")
TAG_LEAF = tag("earth.leaf")
TAG_PC = tag("earth.pc")
TAG_CM = tag("earth.cm")
TAG_ASSET = tag("earth.asset")
TAG_STAKE = tag("earth.stake")
TAG_SPC = tag("earth.spc")
TAG_REG = tag("earth.reg")
TAG_BYTES = tag("earth.bytes")
TAG_SNFL = tag("earth.snfl")
TAG_AFFILIATE = tag("earth.affiliate")
TAG_REFERRAL = tag("earth.referral")
TAG_SLABEL = tag("earth.slabel")
TAG_DEBTL = tag("earth.debtl")
TAG_SUCC = tag("earth.succ")


def H(*xs: int) -> int:
    return hash_fields(list(xs))


def field_from_bytes(b: bytes) -> int:
    """privacy.FieldFromBytes: exactly 32 bytes, big-endian, canonical (< P)."""
    if len(b) != 32:
        raise ValueError(f"field element must be 32 bytes, got {len(b)}")
    v = int.from_bytes(b, "big")
    if v >= P:
        raise ValueError("field element is not canonical (>= modulus)")
    return v


def field_bytes(v: int) -> bytes:
    return v.to_bytes(32, "big")


def _chunks31(b: bytes) -> list[int]:
    return [int.from_bytes(b[i:i + 31], "big") for i in range(0, len(b), 31)]


def asset_id(denom: str) -> int:
    b = denom.encode()
    return H(TAG_ASSET, len(b), *_chunks31(b))


def idc(id_secret: int) -> int:
    return H(TAG_ID, id_secret)


def owner_pk(ak_x: int, ak_y: int, nk: int) -> int:
    return H(TAG_OWNER, ak_x, ak_y, nk)


def pc(owner: int, rho: int, rcm: int) -> int:
    return H(TAG_PC, owner, rho, rcm)


def cm(asset: int, value: int, pc_: int) -> int:
    return H(TAG_CM, asset, value, pc_)


def country_field(cc: str) -> int:
    if len(cc) != 2 or not ("A" <= cc[0] <= "Z") or not ("A" <= cc[1] <= "Z"):
        return 0
    return (ord(cc[0]) << 8) | ord(cc[1])


def identity_leaf(idc_: int, dsc_key: int, country: int, activated_at: int, predecessor_at: int) -> int:
    """privacy.IdentityLeaf: H(TAG_LEAF, idc, dsc_key, country, activated_at,
    predecessor_at). predecessor_at is the time of the switch or re-entry that
    made the leaf, 0 for a passport never registered before."""
    return H(TAG_LEAF, idc_, dsc_key, country, activated_at, predecessor_at)


def succession_leaf(idc_old: int, idc_new: int) -> int:
    """privacy.SuccessionLeaf: H(TAG_SUCC, idc_old, idc_new), the identity-tree
    leaf the chain appends right after idc_new's identity leaf when a passport
    last registered to idc_old registers to idc_new (a switch or a re-entry).
    A move proof (circuits/move) runs along it; it is never zeroed."""
    return H(TAG_SUCC, idc_old, idc_new)


def stake_pc(owner: int, rho: int, rcm: int) -> int:
    """privacy.StakePC: a stake note's hidden owner."""
    return H(TAG_SPC, owner, rho, rcm)


def stake_cm(asset: int, amount: int, spc: int, label: int = 0) -> int:
    """privacy.StakeCM: a stake tree leaf, H(TAG_STAKE, asset, amount, spc,
    label), asset = asset_id(derth/<valoper>[/<YYYYMM>]) (the stake vintage's
    denom, services/privacy/vintages.denom), label 0 or stake_label(...)."""
    return H(TAG_STAKE, asset, amount, spc, label)


def stake_label(move_key: int, move_time: int, exposed: int) -> int:
    """privacy.StakeLabel: a stake note's slash label, H(TAG_SLABEL, move_key,
    move_time, exposed)."""
    return H(TAG_SLABEL, move_key, move_time, exposed)


def debt_leaf(key: int, next_key: int, next_index: int, retained: int) -> int:
    """privacy.DebtLeaf: a leaf of the slash debt indexed tree, H(TAG_DEBTL,
    key, next_key, next_index, retained)."""
    return H(TAG_DEBTL, key, next_key, next_index, retained)


def bytes_field(b: bytes) -> int:
    """privacy.Bytes: H(TAG_BYTES, len, 31-byte chunks...)."""
    return H(TAG_BYTES, len(b), *_chunks31(b))


def registration_binding(chain_id: str, idc_: int, pc_anml: int, ct_anml: bytes, pc_erth: int, ct_erth: bytes,
                         affiliate: int) -> int:
    """privacy.RegistrationBinding: the passport proof's address input,
    H(TAG_REG, Bytes(chain_id), idc, pc_anml, Bytes(ct_anml), pc_erth, Bytes(ct_erth), affiliate).
    The chain id keeps a proof made for one chain from registering on
    another. affiliate is 0 for none, else affiliate_field(handle)."""
    return H(TAG_REG, bytes_field(chain_id.encode()), idc_, pc_anml, bytes_field(ct_anml), pc_erth,
             bytes_field(ct_erth), affiliate)


def affiliate_field(handle: str) -> int:
    """privacy.AffiliateField: a registration's referrer in its binding,
    H(TAG_AFFILIATE, Bytes(handle))."""
    return H(TAG_AFFILIATE, bytes_field(handle.encode()))


def referral_opening(nullifier: int, leaf_index: int) -> tuple[int, int]:
    """privacy.ReferralOpening: (rho, rcm) of the referral note the chain
    mints to a registration's referrer, H(TAG_REFERRAL, nullifier,
    leaf_index, 0 | 1). Its shielded_mint event publishes both."""
    return H(TAG_REFERRAL, nullifier, leaf_index, 0), H(TAG_REFERRAL, nullifier, leaf_index, 1)


def nf_leaf(value: int, next_value: int, next_index: int) -> int:
    """privacy.NFLeaf: a leaf of the stake nullifier indexed tree."""
    return H(TAG_SNFL, value, next_value, next_index)
