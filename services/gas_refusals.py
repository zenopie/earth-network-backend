"""Chain refusal classification and log-redaction helpers for /gas/register."""
import re

# Digits are hex digits, so this also cuts a public signal in decimal (a
# nullifier or binding, up to 77 digits; audit-6 I2, tested).
_HEX_RUN = re.compile(r"(0x)?[0-9a-fA-F]{16,}")


def _coarse(reason) -> str:
    """A refusal reason for the log: hex runs (nullifiers, keys, hashes) and
    decimal runs of 16 digits or more (public signals) cut out, length bounded."""
    return _HEX_RUN.sub("<hex>", str(reason))[:120]


# The chain's refusals by kind (gas-check's error is "<detail>: <base>", the
# base an x/personhood or x/pki error description). Only the kind is logged:
# the detail can name the affiliate handle, the country, a nullifier.
_PROOF_REFUSAL = "invalid registration proof"
_REFUSAL_KINDS = (
    (_PROOF_REFUSAL, "invalid proof"),
    ("daily registration limit reached for this document signer or country", "rate cap"),
    # 1103 for an idc input that is not MsgRegister.idc: matched on its detail,
    # ahead of 1103's generic kind.
    ("proof's identity commitment is not this msg's idc", "idc mismatch"),
    ("proof public inputs do not match", "public inputs"),
    ("this registration has already been used", "binding used"),  # 1124 ErrBindingUsed
    ("passport is already registered to this identity commitment", "replay"),  # 1123 ErrRegistrationReplay
    ("identity commitment has been registered before; register a fresh identity", "idc used"),  # 1130 ErrIdcUsed
    ("identity switch must be proven under the live registration's document signer",
     "switch signer"),  # 1127 ErrSwitchSignerMismatch
    ("identity switch must be proven on a later date than the live registration",
     "switch stale"),  # 1128 ErrSwitchProofStale
    ("invalid move proof", "move"),  # 1129 ErrInvalidMove
    ("this identity moved its handle away", "move"),  # 1125 ErrHandleMovedOut
    ("this identity moved its caretaker split away", "move"),  # 1126 ErrCaretakerMovedOut
    ("affiliate_handle is not a live handle", "affiliate"),  # 1121 ErrNoReferrer
    ("identity tree full", "tree full"),  # 1120 ErrIdentityTreeFull
    ("has been revoked", "revoked"),
    ("no registration verifying key configured", "no verifying key"),
    ("invalid certificate", "certificate"),
    ("no trusted issuing CSCA found", "certificate"),
    ("certificate signature verification failed", "certificate"),
    ("certificate not valid at current time", "certificate"),
    ("certificate is not a Document Signer", "certificate"),
    ("too many candidate issuing CSCAs", "certificate"),
)

# Refusals the registrant's own circumstances decide, which do not count
# against their client (audit-6 M1): a signer or country at its daily cap.
_USER_STATE_KINDS = frozenset({"rate cap"})

# What the user can do about a refusal, after the chain's own reason.
_REFUSAL_HINTS = {
    "switch stale": "; this passport already switched identity today, retry tomorrow (UTC)",
    "idc used": "; this identity has been registered before: register the wallet's next identity",
}

# Bases matched anywhere in the text: a detail rather than an error's base.
_MATCHED_ANYWHERE = frozenset({"has been revoked", "proof's identity commitment is not this msg's idc"})


def _refusal_kind(error) -> str:
    text = str(error or "").strip()
    for base, kind in _REFUSAL_KINDS:
        if text == base or text.endswith(": " + base) or (base in _MATCHED_ANYWHERE and base in text):
            return kind
    return "other"
