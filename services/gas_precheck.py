"""Pure registration prechecks and DSC X.509 helpers for /gas/register.

Everything checked here is a public input the chain verifies the proof against,
so refusing early never rejects what the chain would accept — it only stops a
replay, a stale or mis-bound proof, or junk from costing a proof verification.
"""
import base64
import binascii
import calendar
import time

import config
from services import shielded_msg
from services.privacy import handles
from services.zk import privacy
from services.zk.poseidon2 import P

# Registration grant ids: passport:<nullifier hex>:<YYYY-MM-DD>, at most one
# per passport (every id under passport:<nullifier hex>:) in any
# GRANT_ONCE_PER_SECONDS.
PASSPORT_PREFIX = "passport:"
# The replay kind of a grant for a switch (a passport already registered
# moving to a new identity): capped apart from first registrations.
SWITCH = "switch"
GRANT_ONCE_PER_SECONDS = 30 * 86400

# Bounds MsgRegister.ValidateBasic enforces (x/personhood/types/msgs.go,
# x/shielded/types/keys.go); checked here so junk never reaches gas-check.
MAX_PUBLIC_SIGNALS = 16
MAX_PROOF_BYTES = 32 * 1024
MAX_DSC_DER_BYTES = 8 * 1024
MAX_SIGNATURE_ALGORITHM_BYTES = 64
# Wall clock against block time: allow a little more skew than the chain so a
# date right at the edge is the chain's call, not ours.
_DATE_SLACK_SECONDS = 600


class _Refuse(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code


def _b64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _field(value: str) -> bytes:
    """A 32-byte canonical field element, base64, as the chain requires of a pc or idc."""
    raw = _b64(value)
    privacy.field_from_bytes(raw)  # raises ValueError
    return raw


def _signal(s: str) -> int:
    """personhood ParseSignal: a decimal canonical field element."""
    if not (0 < len(s) <= 78 and s.isascii() and s.isdigit()):
        raise ValueError("not a decimal")
    v = int(s)
    if v >= P:
        raise ValueError("not canonical")
    return v


def _yymmdd_unix(v: int) -> int:
    """The chain's yymmddToUnix: a YYMMDD current_date at 00:00 UTC, years 2000-2099."""
    if v > 999999:
        raise ValueError("current_date is not a YYMMDD value")
    yy, mm, dd = v // 10000, (v // 100) % 100, v % 100
    if not (1 <= mm <= 12 and 1 <= dd <= 31):
        raise ValueError("current_date has an invalid month or day")
    # The chain refuses a date that does not round-trip (Feb 31): the circuit
    # compares YYMMDD numerically, so 250231 would otherwise be dated Mar 3.
    if dd > calendar.monthrange(2000 + yy, mm)[1]:
        raise ValueError("current_date is not a calendar date")
    return calendar.timegm((2000 + yy, mm, dd, 0, 0, 0))


def _passport_key(nullifier_hex: str) -> str:
    """The prefix every grant id of one passport starts with."""
    return f"{PASSPORT_PREFIX}{nullifier_hex}:"


def _affiliate(body) -> int:
    """MsgRegister.AffiliateField: 0 for no referral, else
    H("earth.affiliate", Bytes(affiliate_handle)). Raises _Refuse for a
    malformed handle or for the removed affiliate_pc / affiliate_ciphertext."""
    removed = [n for n in ("affiliate_pc", "affiliate_ciphertext") if getattr(body, n) is not None]
    if removed:
        raise _Refuse(
            400,
            f"{' and '.join(removed)} {'is' if len(removed) == 1 else 'are'} no longer part of "
            "MsgRegister: send affiliate_handle only; the chain mints the referral note itself",
        )
    handle = body.affiliate_handle
    if not handle:
        return 0
    if not handles.valid_handle(handle):
        raise _Refuse(
            400,
            "affiliate_handle is not a handle (a-z, 0-9 and -, 3..32 characters, no leading or trailing dash)",
        )
    return privacy.affiliate_field(handle)


def _dsc_expired(dsc_der: bytes, now: float | None = None) -> bool:
    """Whether a DSC certificate is outside its validity, by more than
    _DATE_SLACK_SECONDS of now. False when it cannot be read."""
    from cryptography import x509

    try:
        cert = x509.load_der_x509_certificate(dsc_der)
        before, after = cert.not_valid_before_utc.timestamp(), cert.not_valid_after_utc.timestamp()
    except Exception:
        return False
    now = time.time() if now is None else now
    return now < before - _DATE_SLACK_SECONDS or now > after + _DATE_SLACK_SECONDS


def _dsc_country(dsc_der: bytes) -> str | None:
    """The issuer's country (C=) of a DSC certificate, upper case, or None.

    What the chain keys its country cap by is the trust store's country for
    the CSCA that verified the DSC; the DSC's issuer name is that CSCA's
    subject, so the two agree for any DSC that chains — and only a DSC that
    chains reaches the proof verification that spends a budget. A bucket
    for the refusal budget, never a fact anything is granted on.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    try:
        attrs = x509.load_der_x509_certificate(dsc_der).issuer.get_attributes_for_oid(NameOID.COUNTRY_NAME)
    except Exception:
        return None
    if not attrs:
        return None
    value = str(attrs[0].value).strip().upper()
    return value[:3] if value.isascii() and value.isalpha() else None


def _precheck(body) -> tuple[str, str, bytes, bytes, bytes | None, bytes]:
    """Everything about a registration that needs no gas-check, cheapest first.

    Returns (passport nullifier hex, grant id, pc_gas, ciphertext_gas,
    DSC commitment or None, dsc_der) or raises _Refuse.
    """
    try:
        proof = _b64(body.proof)
        dsc_der = _b64(body.dsc_der)
        ciphertexts = [_b64(body.ciphertext_anml), _b64(body.ciphertext_erth)]
        idc, pc_anml, pc_erth = (
            privacy.field_from_bytes(_b64(getattr(body, n))) for n in ("idc", "pc_anml", "pc_erth")
        )
        pc_gas = _field(body.pc_gas)
        ciphertext_gas = _b64(body.ciphertext_gas)
    except (binascii.Error, ValueError):
        raise _Refuse(400, "proof, dsc_der and ciphertexts must be base64; idc and pcs 32-byte field elements")
    if not 0 < len(proof) <= MAX_PROOF_BYTES:
        raise _Refuse(400, f"proof must be 1..{MAX_PROOF_BYTES} bytes")
    if not 0 < len(dsc_der) <= MAX_DSC_DER_BYTES:
        raise _Refuse(400, f"dsc_der must be 1..{MAX_DSC_DER_BYTES} bytes")
    if any(len(c) != shielded_msg.BLIND_CIPHERTEXT_BYTES for c in ciphertexts + [ciphertext_gas]):
        raise _Refuse(
            400,
            f"each ciphertext must be an amount-blind v2 ciphertext of exactly "
            f"{shielded_msg.BLIND_CIPHERTEXT_BYTES} bytes",
        )
    if not 0 < len(body.signature_algorithm.encode()) <= MAX_SIGNATURE_ALGORITHM_BYTES:
        raise _Refuse(400, "signature_algorithm is missing or too long")
    affiliate_field = _affiliate(body)

    n = len(body.public_signals)
    if not 0 < n <= MAX_PUBLIC_SIGNALS:
        raise _Refuse(400, f"need 1..{MAX_PUBLIC_SIGNALS} public signals")
    try:
        signals = [_signal(x) for x in body.public_signals]
    except ValueError:
        raise _Refuse(400, "public signals must be canonical decimal field elements")
    if max(
        config.PASSPORT_NULLIFIER_INDEX,
        config.PASSPORT_ADDRESS_INDEX,
        config.PASSPORT_CURRENT_DATE_INDEX,
        config.PASSPORT_IDC_INDEX,
    ) >= n:
        raise _Refuse(400, "too few public signals for a passport proof")

    if signals[config.PASSPORT_ADDRESS_INDEX] != privacy.registration_binding(
        config.EARTH_CHAIN_ID, idc, pc_anml, ciphertexts[0], pc_erth, ciphertexts[1], affiliate_field
    ):
        raise _Refuse(400, "proof is bound to a different identity and notes than this registration names")
    if signals[config.PASSPORT_IDC_INDEX] != idc:
        raise _Refuse(
            400,
            "the proof's identity commitment is not this registration's idc: "
            "prove again with the secret of the identity you register",
        )

    try:
        proof_unix = _yymmdd_unix(signals[config.PASSPORT_CURRENT_DATE_INDEX])
    except ValueError as exc:
        raise _Refuse(400, str(exc))
    if abs(time.time() - proof_unix) > config.PASSPORT_DATE_MAX_SKEW_SECONDS + _DATE_SLACK_SECONDS:
        raise _Refuse(400, "current_date is too far from today; prove again")

    if _dsc_expired(dsc_der):
        raise _Refuse(
            400,
            "the passport's document signer certificate is expired or not yet valid; "
            "this passport cannot register",
        )

    nullifier = privacy.field_bytes(signals[config.PASSPORT_NULLIFIER_INDEX]).hex()
    day = time.strftime("%Y-%m-%d", time.gmtime())
    # Not refused when absent: whether a DSC is required is the chain's call.
    dsc = privacy.field_bytes(signals[config.PASSPORT_DSC_KEY_INDEX]) if config.PASSPORT_DSC_KEY_INDEX < n else None
    return nullifier, f"{_passport_key(nullifier)}{day}", pc_gas, ciphertext_gas, dsc, dsc_der
