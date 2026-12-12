"""Gas for new humans, on proof of the registration they are about to make.

A new human has no ERTH, so they cannot make their first transaction — the
registration that would earn them ERTH. On the shielded chain a registration
is an unsigned private tx that pays its fee from a shielded note, so what a
new human needs is a note:

    POST /gas/register    {proof, public_signals, signature_algorithm, dsc_der,
                           idc, pc_anml, pc_erth, ciphertext_anml, ciphertext_erth,
                           affiliate_handle?,
                           pc_gas, ciphertext_gas, pow?}
    GET  /gas/pow         the proof of work it needs now (services/pow)

/gas/register takes the registration the app is about to broadcast, asks the
chain's own checks whether it would be accepted (`earthd gas-check
registration`, services/gascheck), and if so shields DUST_UERTH from the hot
wallet into a note to pc_gas — once per passport in any 30 days, keyed on the
passport nullifier, which the registration makes public anyway. The app then
broadcasts MsgRegister and pays its fee from that note; the registration
reward pays every later fee. The backend stores only the passport key, never
pc_gas or anything else that names the note.

Answers are {status, message, tx_hash?} with a status code the app can act
on: 200 sent, 202 broadcast but unresolved, 428 attach (or redo) a proof of
work, other 4xx the request cannot succeed as sent, 5xx try again later.
"""
import asyncio
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StringConstraints, ValidationError
from pydantic.json_schema import SkipJsonSchema

import config

from services import chain, dsccommit, gascheck, knowndsc, pow, ratelimit, replay
from services.gas_precheck import (
    GRANT_ONCE_PER_SECONDS,
    MAX_DSC_DER_BYTES,
    MAX_PROOF_BYTES,
    MAX_PUBLIC_SIGNALS,
    MAX_SIGNATURE_ALGORITHM_BYTES,
    PASSPORT_PREFIX,
    SWITCH,
    _DATE_SLACK_SECONDS,
    _Refuse,
    _affiliate,
    _b64,
    _dsc_country,
    _dsc_expired,
    _field,
    _passport_key,
    _precheck,
    _signal,
    _yymmdd_unix,
)
from services.gas_refusals import (
    _HEX_RUN,
    _MATCHED_ANYWHERE,
    _PROOF_REFUSAL,
    _REFUSAL_HINTS,
    _REFUSAL_KINDS,
    _USER_STATE_KINDS,
    _coarse,
    _refusal_kind,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/gas")

# Re-exported symbols used by tests and callers.
__all__ = [
    "GRANT_ONCE_PER_SECONDS",
    "MAX_DSC_DER_BYTES",
    "MAX_PROOF_BYTES",
    "MAX_PUBLIC_SIGNALS",
    "MAX_SIGNATURE_ALGORITHM_BYTES",
    "PASSPORT_PREFIX",
    "SWITCH",
    "PowStamp",
    "RegisterGrant",
    "router",
    "pow_params",
    "register",
    "_DATE_SLACK_SECONDS",
    "_HEX_RUN",
    "_MATCHED_ANYWHERE",
    "_PROOF_REFUSAL",
    "_REFUSAL_HINTS",
    "_REFUSAL_KINDS",
    "_USER_STATE_KINDS",
    "_Refuse",
    "_affiliate",
    "_b64",
    "_coarse",
    "_dsc_country",
    "_dsc_expired",
    "_field",
    "_passport_key",
    "_precheck",
    "_refusal_kind",
    "_signal",
    "_yymmdd_unix",
]


def _b64_len(n: int) -> int:
    return 4 * ((n + 2) // 3)


# Field caps, checked while the body is validated: loose upper bounds that
# keep any one field (and the decoded model) small. The exact bounds the
# chain enforces are _precheck's, which answers 400 with a reason.
_SHORT = Annotated[str, StringConstraints(max_length=2048)]
_SIGNAL = Annotated[str, StringConstraints(max_length=128)]


class PowStamp(BaseModel):
    """A hashcash stamp over this registration (services/pow has the spec)."""
    ts: int = Field(ge=0, le=2**63 - 1)
    nonce: Annotated[str, StringConstraints(max_length=64)]


class RegisterGrant(BaseModel):
    # MsgRegister's own fields, bytes as standard base64 (proto JSON), except
    # its fee bundle, which the app proves only once it holds the gas note.
    proof: Annotated[str, StringConstraints(max_length=_b64_len(32 * 1024) + 64)]
    public_signals: list[_SIGNAL] = Field(max_length=64)
    signature_algorithm: Annotated[str, StringConstraints(max_length=256)]
    dsc_der: Annotated[str, StringConstraints(max_length=_b64_len(8 * 1024) + 64)]
    idc: _SHORT
    pc_anml: _SHORT
    pc_erth: _SHORT
    ciphertext_anml: _SHORT
    ciphertext_erth: _SHORT
    # A referral: a live handle (MsgRegister 15); "" for none.
    affiliate_handle: Annotated[str, StringConstraints(max_length=64)] = ""
    # Not MsgRegister fields: accepted by the schema only so _affiliate can
    # refuse them with a 400 that names them rather than drop them silently.
    # Not in the published schema.
    affiliate_pc: SkipJsonSchema[Any] = None
    affiliate_ciphertext: SkipJsonSchema[Any] = None
    # Where the gas goes: the pc of a note the app will spend MsgRegister's
    # fee from, and that note's amount-blind v2 ciphertext (MsgShield's,
    # required).
    pc_gas: _SHORT
    ciphertext_gas: _SHORT
    # Required for the reserved lane and while shedding (428 says so); see
    # GET /gas/pow.
    pow: PowStamp | None = None


def _reply(status_code: int, status: str, message: str, **extra) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"status": status, "message": message, **extra})


def _pow_needed(bits: int, message: str) -> JSONResponse:
    return _reply(428, "error", message, pow={"version": pow.VERSION, "bits": bits})


@router.get("/pow", summary="The proof of work /gas/register needs right now")
async def pow_params(request: Request):
    # async, not def: a sync route runs in Starlette's threadpool, and the
    # ratelimit tables are OrderedDicts every read also prunes. They are only
    # safe touched from the event loop (round-3 R3-BD-4). Nothing here awaits.
    shed = ratelimit.shedding() is not None or \
        ratelimit.client_refused_out(ratelimit.refusal_key(ratelimit.client_ip(request)))
    return {
        "version": pow.VERSION,
        "algorithm": "sha256",
        "input": pow.VERSION + ":<ts>:<public_signals[%d]>:<public_signals[%d]>:<nonce>"
                 % (config.PASSPORT_ADDRESS_INDEX, config.PASSPORT_NULLIFIER_INDEX),
        "bits": pow.required_bits(shedding=shed),
        "reserved_bits": pow.required_bits(shedding=False),
        "shedding_bits": pow.required_bits(shedding=True),
        "shedding": shed,
        "max_age_seconds": config.POW_MAX_AGE_SECONDS,
    }


def _inline_schema(model) -> dict:
    """model's JSON schema with its $defs inlined (OpenAPI resolves no local $defs)."""
    schema = model.model_json_schema()
    defs = schema.pop("$defs", {})

    def walk(o):
        if isinstance(o, dict):
            ref = o.get("$ref", "")
            if ref.startswith("#/$defs/"):
                return walk(defs[ref[len("#/$defs/"):]])
            return {k: walk(v) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v) for v in o]
        return o
    return walk(schema)


@router.post("/register", summary="Fund a fee note for a registration the chain would accept",
             openapi_extra={"requestBody": {"required": True, "content": {
                 "application/json": {"schema": _inline_schema(RegisterGrant)}}}})
async def register(request: Request):
    # The body is validated here, after the request is counted (audit-5 L13).
    ip = ratelimit.client_ip(request)
    client = ratelimit.client_key(ip)
    refuser = ratelimit.refusal_key(ip)
    if not ratelimit.allow(client):
        return _reply(429, "error", "too many requests; try again later")
    try:
        body = RegisterGrant.model_validate_json(await request.body())
    except ValidationError as exc:
        return JSONResponse(status_code=422, content={
            "status": "error", "message": "the body is not a registration request",
            "detail": jsonable_encoder(exc.errors(include_url=False, include_input=False))})
    try:
        nullifier, grant_id, pc_gas, ciphertext_gas, dsc, dsc_der = _precheck(body)
    except _Refuse as exc:
        return _reply(exc.status_code, "error", str(exc))

    # Replay and cap before the check: both are a table read, the check is a
    # proof verification. claim() decides again after it, atomically.
    if await asyncio.to_thread(replay.peek, grant_id, key_prefix=_passport_key(nullifier), once_per=GRANT_ONCE_PER_SECONDS):
        return _reply(409, "error", "already granted")
    if (await asyncio.to_thread(replay.limit_reached, PASSPORT_PREFIX, config.REGISTER_GRANT_MAX_PER_DAY) and
            await asyncio.to_thread(replay.limit_reached, PASSPORT_PREFIX, config.REGISTER_SWITCH_GRANT_MAX_PER_DAY, kind=SWITCH)):
        return _reply(429, "error", "free gas limit reached; try again tomorrow")

    country = _dsc_country(dsc_der)
    shed = ratelimit.shedding(dsc, country) or ("client" if ratelimit.client_refused_out(refuser) else None)
    candidate = dsc is not None and knowndsc.is_known(dsc)
    need = pow.required_bits(shedding=shed is not None)
    bits, digest = 0, None
    if body.pow is not None and (shed or candidate):
        binding = body.public_signals[config.PASSPORT_ADDRESS_INDEX]
        nf_signal = body.public_signals[config.PASSPORT_NULLIFIER_INDEX]
        try:
            bits, digest = pow.check(body.pow.ts, body.pow.nonce, binding, nf_signal)
        except pow.Rejected as exc:
            if shed:
                return _pow_needed(need, str(exc))
            bits = 0  # not needed: the ordinary lane
    if shed and bits < need:
        if shed == "client":
            return _pow_needed(need, f"too many refused registrations from this network lately; "
                                     f"attach a proof of work of {need} bits (GET /gas/pow)")
        return _pow_needed(need, f"too many failed registrations for this {shed} right now; "
                                 f"attach a proof of work of {need} bits (GET /gas/pow)")
    if bits >= need and digest is not None:
        # Consumed at once, before the await below (audit-6 L1).
        pow.consume(digest)
    else:
        digest = None  # not relied on: still the wallet's to use
    priority = False
    if candidate and digest is not None:
        lane = await dsccommit.lane_commitment(dsc_der)
        if lane is not None and lane != dsc:
            return _reply(400, "error", "dsc_der is not the Document Signer public_signals names")
        priority = lane == dsc and ratelimit.take_signer_lane(dsc)
    if digest is not None and not (shed or priority):
        pow.forget(digest)
        digest = None

    msg = {
        "proof": body.proof,
        "public_signals": body.public_signals,
        "signature_algorithm": body.signature_algorithm,
        "dsc_der": body.dsc_der,
        "idc": body.idc,
        "pc_anml": body.pc_anml,
        "ciphertext_anml": body.ciphertext_anml,
        "pc_erth": body.pc_erth,
        "ciphertext_erth": body.ciphertext_erth,
    }
    if body.affiliate_handle:
        msg["affiliate_handle"] = body.affiliate_handle
    try:
        with ratelimit.one_at_a_time(client):
            verdict = await gascheck.registration(msg, priority=priority)
    except ratelimit.Busy:
        pow.forget(digest)
        return _reply(429, "error", "a check for this client is already running; wait for it")
    except gascheck.Unavailable as exc:
        pow.forget(digest)
        logger.error("registration check unavailable: %s", _coarse(exc))
        return _reply(503, "error", "verification is unavailable; try again shortly")
    finally:
        if priority:
            ratelimit.release_signer_lane(dsc)
    if not verdict.get("ok"):
        kind = _refusal_kind(verdict.get("error"))
        if kind == "invalid proof":
            ratelimit.note_refusal(dsc, country)
        if kind not in _USER_STATE_KINDS:
            ratelimit.note_client_refusal(refuser)
        logger.info("registration check refused: %s", kind)
        if kind == "idc mismatch":
            logger.error("chain refused an idc that public_signals[%d] matched; check PASSPORT_IDC_INDEX",
                         config.PASSPORT_IDC_INDEX)
        hint = _REFUSAL_HINTS.get(kind, "")
        return _reply(403, "error", f"the chain would not accept this registration: {verdict.get('error')}{hint}",
                      kind=kind)
    if verdict.get("nullifier") != nullifier:
        logger.error("gas-check nullifier differs from public_signals[%d]; check PASSPORT_NULLIFIER_INDEX",
                     config.PASSPORT_NULLIFIER_INDEX)
        return _reply(503, "error", "verification is unavailable; try again shortly")
    switched = verdict.get("switched") is True
    return await _grant_note(grant_id, _passport_key(nullifier), pc_gas, ciphertext_gas, switched)


async def _grant_note(grant_id: str, key_prefix: str, pc: bytes, ciphertext: bytes,
                      switched: bool = False) -> JSONResponse:
    """Claims grant_id, then shields the dust to pc. Claimed under its id alone, no address.

    Claim before sending: the insert is atomic, so two concurrent requests with
    the same id cannot both reach the chain.
    """
    try:
        claimed = await asyncio.to_thread(
            replay.claim, grant_id, prefix=PASSPORT_PREFIX,
            max_per_day=config.REGISTER_SWITCH_GRANT_MAX_PER_DAY if switched
            else config.REGISTER_GRANT_MAX_PER_DAY,
            key_prefix=key_prefix, once_per=GRANT_ONCE_PER_SECONDS,
            kind=SWITCH if switched else "",
        )
    except replay.LimitReached as exc:
        logger.warning("%s %s payout limit reached; refusing a registration grant", exc,
                       "switch" if switched else "registration")
        return _reply(429, "error", "free gas limit reached; try again tomorrow")
    if not claimed:
        return _reply(409, "error", "already granted")

    try:
        tx_hash = await chain.shield_dust(pc, ciphertext)
    except chain.SendUnresolved as exc:
        logger.error("gas note shield is unresolved: %s", _coarse(exc))
        return _reply(202, "pending", "gas is on its way", tx_hash=exc.tx_hash)
    except Exception as exc:
        await asyncio.to_thread(replay.release, grant_id)
        logger.error("gas note shield failed: %s: %s", exc.__class__.__name__, _coarse(exc))
        return _reply(502, "error", "the grant could not be sent; try again")

    logger.info("registration gas note sent")
    return _reply(200, "success", "gas note sent", tx_hash=tx_hash)
