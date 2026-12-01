from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from ..core.errors import (
    DependencyError,
    SignatureError,
    TimelockError,
    ValidationError,
    VerificationError,
)
from ..core.ids import SignerId
from ..core.terms import FeePolicy
from ..fsm.states import SettlementAction, SettlementPath
from .policy import BitcoinPolicy
from .timelock import (
    TimelockMaturity,
    TimelockRefund,
)
from .timelock import _multisig as _encode_multisig
from .timelock import _push_bytes as _encode_push_bytes
from .timelock import _push_int as _encode_push_int

if TYPE_CHECKING:
    from .psbt import BitcoinSettlementPlan

try:
    from coincurve import PublicKey
    from embit import ec
    from embit import script as _script
    from embit.psbt import PSBT
    from embit.script import Script
except ImportError as exc:
    raise DependencyError("embit") from exc

_CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_HALF_N = _CURVE_N // 2
_SIGHASH_ALL = 1
_RBF = 0xFFFFFFFD
_MAX_SIG = 72
_DUST_RELAY_RATE = 3
_WITNESS_SPEND_SIZE = 67
_LEGACY_SPEND_SIZE = 148
_MIN_SIGNATURE_SIZE = 69
_MAX_SIGNATURE_SIZE = 73
_MAX_PSBT = 1024 * 1024


@dataclass(frozen=True, slots=True)
class PsbtInputSummary:
    txid: bytes
    output_index: int
    amount: int
    script_pubkey: bytes
    sequence: int


@dataclass(frozen=True, slots=True)
class PsbtOutputSummary:
    amount: int
    script_pubkey: bytes
    kind: str


@dataclass(frozen=True, slots=True)
class PsbtVerification:
    unsigned_txid: bytes
    inputs: tuple[PsbtInputSummary, ...]
    outputs: tuple[PsbtOutputSummary, ...]
    signer_pubkeys: tuple[bytes, ...]
    quorum: bool
    fee: int
    fee_rate_sat_vb: int
    branch: SettlementPath
    witness_script: bytes
    redeem_script: bytes | None
    warnings: tuple[str, ...] = ()
    approver_ids: tuple[SignerId, ...] = ()
    policy_quorum: bool | None = None
    signer_ids: tuple[SignerId, ...] = ()
    errors: tuple[str, ...] = ()


def _fail(message: str) -> None:
    raise VerificationError(message)


def _der_int(value: bytes) -> int:
    if not value or len(value) > 33:
        raise SignatureError("der int")
    if value[0] & 0x80:
        raise SignatureError("der negative")
    if len(value) > 1 and value[0] == 0 and not (value[1] & 0x80):
        raise SignatureError("der padding")
    number = int.from_bytes(value, "big")
    if number <= 0 or number >= _CURVE_N:
        raise SignatureError("der range")
    return number


def _strict_der(signature: bytes) -> None:
    if not 8 <= len(signature) <= _MAX_SIG:
        raise SignatureError("der length")
    if signature[0] != 0x30 or signature[1] != len(signature) - 2:
        raise SignatureError("der sequence")
    if signature[2] != 0x02:
        raise SignatureError("der r")
    r_len = signature[3]
    if r_len == 0:
        raise SignatureError("der r length")
    r_end = 4 + r_len
    if r_end + 2 > len(signature) or signature[r_end] != 0x02:
        raise SignatureError("der s")
    s_len = signature[r_end + 1]
    if s_len == 0 or r_end + 2 + s_len != len(signature):
        raise SignatureError("der s length")
    _der_int(signature[4:r_end])
    s_value = _der_int(signature[r_end + 2 :])
    if s_value > _HALF_N:
        raise SignatureError("high s")


def _check_signature(public_key: bytes, signature: bytes, digest: bytes) -> None:
    if len(signature) < 9:
        raise SignatureError("signature length")
    if signature[-1] != _SIGHASH_ALL:
        raise SignatureError("sighash")
    der = signature[:-1]
    _strict_der(der)
    try:
        key = PublicKey(public_key)
        if not key.verify(der, digest, hasher=None):
            raise SignatureError("signature")
    except SignatureError:
        raise
    except Exception as exc:
        raise SignatureError("signature") from exc


def _push_int(value: int) -> bytes:
    try:
        return _encode_push_int(value)
    except ValidationError as exc:
        raise VerificationError("script number") from exc


def _push_bytes(value: bytes) -> bytes:
    try:
        return _encode_push_bytes(value)
    except ValidationError as exc:
        raise VerificationError("push") from exc


def _multisig(threshold: int, keys: list[bytes]) -> bytes:
    try:
        return _encode_multisig(threshold, tuple(keys))
    except ValidationError as exc:
        raise VerificationError("script") from exc


def _timelock_key(policy: BitcoinPolicy) -> bytes:
    timelock = policy.timelock
    if not isinstance(timelock, TimelockRefund):
        raise VerificationError("timelock missing")
    matches = [signer for signer in policy.signers if signer.signer_id == timelock.refund_signer_id]
    if len(matches) != 1:
        raise VerificationError("refund signer")
    public = matches[0].public_key()
    if len(public) != 33 or public[0] not in (2, 3):
        raise VerificationError("public key")
    return public


def _timelock_sequence(policy: BitcoinPolicy) -> int:
    timelock = policy.timelock
    if not isinstance(timelock, TimelockRefund):
        raise VerificationError("timelock missing")
    delay = getattr(timelock, "delay", None)
    if getattr(getattr(delay, "unit", None), "value", None) != "blocks":
        raise TimelockError("delay unit")
    value = getattr(delay, "value", None)
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 0xFFFF:
        raise TimelockError("delay")
    return value


def _timelock_policy(policy: BitcoinPolicy) -> tuple[bytes, int]:
    timelock = policy.timelock
    if not isinstance(timelock, TimelockRefund):
        raise VerificationError("timelock missing")
    if timelock.refund_policy.threshold != 1:
        raise VerificationError("refund threshold")
    if timelock.refund_policy.allowed != (timelock.refund_signer_id,):
        raise VerificationError("refund allowed")
    return _timelock_key(policy), _timelock_sequence(policy)


def reconstruct_witness_script(policy: BitcoinPolicy) -> bytes:
    if not isinstance(policy, BitcoinPolicy):
        raise VerificationError("policy")
    keys: list[bytes] = []
    for signer in policy.signers:
        public = signer.public_key()
        if len(public) != 33 or public[0] not in (2, 3):
            raise VerificationError("public key")
        keys.append(public)
    if len(set(keys)) != len(keys):
        raise VerificationError("public key duplicate")
    threshold = policy.threshold
    if not 1 <= threshold <= len(keys):
        raise VerificationError("threshold")
    keys.sort()
    try:
        raw = _encode_multisig(threshold, tuple(keys))
        if policy.timelock is None:
            return raw
        refund, sequence = _timelock_policy(policy)
        return (
            b"\x63"
            + raw
            + b"\x67"
            + _encode_push_int(sequence)
            + b"\xb2\x75"
            + _encode_push_bytes(refund)
            + b"\xac\x68"
        )
    except ValidationError as exc:
        raise VerificationError("script") from exc


def reconstruct_redeem_script(policy: BitcoinPolicy) -> bytes | None:
    if not policy.wrapped:
        return None
    witness = reconstruct_witness_script(policy)
    return cast(bytes, _script.p2wsh(_script.Script(witness)).data)


def reconstruct_script_pubkey(policy: BitcoinPolicy) -> bytes:
    witness = reconstruct_witness_script(policy)
    redeem = _script.p2wsh(_script.Script(witness))
    return cast(bytes, (_script.p2sh(redeem) if policy.wrapped else redeem).data)


def expected_outputs(plan: BitcoinSettlementPlan) -> tuple[tuple[int, bytes, str], ...]:
    total = sum(utxo.amount for utxo in plan.utxos)
    change = total - plan.amount - plan.fee
    if change < 0 or change != plan.change:
        raise VerificationError("change")
    outputs: list[tuple[int, bytes, str]] = [(plan.amount, plan.payout.script_pubkey, "payout")]
    if change:
        change_script = (
            reconstruct_script_pubkey(plan.policy)
            if plan.change_payout is None
            else plan.change_payout.script_pubkey
        )
        outputs.append((change, change_script, "change"))
    return tuple(outputs)


def _expected_derivations(policy: BitcoinPolicy) -> dict[bytes, tuple[bytes, tuple[int, ...]]]:
    return {
        signer.public_key(): (signer.fingerprint, signer.derivation_path())
        for signer in policy.signers
    }


def _varint_size(value: int) -> int:
    if value < 0xFD:
        return 1
    if value <= 0xFFFF:
        return 3
    if value <= 0xFFFFFFFF:
        return 5
    return 9


def _push_size(length: int) -> int:
    if length < 0x4C:
        return 1 + length
    if length <= 0xFF:
        return 2 + length
    if length <= 0xFFFF:
        return 3 + length
    return 5 + length


def _witness_program(script_pubkey: bytes) -> bool:
    if len(script_pubkey) < 4 or len(script_pubkey) > 42:
        return False
    version = script_pubkey[0]
    if version != 0 and not 0x51 <= version <= 0x60:
        return False
    length = script_pubkey[1]
    return 2 <= length <= 40 and length + 2 == len(script_pubkey)


def _dust_threshold(script_pubkey: bytes, rate: int) -> int:
    if not isinstance(script_pubkey, bytes) or not 1 <= len(script_pubkey) <= 10000:
        _fail("dust script")
    if script_pubkey[0] == 0x6A:
        return 0
    output_size = 8 + _varint_size(len(script_pubkey)) + len(script_pubkey)
    spend_size = _WITNESS_SPEND_SIZE if _witness_program(script_pubkey) else _LEGACY_SPEND_SIZE
    return (output_size + spend_size) * max(rate, _DUST_RELAY_RATE)


def _plan_fee_policy(plan: BitcoinSettlementPlan) -> FeePolicy | None:
    policy = getattr(plan, "fee_policy", None)
    if policy is None:
        policy = getattr(getattr(plan, "policy", None), "fee_policy", None)
    if policy is None:
        return None
    if not isinstance(policy, FeePolicy):
        _fail("fee policy")
    return cast(FeePolicy, policy)


def _dust_rate(policy: FeePolicy | None) -> int:
    if policy is None:
        return _DUST_RELAY_RATE
    rate = policy.min_fee_rate_sat_vb
    if not isinstance(rate, int) or isinstance(rate, bool) or rate < 0:
        _fail("dust rate")
    return max(rate, _DUST_RELAY_RATE)


def _check_dust_outputs(
    plan: BitcoinSettlementPlan,
    outputs: tuple[tuple[int, bytes, str], ...],
) -> None:
    rate = _dust_rate(_plan_fee_policy(plan))
    for amount, script, _ in outputs:
        if amount < _dust_threshold(script, rate):
            _fail("dust output")


def _vsize_bounds(
    plan: BitcoinSettlementPlan,
    output_scripts: tuple[bytes, ...],
) -> tuple[int, int]:
    policy = plan.policy
    witness_script = reconstruct_witness_script(policy)
    redeem_script = reconstruct_redeem_script(policy)
    inputs = len(plan.utxos)
    signatures = 1 if plan.path is SettlementPath.TIMELOCK else policy.threshold
    script_sig = 0 if redeem_script is None else _push_size(len(redeem_script))
    input_base = 36 + _varint_size(script_sig) + script_sig + 4
    output_base = sum(8 + _varint_size(len(script)) + len(script) for script in output_scripts)
    base = 4 + _varint_size(inputs) + _varint_size(len(output_scripts))
    base += inputs * input_base + output_base + 4

    def witness(signature_size: int) -> int:
        stack = 1
        if plan.path is SettlementPath.TIMELOCK:
            stack += 1 + signature_size
            stack += 1
        else:
            stack += 1
            stack += signatures * (1 + signature_size)
            stack += 2
        stack += _varint_size(len(witness_script)) + len(witness_script)
        return 2 + inputs * stack

    def vsize(signature_size: int) -> int:
        return base + (witness(signature_size) + 3) // 4

    return vsize(_MIN_SIGNATURE_SIZE), vsize(_MAX_SIGNATURE_SIZE)


def _check_fee_policy(
    plan: BitcoinSettlementPlan,
    fee: int,
    vsize_min: int,
    vsize_max: int,
) -> None:
    policy = _plan_fee_policy(plan)
    if policy is None:
        return
    low = max(policy.min_fee, policy.min_fee_rate_sat_vb * vsize_max)
    high = policy.max_fee
    if policy.max_fee_rate_sat_vb is not None:
        high = min(high, policy.max_fee_rate_sat_vb * vsize_min)
    if low > high:
        _fail("fee bounds")
    if fee < low:
        _fail("fee low")
    if fee > high:
        _fail("fee high")


def _check_path(plan: BitcoinSettlementPlan) -> None:
    if not isinstance(plan.action, SettlementAction):
        _fail("action")
    if not isinstance(plan.path, SettlementPath):
        _fail("path")
    if plan.path is SettlementPath.TIMELOCK:
        if plan.action is not SettlementAction.REFUND:
            _fail("timelock action")
        if plan.policy.timelock is None:
            _fail("timelock missing")
    elif plan.maturity is not None:
        _fail("maturity path")


def _check_timelock_maturity(plan: BitcoinSettlementPlan) -> None:
    if plan.path is not SettlementPath.TIMELOCK:
        return
    maturity = plan.maturity
    if not isinstance(maturity, TimelockMaturity):
        raise TimelockError("maturity missing")
    required = _timelock_sequence(plan.policy)
    if maturity.confirmations < required:
        raise TimelockError("immature")
    for utxo in plan.utxos:
        if utxo.confirmations < required:
            raise TimelockError("immature")


def _expected_sequence(plan: BitcoinSettlementPlan) -> int:
    if plan.path is SettlementPath.TIMELOCK:
        return _timelock_sequence(plan.policy)
    return _RBF


def _signature_requirements(plan: BitcoinSettlementPlan) -> tuple[set[bytes], int]:
    if plan.path is SettlementPath.TIMELOCK:
        refund, _ = _timelock_policy(plan.policy)
        return {refund}, 1
    keys = {signer.public_key() for signer in plan.policy.signers}
    if not 1 <= plan.policy.threshold <= len(keys):
        _fail("threshold")
    return keys, plan.policy.threshold


def _check_metadata(psbt: PSBT, plan: BitcoinSettlementPlan) -> None:
    _check_path(plan)
    _check_timelock_maturity(plan)
    if psbt.version is not None:
        _fail("psbt version")
    if psbt.unknown or psbt.xpubs:
        _fail("psbt fields")
    tx = psbt.tx
    if tx.version != 2 or tx.locktime != 0:
        _fail("tx header")
    outputs = expected_outputs(plan)
    _check_dust_outputs(plan, outputs)
    if len(tx.vout) != len(outputs):
        _fail("output count")
    for scope, output, (amount, script, _) in zip(
        psbt.outputs,
        tx.vout,
        outputs,
        strict=True,
    ):
        if output.value != amount or output.script_pubkey.data != script:
            _fail("output")
        if scope.unknown:
            _fail("output fields")
        for name in (
            "redeem_script",
            "witness_script",
            "bip32_derivations",
            "taproot_bip32_derivations",
            "taproot_internal_key",
        ):
            if getattr(scope, name, None):
                _fail("output fields")
    if len(tx.vin) != len(plan.utxos):
        _fail("input count")
    if len(psbt.inputs) != len(tx.vin) or len(psbt.outputs) != len(tx.vout):
        _fail("psbt scopes")
    witness_script = reconstruct_witness_script(plan.policy)
    redeem_script = reconstruct_redeem_script(plan.policy)
    derivations = _expected_derivations(plan.policy)
    sequence = _expected_sequence(plan)
    for index, (vin, utxo) in enumerate(zip(tx.vin, plan.utxos, strict=True)):
        if vin.txid != utxo.txid[::-1] or vin.vout != utxo.output_index:
            _fail("outpoint")
        if vin.sequence != sequence:
            _fail("sequence")
        if vin.script_sig.data != b"" or vin.witness.items:
            _fail("signed tx")
        inp = psbt.inputs[index]
        if inp.non_witness_utxo is not None:
            _fail("non witness utxo")
        if inp.unknown or inp.final_scriptsig is not None or inp.final_scriptwitness is not None:
            _fail("input fields")
        for name in (
            "taproot_bip32_derivations",
            "taproot_internal_key",
            "taproot_merkle_root",
            "taproot_scripts",
            "taproot_sigs",
        ):
            if getattr(inp, name, None):
                _fail("input fields")
        if inp.witness_utxo is None:
            _fail("witness utxo")
        if inp.witness_utxo.value != utxo.amount:
            _fail("witness amount")
        if inp.witness_utxo.script_pubkey.data != utxo.script_pubkey:
            _fail("witness script")
        if inp.witness_script is None or inp.witness_script.data != witness_script:
            _fail("witness script")
        if redeem_script is None:
            if inp.redeem_script is not None:
                _fail("redeem script")
        elif inp.redeem_script is None or inp.redeem_script.data != redeem_script:
            _fail("redeem script")
        if inp.sighash_type != _SIGHASH_ALL:
            _fail("sighash")
        actual = {}
        for pub, path in inp.bip32_derivations.items():
            actual[pub.sec()] = (path.fingerprint, tuple(path.derivation))
        if actual != derivations:
            _fail("derivations")


def _check_signatures(
    psbt: PSBT,
    plan: BitcoinSettlementPlan,
    allowed: set[bytes] | None = None,
) -> tuple[set[bytes], ...]:
    witness_script = reconstruct_witness_script(plan.policy)
    expected, _ = _signature_requirements(plan)
    if allowed is not None and not allowed <= expected:
        raise VerificationError("approvers")
    valid: list[set[bytes]] = []
    for index, utxo in enumerate(plan.utxos):
        digest = cast(
            bytes,
            psbt.tx.sighash_segwit(
                index,
                Script(witness_script),
                utxo.amount,
                _SIGHASH_ALL,
            ),
        )
        seen: set[bytes] = set()
        for pub, signature in psbt.inputs[index].partial_sigs.items():
            public = cast(bytes, pub.sec())
            if public not in expected:
                raise SignatureError("unexpected signer")
            if allowed is not None and public not in allowed:
                raise SignatureError("unexpected signer")
            if public in seen:
                raise SignatureError("duplicate signer")
            _check_signature(public, signature, digest)
            seen.add(public)
        valid.append(seen)
    return tuple(valid)


def _approver_keys(
    plan: BitcoinSettlementPlan,
    required: frozenset[SignerId],
) -> tuple[dict[bytes, SignerId], set[SignerId]]:
    mapping: dict[bytes, SignerId] = {}
    known: set[SignerId] = set()
    for signer in plan.policy.signers:
        signer_id = signer.signer_id
        if signer_id is None:
            continue
        known.add(signer_id)
        if signer_id in required:
            mapping[signer.public_key()] = signer_id
    if not required <= known:
        raise VerificationError("approvers")
    return mapping, known


def _policy_quorum(
    plan: BitcoinSettlementPlan,
    valid: tuple[set[bytes], ...],
    required: frozenset[SignerId],
    threshold: int,
    arbiter_required: bool,
    arbiter_ids: frozenset[SignerId],
) -> tuple[bool, tuple[SignerId, ...]]:
    if not 1 <= threshold <= len(required):
        raise VerificationError("approvers")
    mapping, _ = _approver_keys(plan, required)
    common = set.intersection(*valid) if valid else set()
    approvers = {mapping[key] for key in common if key in mapping}
    quorum = len(approvers) >= threshold
    if arbiter_required:
        quorum = quorum and bool(approvers.intersection(arbiter_ids))
    return quorum, tuple(sorted(approvers, key=lambda item: item.value))


def _parse_psbt(psbt_base64: str) -> PSBT:
    if type(psbt_base64) is not str:
        raise VerificationError("psbt input")
    if len(psbt_base64) > _MAX_PSBT:
        raise VerificationError("psbt size")
    try:
        return PSBT.from_base64(psbt_base64)
    except Exception as exc:
        raise VerificationError("psbt parse") from exc


def verify_psbt(
    psbt_base64: str,
    plan: BitcoinSettlementPlan,
    *,
    required_approvers: frozenset[SignerId] | None = None,
    approver_threshold: int | None = None,
    arbiter_required: bool = False,
    arbiter_ids: frozenset[SignerId] = frozenset(),
) -> PsbtVerification:
    return _verify_psbt(
        _parse_psbt(psbt_base64),
        plan,
        required_approvers=required_approvers,
        approver_threshold=approver_threshold,
        arbiter_required=arbiter_required,
        arbiter_ids=arbiter_ids,
    )


def _verify_psbt(
    psbt: PSBT,
    plan: BitcoinSettlementPlan,
    *,
    required_approvers: frozenset[SignerId] | None = None,
    approver_threshold: int | None = None,
    arbiter_required: bool = False,
    arbiter_ids: frozenset[SignerId] = frozenset(),
) -> PsbtVerification:
    _check_metadata(psbt, plan)
    if required_approvers is None and plan.required_approvers is not None:
        required_approvers = plan.required_approvers
        if approver_threshold is None:
            approver_threshold = plan.approver_threshold
    allowed = None
    if required_approvers is not None:
        allowed, _ = _approver_keys(plan, required_approvers)
    valid = _check_signatures(psbt, plan, set(allowed) if allowed is not None else None)
    _, threshold = _signature_requirements(plan)
    script_quorum = all(len(item) >= threshold for item in valid)
    policy_quorum: bool | None = None
    approver_ids: tuple[SignerId, ...] = ()
    if required_approvers is not None:
        policy_threshold = (
            len(required_approvers) if approver_threshold is None else approver_threshold
        )
        policy_quorum, approver_ids = _policy_quorum(
            plan,
            valid,
            required_approvers,
            policy_threshold,
            arbiter_required,
            arbiter_ids,
        )
    quorum = script_quorum if policy_quorum is None else policy_quorum
    tx = psbt.tx
    total_in = sum(utxo.amount for utxo in plan.utxos)
    total_out = sum(output.value for output in tx.vout)
    fee = total_in - total_out
    if fee < 0 or fee != plan.fee:
        raise VerificationError("fee")
    output_scripts = tuple(script for _, script, _ in expected_outputs(plan))
    vsize_min, vsize_max = _vsize_bounds(plan, output_scripts)
    _check_fee_policy(plan, fee, vsize_min, vsize_max)
    witnesses = reconstruct_witness_script(plan.policy)
    redeem = reconstruct_redeem_script(plan.policy)
    inputs = tuple(
        PsbtInputSummary(
            txid=plan.utxos[i].txid,
            output_index=plan.utxos[i].output_index,
            amount=plan.utxos[i].amount,
            script_pubkey=plan.utxos[i].script_pubkey,
            sequence=tx.vin[i].sequence,
        )
        for i in range(len(plan.utxos))
    )
    outputs = tuple(
        PsbtOutputSummary(amount=amount, script_pubkey=script, kind=kind)
        for amount, script, kind in expected_outputs(plan)
    )
    signers = sorted({public for item in valid for public in item})
    signer_ids = sorted(
        {
            signer.signer_id
            for signer in plan.policy.signers
            if signer.signer_id is not None and signer.public_key() in signers
        },
        key=lambda item: item.value,
    )
    return PsbtVerification(
        unsigned_txid=cast(bytes, tx.txid())[::-1],
        inputs=inputs,
        outputs=outputs,
        signer_pubkeys=tuple(signers),
        quorum=quorum,
        fee=fee,
        fee_rate_sat_vb=fee // max(1, vsize_max),
        branch=plan.path,
        witness_script=witnesses,
        redeem_script=redeem,
        approver_ids=approver_ids,
        policy_quorum=policy_quorum,
        signer_ids=tuple(signer_ids),
    )


def combine_psbts(
    plan: BitcoinSettlementPlan,
    psbts: tuple[str, ...],
) -> str:
    if not psbts:
        raise VerificationError("psbt count")
    parsed: list[PSBT] = []
    for value in psbts:
        item = _parse_psbt(value)
        _verify_psbt(item, plan)
        parsed.append(item)
    base = sorted(parsed, key=lambda item: cast(bytes, item.serialize()))[0]
    merged: list[dict[bytes, bytes]] = [dict() for _ in plan.utxos]
    for item in parsed:
        for index, inp in enumerate(item.inputs):
            for pub, signature in inp.partial_sigs.items():
                public = cast(bytes, pub.sec())
                previous = merged[index].get(public)
                if previous is None or signature < previous:
                    merged[index][public] = signature
    for index, inp in enumerate(base.inputs):
        inp.partial_sigs.clear()
        for public in sorted(merged[index]):
            inp.partial_sigs[ec.PublicKey.parse(public)] = merged[index][public]
    combined = cast(str, base.to_base64())
    verify_psbt(combined, plan)
    return combined


__all__ = [
    "PsbtInputSummary",
    "PsbtOutputSummary",
    "PsbtVerification",
    "combine_psbts",
    "expected_outputs",
    "reconstruct_redeem_script",
    "reconstruct_script_pubkey",
    "reconstruct_witness_script",
    "verify_psbt",
]
