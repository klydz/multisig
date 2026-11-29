from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

from ..core.errors import DependencyError, SignatureError, VerificationError
from ..core.ids import SignerId
from ..fsm.states import SettlementPath
from .verify import (
    _check_dust_outputs,
    _check_fee_policy,
    _check_path,
    _check_signature,
    _check_timelock_maturity,
    _expected_sequence,
    _signature_requirements,
    _strict_der,
    expected_outputs,
    reconstruct_redeem_script,
    reconstruct_witness_script,
    verify_psbt,
)

if TYPE_CHECKING:
    from .psbt import BitcoinSettlementPlan

try:
    from embit.psbt import PSBT
    from embit.script import Script, Witness
    from embit.transaction import Transaction, TransactionInput
except ImportError as exc:
    raise DependencyError("embit") from exc


@dataclass(frozen=True, slots=True)
class FinalizedBitcoinSettlement:
    raw_tx: bytes
    txid: bytes
    weight: int
    vsize: int
    fee: int
    signer_pubkeys: tuple[bytes, ...]

    @property
    def tx_hex(self) -> str:
        return self.raw_tx.hex()

    @property
    def fee_rate_sat_vb(self) -> int:
        return self.fee // max(1, self.vsize)


def _push_redeem(redeem: bytes) -> Script:
    script = Script(b"")
    script.push(redeem)
    return script


def _weight(tx: Transaction) -> tuple[int, int]:
    base = Transaction(
        version=tx.version,
        vin=[
            TransactionInput(
                item.txid,
                item.vout,
                script_sig=item.script_sig,
                sequence=item.sequence,
            )
            for item in tx.vin
        ],
        vout=tx.vout,
        locktime=tx.locktime,
    )
    base_size = len(cast(bytes, base.serialize()))
    total = len(cast(bytes, tx.serialize()))
    weight = base_size * 4 + (total - base_size)
    return weight, (weight + 3) // 4


def finalize_psbt(
    plan: BitcoinSettlementPlan,
    psbt_base64: str,
    *,
    required_approvers: frozenset[SignerId] | None = None,
    approver_threshold: int | None = None,
    arbiter_required: bool = False,
    arbiter_ids: frozenset[SignerId] | None = None,
) -> FinalizedBitcoinSettlement:
    verification = verify_psbt(
        psbt_base64,
        plan,
        required_approvers=required_approvers,
        approver_threshold=approver_threshold,
        arbiter_required=arbiter_required,
        arbiter_ids=frozenset() if arbiter_ids is None else arbiter_ids,
    )
    if not verification.quorum:
        raise SignatureError("quorum")
    try:
        psbt = PSBT.from_base64(psbt_base64)
    except Exception as exc:
        raise VerificationError("psbt parse") from exc
    tx = Transaction.parse(psbt.tx.serialize())
    _, threshold = _signature_requirements(plan)
    for index, inp in enumerate(psbt.inputs):
        items = sorted(inp.partial_sigs.items(), key=lambda item: item[0].sec())
        chosen = items[:threshold]
        signatures = [sig for _, sig in chosen]
        if plan.path is SettlementPath.TIMELOCK:
            if len(signatures) != 1:
                raise SignatureError("refund signature")
            tx.vin[index].witness = Witness([signatures[0], b"", verification.witness_script])
        else:
            tx.vin[index].witness = Witness(
                [b"", *signatures, b"\x01", verification.witness_script]
            )
        if verification.redeem_script is None:
            tx.vin[index].script_sig = Script(b"")
        else:
            tx.vin[index].script_sig = _push_redeem(verification.redeem_script)
    raw = cast(bytes, tx.serialize())
    return verify_final_transaction(raw, plan)


def verify_final_transaction(
    raw_tx: bytes,
    plan: BitcoinSettlementPlan,
    *,
    required_approvers: frozenset[SignerId] | None = None,
    approver_threshold: int | None = None,
    arbiter_required: bool = False,
    arbiter_ids: frozenset[SignerId] | None = None,
) -> FinalizedBitcoinSettlement:
    _check_path(plan)
    _check_timelock_maturity(plan)
    try:
        tx = cast(Transaction, Transaction.parse(raw_tx))
    except Exception as exc:
        raise VerificationError("tx parse") from exc
    if tx.version != 2 or tx.locktime != 0:
        raise VerificationError("tx header")
    outputs = expected_outputs(plan)
    _check_dust_outputs(plan, outputs)
    if len(tx.vout) != len(outputs):
        raise VerificationError("output count")
    for output, (amount, script, _) in zip(tx.vout, outputs, strict=True):
        if output.value != amount or output.script_pubkey.data != script:
            raise VerificationError("output")
    if len(tx.vin) != len(plan.utxos):
        raise VerificationError("input count")
    witness_script = reconstruct_witness_script(plan.policy)
    redeem_script = reconstruct_redeem_script(plan.policy)
    sequence = _expected_sequence(plan)
    timelock = plan.path is SettlementPath.TIMELOCK
    if timelock:
        keys, threshold = _signature_requirements(plan)
        refund_key = next(iter(keys))
        expected_keys: list[bytes] = []
    else:
        expected_keys = sorted(signer.public_key() for signer in plan.policy.signers)
        threshold = plan.policy.threshold
        refund_key = b""
    if threshold > len(expected_keys) and not timelock:
        raise VerificationError("threshold")
    selected: list[bytes] = []
    for index, (vin, utxo) in enumerate(zip(tx.vin, plan.utxos, strict=True)):
        if vin.txid != utxo.txid[::-1] or vin.vout != utxo.output_index:
            raise VerificationError("outpoint")
        if vin.sequence != sequence:
            raise VerificationError("sequence")
        if redeem_script is None:
            if vin.script_sig.data != b"":
                raise VerificationError("script sig")
        elif vin.script_sig.data != _push_redeem(redeem_script).data:
            raise VerificationError("script sig")
        items = vin.witness.items
        if timelock:
            if len(items) != 3:
                raise VerificationError("witness count")
            if items[1] != b"" or items[2] != witness_script:
                raise VerificationError("witness shape")
            signature = items[0]
            digest = cast(
                bytes,
                tx.sighash_segwit(
                    index,
                    Script(witness_script),
                    utxo.amount,
                    1,
                ),
            )
            try:
                _strict_der(signature[:-1])
            except SignatureError:
                raise
            _check_signature(refund_key, signature, digest)
            selected.append(refund_key)
            continue
        if len(items) != threshold + 3:
            raise VerificationError("witness count")
        if items[0] != b"" or items[-2] != b"\x01" or items[-1] != witness_script:
            raise VerificationError("witness shape")
        signatures = items[1:-2]
        digest = cast(
            bytes,
            tx.sighash_segwit(
                index,
                Script(witness_script),
                utxo.amount,
                1,
            ),
        )
        cursor = 0
        for signature in signatures:
            try:
                _strict_der(signature[:-1])
            except SignatureError:
                raise
            while cursor < len(expected_keys):
                key = expected_keys[cursor]
                cursor += 1
                try:
                    _check_signature(key, signature, digest)
                except SignatureError:
                    continue
                selected.append(key)
                break
            else:
                raise SignatureError("witness signer")
    if required_approvers is not None:
        threshold_active = (
            len(required_approvers) if approver_threshold is None else approver_threshold
        )
        if not 1 <= threshold_active <= len(required_approvers):
            raise VerificationError("approvers")
        by_key = {
            signer.public_key(): signer.signer_id
            for signer in plan.policy.signers
            if signer.signer_id is not None
        }
        selected_ids = {
            by_key[key] for key in selected if key in by_key and by_key[key] in required_approvers
        }
        if len(selected_ids) < threshold_active:
            raise SignatureError("quorum")
        if arbiter_required:
            required_arbiters = arbiter_ids or frozenset()
            if not selected_ids.intersection(required_arbiters):
                raise SignatureError("arbiter")
    total_in = sum(utxo.amount for utxo in plan.utxos)
    total_out = sum(output.value for output in tx.vout)
    fee = total_in - total_out
    if fee < 0 or fee != plan.fee:
        raise VerificationError("fee")
    weight, vsize = _weight(tx)
    _check_fee_policy(plan, fee, vsize, vsize)
    return FinalizedBitcoinSettlement(
        raw_tx=raw_tx,
        txid=cast(bytes, tx.txid())[::-1],
        weight=weight,
        vsize=vsize,
        fee=fee,
        signer_pubkeys=tuple(dict.fromkeys(selected)),
    )


__all__ = [
    "FinalizedBitcoinSettlement",
    "finalize_psbt",
    "verify_final_transaction",
]
