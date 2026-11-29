from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import cast

from ..core.errors import (
    DependencyError,
    NetworkMismatchError,
    SettlementError,
    TimelockError,
    ValidationError,
)
from ..core.ids import SignerId
from ..core.terms import FeePolicy
from ..core.validation import require_int
from ..fsm.states import SettlementAction, SettlementPath
from .addresses import BtcPayout
from .fees import dust_rate, dust_threshold, estimate_vsize, output_dust, validate_fee, vsize_bounds
from .funding import BtcUtxo
from .policy import BitcoinPolicy
from .timelock import TimelockMaturity, validate_maturity

try:
    from embit import ec
    from embit.psbt import PSBT, DerivationPath
    from embit.script import Script
    from embit.transaction import (
        SIGHASH,
        Transaction,
        TransactionInput,
        TransactionOutput,
    )
except ImportError as exc:
    raise DependencyError("embit") from exc

_RBF = 0xFFFFFFFD
_MAX_INPUTS = 100


@dataclass(frozen=True, slots=True)
class BitcoinSettlementPlan:
    action: SettlementAction
    policy: BitcoinPolicy
    payout: BtcPayout
    amount: int
    fee: int
    change: int
    utxos: tuple[BtcUtxo, ...]
    tx: Transaction
    psbt: PSBT
    path: SettlementPath = SettlementPath.PRIMARY
    maturity: TimelockMaturity | None = None
    fee_policy: FeePolicy | None = None
    required_approvers: frozenset[SignerId] | None = None
    approver_threshold: int | None = None
    change_payout: BtcPayout | None = None

    @property
    def psbt_base64(self) -> str:
        return cast(str, self.psbt.to_base64())

    @property
    def unsigned_tx_hex(self) -> str:
        return cast(bytes, self.tx.serialize()).hex()

    @property
    def unsigned_txid(self) -> bytes:
        return cast(bytes, self.tx.txid())[::-1]

    @property
    def payload_hash(self) -> bytes:
        return hashlib.sha256(cast(bytes, self.tx.serialize())).digest()

    @property
    def sequence(self) -> int:
        return cast(int, self.tx.vin[0].sequence)

    @property
    def fee_rate_sat_vb(self) -> int:
        scripts = tuple(output.script_pubkey.data for output in self.tx.vout)
        estimate = estimate_vsize(self.policy, len(self.utxos), scripts, self.path)
        return self.fee // max(1, estimate)

    def summary(self) -> str:
        return (
            f"{self.action.value} {self.path.value} {self.amount} "
            f"{self.payout.address} fee {self.fee} change {self.change} "
            f"rate {self.fee_rate_sat_vb} seq {self.sequence}"
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "kind": "bitcoin",
            "action": self.action.value,
            "policy": self.policy.to_canonical(),
            "payout": self.payout.to_canonical(),
            "amount": self.amount,
            "fee": self.fee,
            "change": self.change,
            "change_payout": (
                None if self.change_payout is None else self.change_payout.to_canonical()
            ),
            "utxos": [utxo.to_canonical() for utxo in self.utxos],
            "tx": cast(bytes, self.tx.serialize()).hex(),
            "psbt": self.psbt_base64,
            "path": self.path.value,
            "maturity": None if self.maturity is None else self.maturity.to_canonical(),
            "fee_policy": None
            if self.fee_policy is None
            else self.fee_policy.to_canonical(),
            "required_approvers": None
            if self.required_approvers is None
            else [item.value for item in sorted(self.required_approvers, key=lambda x: x.value)],
            "approver_threshold": self.approver_threshold,
        }


def _build_derivations(policy: BitcoinPolicy) -> list[tuple[object, DerivationPath]]:
    out: list[tuple[object, DerivationPath]] = []
    for signer in policy.signers:
        key = ec.PublicKey.parse(signer.public_key())
        path = DerivationPath(signer.fingerprint, list(signer.derivation_path()))
        out.append((key, path))
    return out


def build_settlement_psbt(
    policy: BitcoinPolicy,
    payout: BtcPayout,
    amount: int,
    utxos: tuple[BtcUtxo, ...],
    fee: int,
    action: SettlementAction = SettlementAction.RELEASE,
    path: SettlementPath = SettlementPath.PRIMARY,
    maturity: TimelockMaturity | None = None,
    fee_policy: FeePolicy | None = None,
    change_payout: BtcPayout | None = None,
) -> BitcoinSettlementPlan:
    if not isinstance(policy, BitcoinPolicy):
        raise ValidationError("policy")
    if not isinstance(payout, BtcPayout):
        raise ValidationError("payout")
    if not isinstance(action, SettlementAction):
        raise ValidationError("action")
    if not isinstance(path, SettlementPath):
        raise ValidationError("path")
    if payout.network != policy.network:
        raise NetworkMismatchError("payout network")
    if fee_policy is not None and not isinstance(fee_policy, FeePolicy):
        raise ValidationError("fee policy")
    if change_payout is not None:
        if not isinstance(change_payout, BtcPayout):
            raise ValidationError("change payout")
        if change_payout.network != policy.network:
            raise NetworkMismatchError("change payout network")
    active_fee_policy = fee_policy if fee_policy is not None else policy.fee_policy
    value = require_int(amount, "amount", 1, (1 << 64) - 1)
    fee_sats = require_int(fee, "fee", 0, (1 << 64) - 1)
    items = tuple(utxos)
    if not 1 <= len(items) <= _MAX_INPUTS:
        raise ValidationError("utxo count")
    seen: set[tuple[bytes, int]] = set()
    total = 0
    escrow_script = policy.script_pubkey()
    for utxo in items:
        if not isinstance(utxo, BtcUtxo):
            raise ValidationError("utxo type")
        if utxo.script_pubkey != escrow_script:
            raise SettlementError("utxo script")
        outpoint = (utxo.txid, utxo.output_index)
        if outpoint in seen:
            raise SettlementError("utxo duplicate")
        seen.add(outpoint)
        total += utxo.amount
    if output_dust(value, payout.script_pubkey, active_fee_policy):
        raise SettlementError("dust output")
    if total < value + fee_sats:
        raise SettlementError("insufficient funds")
    sequence = _RBF
    if path is SettlementPath.TIMELOCK:
        timelock = policy.timelock
        if timelock is None:
            raise TimelockError("timelock missing")
        if action is not SettlementAction.REFUND:
            raise TimelockError("timelock action")
        if maturity is None:
            raise TimelockError("maturity missing")
        validate_maturity(
            timelock,
            maturity,
            tuple(utxo.confirmations for utxo in items),
        )
        sequence = timelock.sequence()
    elif maturity is not None:
        raise TimelockError("maturity path")
    rate = dust_rate(active_fee_policy)
    change_script = (
        escrow_script if change_payout is None else change_payout.script_pubkey
    )
    raw_change = total - value - fee_sats
    output_scripts: tuple[bytes, ...]
    if 0 < raw_change < dust_threshold(change_script, rate):
        effective_fee = fee_sats + raw_change
        change = 0
        output_scripts = (payout.script_pubkey,)
    else:
        effective_fee = fee_sats
        change = raw_change
        output_scripts = (
            (payout.script_pubkey, change_script) if change else (payout.script_pubkey,)
        )
    if active_fee_policy is not None:
        bounds = vsize_bounds(policy, len(items), output_scripts, path)
        validate_fee(active_fee_policy, effective_fee, bounds)
    vout = [TransactionOutput(value, Script(payout.script_pubkey))]
    if change:
        vout.append(TransactionOutput(change, Script(change_script)))
    vin = [
        TransactionInput(utxo.txid[::-1], utxo.output_index, sequence=sequence) for utxo in items
    ]
    tx = Transaction(version=2, vin=vin, vout=vout)
    psbt = PSBT(tx)
    if psbt.version is not None:
        raise SettlementError("psbt version")
    witness_script = Script(policy.witness_script())
    redeem = policy.redeem_script()
    redeem_script = None if redeem is None else Script(redeem)
    derivations = _build_derivations(policy)
    for i, utxo in enumerate(items):
        inp = psbt.inputs[i]
        inp.witness_utxo = TransactionOutput(utxo.amount, Script(utxo.script_pubkey))
        inp.witness_script = witness_script
        inp.redeem_script = redeem_script
        inp.sighash_type = int(SIGHASH.ALL)
        for key, path_item in derivations:
            inp.bip32_derivations[key] = path_item
    return BitcoinSettlementPlan(
        action=action,
        policy=policy,
        payout=payout,
        amount=value,
        fee=effective_fee,
        change=change,
        utxos=items,
        tx=tx,
        psbt=psbt,
        path=path,
        maturity=maturity,
        fee_policy=active_fee_policy,
        change_payout=change_payout,
    )


__all__ = ["BitcoinSettlementPlan", "build_settlement_psbt"]
