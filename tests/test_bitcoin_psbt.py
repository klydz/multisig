from __future__ import annotations

import pytest

from multisig_escrow.bitcoin import (
    BitcoinNetwork,
    BitcoinPolicy,
    BitcoinSettlementPlan,
    BtcPayout,
    BtcUtxo,
    build_settlement_psbt,
)
from multisig_escrow.core import NetworkMismatchError, SettlementError, ValidationError
from multisig_escrow.fsm import SettlementAction
from tests.bitcoin_vectors import MAIN_ADDRESS, MAIN_SCRIPT_PUBKEY, TEST_ADDRESS
from tests.test_bitcoin_keys import main_signers

try:
    from embit.psbt import PSBT
except ImportError:
    PSBT = None


def policy(*, wrapped: bool = False) -> BitcoinPolicy:
    return BitcoinPolicy(2, main_signers(), BitcoinNetwork.MAINNET, wrapped)


def payout() -> BtcPayout:
    return BtcPayout.from_address(MAIN_ADDRESS, BitcoinNetwork.MAINNET)


def utxo(
    amount: int = 1_200_000,
    index: int = 1,
    *,
    item: BitcoinPolicy | None = None,
) -> BtcUtxo:
    policy_item = item or policy()
    return BtcUtxo(
        b"\x11" * 32,
        index,
        amount,
        policy_item.script_pubkey(),
        6,
        10,
    )


def test_build_native_psbt() -> None:
    item = policy()
    plan = build_settlement_psbt(item, payout(), 1_000_000, (utxo(),), 1500)
    assert isinstance(plan, BitcoinSettlementPlan)
    assert plan.change == 198_500
    assert plan.fee == 1500
    assert plan.tx.version == 2
    assert len(plan.tx.vin) == 1
    assert plan.tx.vin[0].txid == b"\x11" * 32
    assert plan.tx.vin[0].vout == 1
    assert plan.tx.vin[0].sequence == 0xFFFFFFFD
    assert len(plan.tx.vout) == 2
    assert plan.tx.vout[0].value == 1_000_000
    assert plan.tx.vout[0].script_pubkey.data == payout().script_pubkey
    assert plan.tx.vout[1].value == 198_500
    assert plan.tx.vout[1].script_pubkey.data.hex() == MAIN_SCRIPT_PUBKEY
    assert plan.psbt.version is None
    assert len(plan.psbt.inputs) == 1
    inp = plan.psbt.inputs[0]
    assert inp.sighash_type == 1
    assert inp.witness_utxo.value == 1_200_000
    assert inp.witness_utxo.script_pubkey.data.hex() == MAIN_SCRIPT_PUBKEY
    assert inp.witness_script.data == item.witness_script()
    assert inp.redeem_script is None
    assert len(inp.bip32_derivations) == 3
    assert inp.partial_sigs == {}
    assert inp.final_scriptwitness is None
    assert plan.payload_hash != b""
    assert len(plan.unsigned_txid) == 32
    assert plan.psbt_base64.startswith("cHNidP")
    assert PSBT is not None
    assert PSBT.from_base64(plan.psbt_base64).version is None


def test_build_nested_and_exact_change() -> None:
    item = policy(wrapped=True)
    plan = build_settlement_psbt(
        item,
        payout(),
        1_000_000,
        (utxo(1_001_500, item=item),),
        1500,
    )
    assert plan.change == 0
    assert len(plan.tx.vout) == 1
    assert plan.psbt.inputs[0].redeem_script is not None
    assert plan.psbt.inputs[0].redeem_script.data == item.redeem_script()
    assert plan.psbt.inputs[0].witness_script.data == item.witness_script()


def test_multiple_explicit_utxos() -> None:
    item = policy()
    first = utxo(600_000, 0)
    second = utxo(600_000, 1)
    plan = build_settlement_psbt(item, payout(), 1_000_000, (first, second), 1000)
    assert plan.change == 199_000
    assert len(plan.tx.vin) == 2
    assert len(plan.psbt.inputs) == 2


def test_refund_action() -> None:
    item = policy()
    plan = build_settlement_psbt(
        item,
        payout(),
        1_000_000,
        (utxo(),),
        1500,
        SettlementAction.REFUND,
    )
    assert plan.action is SettlementAction.REFUND


def test_builder_rejects_bad_utxos() -> None:
    item = policy()
    other = policy(wrapped=True)
    with pytest.raises(ValidationError):
        build_settlement_psbt(item, payout(), 1_000_000, (), 1500)
    with pytest.raises(SettlementError):
        build_settlement_psbt(
            item,
            payout(),
            1_000_000,
            (BtcUtxo(b"\x11" * 32, 0, 500_000, other.script_pubkey(), 6),),
            1500,
        )
    with pytest.raises(SettlementError):
        build_settlement_psbt(item, payout(), 1_000_000, (utxo(500_000),), 1500)
    with pytest.raises(SettlementError):
        build_settlement_psbt(item, payout(), 1_000_000, (utxo(), utxo()), 1500)
    with pytest.raises(SettlementError):
        build_settlement_psbt(item, payout(), 1_200_000, (utxo(),), 1)
    with pytest.raises(ValidationError):
        build_settlement_psbt(item, payout(), 0, (utxo(),), 1500)
    with pytest.raises(ValidationError):
        build_settlement_psbt(item, payout(), 1_000_000, (utxo(),), -1)


def test_builder_rejects_bad_types_and_network() -> None:
    item = policy()
    other_network = BtcPayout.from_address(TEST_ADDRESS, BitcoinNetwork.TESTNET)
    with pytest.raises(NetworkMismatchError):
        build_settlement_psbt(item, other_network, 1_000_000, (utxo(),), 1500)
    with pytest.raises(ValidationError):
        build_settlement_psbt(object(), payout(), 1_000_000, (utxo(),), 1500)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        build_settlement_psbt(item, object(), 1_000_000, (utxo(),), 1500)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        build_settlement_psbt(item, payout(), 1_000_000, (object(),), 1500)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        build_settlement_psbt(item, payout(), 1_000_000, (utxo(),), 1500, "release")  # type: ignore[arg-type]


def test_builder_has_no_verification_api() -> None:
    import multisig_escrow.bitcoin.psbt as module

    for name in (
        "verify_psbt",
        "combine_psbts",
        "finalize_psbt",
        "verify_final_transaction",
        "sign_psbt",
    ):
        assert not hasattr(module, name)


def test_plan_properties() -> None:
    plan = build_settlement_psbt(policy(), payout(), 1_000_000, (utxo(),), 1500)
    assert plan.unsigned_tx_hex
    assert plan.summary().startswith("release")


def test_txid_wire_order() -> None:
    item = policy()
    raw_txid = b"\x01" * 32
    source = BtcUtxo(raw_txid, 4, 1_200_000, item.script_pubkey(), 6)
    plan = build_settlement_psbt(item, payout(), 1_000_000, (source,), 1500)
    assert plan.tx.vin[0].txid == raw_txid[::-1]
    assert plan.unsigned_txid != raw_txid
    assert len(plan.payload_hash) == 32
