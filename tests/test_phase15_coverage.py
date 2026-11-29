from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from multisig_escrow import EscrowRecord, SignerId, StateError, ValidationError
from multisig_escrow.bitcoin import BtcReleaseParams
from multisig_escrow.core import canonical_json, strict_loads
from multisig_escrow.evm import EvmReleaseParams
from multisig_escrow.facade import BitcoinAdapter, EvmAdapter
from tests import test_facade_bitcoin as btc
from tests import test_facade_evm as evm


def _bitcoin_ready():
    clock, wallet, escrow, store, target, utxo = btc.funded()
    escrow.propose_release(SignerId("buyer"), BtcReleaseParams((utxo,), 1500))
    return wallet, escrow, store, target, utxo


def _bitcoin_released():
    clock, wallet, escrow, store, target, utxo, proposal, final = btc.released()
    clock.advance(hours=1)
    from multisig_escrow import BroadcastEvidence

    escrow.mark_broadcast(BroadcastEvidence(final.txid, final.payload_hash, final.raw_tx))
    clock.advance(hours=1)
    escrow.confirm(final.txid, 1)
    return wallet, escrow, store, final


def test_record_json_malformed_variants() -> None:
    wallet, escrow, store, target, utxo = _bitcoin_ready()
    text = escrow.record.to_json()
    for key, value in (
        ("status", 1),
        ("revision", True),
        ("terms_hash", "00"),
        ("created_at", "bad"),
        ("approvals", {}),
        ("funding", {}),
        ("dispute", {}),
        ("proposal", {}),
        ("broadcast", {}),
        ("settlement", {}),
    ):
        broken = json.loads(text)
        broken[key] = value
        with pytest.raises((ValidationError, StateError)):
            EscrowRecord.from_json(json.dumps(broken), BitcoinAdapter())
    with pytest.raises(ValidationError):
        EscrowRecord.from_json("[]", BitcoinAdapter())
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(text, object())
    broken = json.loads(text)
    broken["schema_version"] = 0
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(broken), BitcoinAdapter())
    broken = json.loads(text)
    broken["proposal"]["policy"]["allowed"] = 1
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(broken), BitcoinAdapter())
    broken = json.loads(text)
    broken["proposal"]["chain_payload"]["utxos"] = 1
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(broken), BitcoinAdapter())
    broken = json.loads(text)
    broken["proposal"]["maturity_verified"] = "yes"
    with pytest.raises(ValidationError):
        EscrowRecord.from_json(json.dumps(broken), BitcoinAdapter())


def test_released_record_json_malformed_nested() -> None:
    wallet, escrow, store, final = _bitcoin_released()
    text = escrow.record.to_json()
    for path, value in (
        (("broadcast", "raw_tx"), "zz"),
        (("broadcast", "payload_hash"), "00"),
        (("settlement", "approver_ids"), 1),
        (("settlement", "policy", "allowed"), 1),
        (("settlement", "policy_recovery"), "true"),
        (("settlement", "origin_status"), "bad"),
    ):
        broken = json.loads(text)
        cursor = broken
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        with pytest.raises((ValidationError, StateError)):
            EscrowRecord.from_json(json.dumps(broken), BitcoinAdapter())


def test_adapter_canonical_rejects_bad_terms() -> None:
    wallet, escrow, store, target, utxo = _bitcoin_ready()
    adapter = BitcoinAdapter()
    terms = escrow.terms.to_canonical()
    for path, value in (
        (("chain", "kind"), "evm"),
        (("signers",), 1),
        (("signers", 0, "key"), 1),
        (("signers", 0, "key", "network"), "bad"),
        (("buyer_payout", "script_pubkey"), 1),
        (("fee_policy", "min_fee"), -1),
        (("dispute_policy", "arbiter_ids"), 1),
        (("confirmation_policy", "funding_confirmations"), 0),
        (("metadata_hash",), 1),
    ):
        broken = strict_loads(canonical_json(terms))
        cursor = broken
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        with pytest.raises((ValidationError, StateError)):
            adapter.terms_from_canonical(broken)
    payload = strict_loads(canonical_json(escrow.record.proposal.chain_payload.to_canonical()))
    for path, value in (
        (("utxos",), 1),
        (("tx",), "00"),
        (("psbt",), "bad"),
        (("required_approvers",), 1),
        (("approver_threshold",), 0),
        (("maturity",), {"confirmations": -1}),
    ):
        broken = strict_loads(canonical_json(payload))
        cursor = broken
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        with pytest.raises(ValidationError):
            adapter.chain_payload_from_canonical(broken)


def test_evm_canonical_rejects_bad_terms_and_payload() -> None:
    clock, escrow, store = evm.funded()
    adapter = EvmAdapter()
    terms = escrow.terms.to_canonical()
    for path, value in (
        (("chain", "kind"), "bitcoin"),
        (("chain", "safe", "owners"), 1),
        (("chain", "safe", "deployment"), {"bad": 1}),
        (("asset",), 1),
        (("signers",), 1),
        (("signers", 0, "key"), 1),
        (("buyer_payout", "address"), 1),
    ):
        broken = strict_loads(canonical_json(terms))
        cursor = broken
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        with pytest.raises((ValidationError, StateError)):
            adapter.terms_from_canonical(broken)
    proposal = escrow.propose_release(SignerId("buyer"), EvmReleaseParams(7))
    payload = json.loads(json.dumps(proposal.plan.chain_payload.to_canonical()))
    for path, value in (
        (("safe", "owners"), 1),
        (("asset",), 1),
        (("safe_tx", "to"), 1),
        (("required_owners",), 1),
        (("arbiter_owners",), 1),
        (("approver_threshold",), 0),
    ):
        broken = strict_loads(canonical_json(payload))
        cursor = broken
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        with pytest.raises(ValidationError):
            adapter.chain_payload_from_canonical(broken)


def test_new_record_validation_branches() -> None:
    from multisig_escrow.fsm.record import SettlementRecord

    with pytest.raises(ValidationError):
        SettlementRecord(
            b"\x01" * 32,
            b"\x02" * 32,
            1,
            datetime(2026, 1, 1, tzinfo=UTC),
            approver_ids=(object(),),
        )  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        SettlementRecord(
            b"\x01" * 32,
            b"\x02" * 32,
            1,
            datetime(2026, 1, 1, tzinfo=UTC),
            approver_ids=(SignerId("buyer"), SignerId("buyer")),
        )
    with pytest.raises(ValidationError):
        SettlementRecord(
            b"\x01" * 32,
            b"\x02" * 32,
            1,
            datetime(2026, 1, 1, tzinfo=UTC),
            policy=object(),
        )  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        SettlementRecord(
            b"\x01" * 32,
            b"\x02" * 32,
            1,
            datetime(2026, 1, 1, tzinfo=UTC),
            origin_status="bad",
        )  # type: ignore[arg-type]


def test_evm_raw_parser_invalid_shapes() -> None:
    from multisig_escrow.core import VerificationError
    from multisig_escrow.evm.verify import _outer_data

    with pytest.raises(VerificationError):
        _outer_data(b"")
    with pytest.raises(VerificationError):
        _outer_data(b"\xc1\x00")
    with pytest.raises(VerificationError):
        _outer_data(b"\x01\xc1\x00")
