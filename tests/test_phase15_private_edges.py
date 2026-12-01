from __future__ import annotations

from dataclasses import replace

import pytest

from multisig_escrow import (
    DisputePolicy,
    EscrowRecord,
    QuorumPolicy,
    SignerId,
    StateError,
    Status,
    ValidationError,
    VerificationError,
)
from multisig_escrow.core.protocol import ChainReader
from multisig_escrow.evm import (
    EvmAddress,
    EvmTransaction,
    NativeAsset,
    SafeFundingTarget,
)
from multisig_escrow.evm.verify import _outer_data, verify_safe_transfer
from multisig_escrow.facade import (
    _state_bool,
    _state_bytes,
    _state_policy,
    _state_time,
)
from multisig_escrow.fsm import check, serialize
from multisig_escrow.fsm.machine import _arbiter_ok, _confirm
from tests import fsm_fakes
from tests import test_facade_evm as evm


def _rlp(value):
    if isinstance(value, list):
        body = b"".join(_rlp(item) for item in value)
        if len(body) <= 55:
            return bytes([0xC0 + len(body)]) + body
        size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
        return bytes([0xF7 + len(size)]) + size + body
    if isinstance(value, int):
        value = b"" if value == 0 else value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(value) == 1 and value[0] < 0x80:
        return value
    if len(value) <= 55:
        return bytes([0x80 + len(value)]) + value
    size = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(size)]) + size + value


def test_core_roles_and_funding_edges() -> None:
    with pytest.raises(ValidationError):
        QuorumPolicy(2, "bad")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        QuorumPolicy(2, (object(),))  # type: ignore[arg-type]
    address = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    with pytest.raises(ValidationError):
        SafeFundingTarget(address, 1, object(), 1, 1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        SafeFundingTarget(address, 1, NativeAsset(2), 1, 1)


def test_evm_transaction_and_state_helpers() -> None:
    address = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    with pytest.raises(ValidationError):
        EvmTransaction(EvmAddress.zero(), 0, b"")
    assert EvmTransaction(address, 0, b"x" * (64 * 1024 + 1))
    with pytest.raises(ValidationError):
        EvmTransaction(address, 0, b"x" * (64 * 1024 + 65_000 + 4097))
    with pytest.raises(ValidationError):
        EvmTransaction(address, 0, b"", gas=0)
    assert EvmTransaction(address, 0, b"").to_canonical()["value"] == 0
    with pytest.raises(ValidationError):
        _state_bool(1, "x")
    with pytest.raises(ValidationError):
        _state_bytes("x", "x")
    with pytest.raises(ValidationError):
        _state_bytes({"$bytes": "zz"}, "x")
    with pytest.raises(ValidationError):
        _state_time("x", "x")
    with pytest.raises(ValidationError):
        _state_policy({"threshold": 2, "allowed": 1}, "x")
    assert ChainReader


def test_outer_data_rlp_edges() -> None:
    safe = EvmAddress.parse("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed")
    data = b"\x6a\x76\x12\x02" + b"\x00" * 4
    for raw in (
        b"",
        b"\x80",
        b"\xb8",
        b"\xb8\x01\x00",
        b"\xc1\x00",
        b"\xf8\x01\x00",
        b"\xf9",
        b"\x01\xc0",
        b"\x02\xc0",
    ):
        with pytest.raises(VerificationError):
            _outer_data(raw)
    with pytest.raises(VerificationError):
        _outer_data(_rlp([0, 1, 21_000, b"\x00" * 20, 0, data, 27, 1]), safe)
    with pytest.raises(VerificationError):
        _outer_data(_rlp([0, 1, 21_000, b"\x00" * 19, 0, data, 27, 1, 1]), safe)
    with pytest.raises(VerificationError):
        _outer_data(_rlp([0, 1, 21_000, safe.to_bytes(), 1, data, 27, 1, 1]), safe)
    with pytest.raises(VerificationError):
        _outer_data(_rlp([0, 1, 21_000, safe.to_bytes(), 0, b"\x00" * 4, 27, 1, 1]), safe)
    with pytest.raises(VerificationError):
        _outer_data(_rlp([0, 1, 21_000, safe.to_bytes(), 0, data, 27, 1, 1]), EvmAddress.zero())
    assert _outer_data(_rlp([0, 1, 21_000, safe.to_bytes(), 0, data, 27, 1, 1]), safe) == data


def test_evm_plan_default_policy() -> None:
    clock, ev, store, proposal = evm.ready()
    final = ev.finalize()
    result = verify_safe_transfer(proposal.plan.chain_payload, final.calldata, ())
    assert result.policy_quorum is True


def test_arbiter_and_confirm_defensive_branches() -> None:
    record = fsm_fakes.pending()
    assert record.proposal is not None
    policy = DisputePolicy(True, True, (SignerId("arbiter"),))
    broken = replace(record, terms=replace(record.terms, dispute_policy=policy))
    assert _arbiter_ok(broken, Status.DISPUTED) is False
    broadcast = fsm_fakes.broadcast_record()
    broken = replace(broadcast, proposal=None)
    with pytest.raises(StateError):
        _confirm(broken, fsm_fakes.confirm(broadcast), fsm_fakes.at(6))


def test_serialize_optional_records() -> None:
    record = fsm_fakes.funded()
    text = record.to_json()
    assert record == EscrowRecord.from_json(text, _DummyAdapter(record.terms))
    disputed = fsm_fakes.disputed()
    assert disputed == EscrowRecord.from_json(
        disputed.to_json(), _DummyAdapter(disputed.terms)
    )
    with pytest.raises(ValidationError):
        serialize._bytes_field("zz", "raw")
    with pytest.raises(ValidationError):
        serialize._bytes_field("0", "raw")
    with pytest.raises(ValidationError):
        serialize._bool(1, "flag")
    with pytest.raises(ValidationError):
        serialize._policy({"threshold": 2, "allowed": []}, "recovery")


class _DummyAdapter:
    def __init__(self, terms):
        self.terms = terms

    def validate_terms(self, terms):
        return None

    def terms_from_canonical(self, value):
        return self.terms

    def chain_payload_from_canonical(self, value):
        return {}


def test_settlement_record_optional_policy() -> None:
    record = fsm_fakes.released()
    assert record.settlement is not None
    broken = replace(record.settlement, policy=None, approver_ids=())
    with pytest.raises(StateError):
        check(replace(record, settlement=broken))
    with pytest.raises(StateError):
        _confirm(
            replace(fsm_fakes.broadcast_record(), proposal=None),
            fsm_fakes.confirm(fsm_fakes.broadcast_record()),
            fsm_fakes.at(6),
        )
