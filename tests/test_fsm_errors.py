from __future__ import annotations

from dataclasses import replace

import pytest

from multisig_escrow.core import DisputePolicy, SignerId
from multisig_escrow.core.errors import PolicyError, StateError, TransitionError
from multisig_escrow.fsm import (
    Broadcast,
    Cancel,
    Confirm,
    EscrowRecord,
    OpenDispute,
    ProposeRefund,
    ProposeRelease,
    SettlementAction,
    SettlementPath,
    Status,
    apply,
)
from tests.fsm_fakes import (
    approval,
    at,
    base_terms,
    broadcast_record,
    funded,
    pending,
    plan,
    ready,
)


def test_actor_unknown() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    with pytest.raises(TransitionError):
        apply(record, Cancel(SignerId("ghost")), at(1))


def test_invalid_event_type() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    with pytest.raises(TransitionError):
        apply(record, object(), at(0))  # type: ignore[arg-type]


def test_invalid_record_type() -> None:
    with pytest.raises(StateError):
        apply(object(), Cancel(SignerId("buyer")), at(0))  # type: ignore[arg-type]


def test_terms_hash_mismatch() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    tampered = replace(record, terms_hash=b"\x00" * 32)
    with pytest.raises(StateError):
        apply(tampered, Cancel(SignerId("buyer")), at(1))


def test_validation_error_is_wrapped() -> None:
    record = EscrowRecord.new(base_terms(), at(0))
    record = funded()
    with pytest.raises(TransitionError):
        apply(record, OpenDispute(SignerId("buyer"), b"\x00"), at(2))


def test_plan_wrong_action_and_path() -> None:
    record = funded()
    base = plan(record, SettlementAction.RELEASE, SettlementPath.PRIMARY)
    with pytest.raises(TransitionError):
        apply(
            record,
            ProposeRelease(SignerId("buyer"), replace(base, action=SettlementAction.REFUND)),
            at(2),
        )
    with pytest.raises(TransitionError):
        apply(
            record,
            ProposeRelease(SignerId("buyer"), replace(base, path=SettlementPath.TIMELOCK)),
            at(2),
        )


def test_plan_bad_fields() -> None:
    record = funded()
    base = plan(record, SettlementAction.RELEASE, SettlementPath.PRIMARY)
    for change in (
        {"amount": record.terms.amount + 1},
        {"fee": 0},
        {"payload_hash": b"\x00"},
        {"expected_txid": b"\x00"},
        {"maturity_verified": 1},
        {"required_approvers": frozenset()},
        {"required_approvers": frozenset({SignerId("ghost")})},
        {"required_approvers": frozenset({"buyer"})},
        {"required_approvers": object()},
    ):
        with pytest.raises(TransitionError):
            apply(
                record,
                ProposeRelease(SignerId("buyer"), replace(base, **change)),
                at(2),
            )


def test_refund_bad_path() -> None:
    record = funded()
    base = plan(record, SettlementAction.REFUND, SettlementPath.PRIMARY)
    bad = replace(base, path="bad")
    with pytest.raises(TransitionError):
        apply(record, ProposeRefund(SignerId("buyer"), bad), at(2))


def test_dispute_without_required_arbiter() -> None:
    with pytest.raises(PolicyError):
        DisputePolicy(True, False, ())


def test_missing_proposal_and_broadcast() -> None:
    record = pending()
    event = approval(record, "buyer")
    broken = replace(record, proposal=None)
    with pytest.raises(StateError):
        apply(broken, event, at(3))
    ready_record = ready()
    no_proposal = replace(ready_record, proposal=None)
    with pytest.raises(StateError):
        apply(no_proposal, Broadcast(object()), at(5))  # type: ignore[arg-type]


def test_missing_broadcast() -> None:
    record = broadcast_record()
    assert record.status is Status.RELEASE_BROADCAST
    broken = replace(record, broadcast=None)
    with pytest.raises(StateError):
        apply(broken, Confirm(b"\x00" * 32, 1), at(6))
