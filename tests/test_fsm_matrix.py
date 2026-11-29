from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from multisig_escrow.core import SignerId
from multisig_escrow.core.errors import TransitionError
from multisig_escrow.fsm import (
    Abandon,
    Approve,
    Broadcast,
    Cancel,
    Confirm,
    EscrowRecord,
    Expire,
    Fund,
    OpenDispute,
    ProposeRefund,
    ProposeRelease,
    SettlementAction,
    SettlementPath,
    Status,
    apply,
    check,
)
from tests.fsm_fakes import (
    approval,
    at,
    base_terms,
    broadcast,
    broadcast_record,
    cancelled,
    confirm,
    disputed,
    expired,
    funded,
    funding,
    pending,
    proposal,
    ready,
    refunded,
    released,
)


def _record(status: Status) -> EscrowRecord:
    if status is Status.DRAFT:
        return EscrowRecord.new(base_terms(), at(0))
    if status is Status.FUNDED:
        return funded()
    if status is Status.DISPUTED:
        return disputed()
    if status is Status.RELEASE_PENDING:
        return pending()
    if status is Status.RELEASE_READY:
        return ready()
    if status is Status.RELEASE_BROADCAST:
        return broadcast_record()
    if status is Status.REFUND_PENDING:
        return pending(action=SettlementAction.REFUND)
    if status is Status.REFUND_READY:
        return ready(action=SettlementAction.REFUND)
    if status is Status.REFUND_BROADCAST:
        return broadcast_record(action=SettlementAction.REFUND)
    if status is Status.EXPIRED:
        return expired()
    if status is Status.RELEASED:
        return released()
    if status is Status.REFUNDED:
        return refunded()
    if status is Status.CANCELLED:
        return cancelled()
    raise AssertionError(status)


def _event(name: str, record: EscrowRecord, now: datetime) -> object:
    if name == "fund":
        return funding(record, now)
    if name == "cancel":
        return Cancel(SignerId("buyer"))
    if name == "expire":
        return Expire()
    if name == "dispute":
        return OpenDispute(SignerId("buyer"), b"\x88" * 32)
    if name == "release":
        return proposal(record, SettlementAction.RELEASE, SettlementPath.PRIMARY)
    if name == "refund":
        return proposal(record, SettlementAction.REFUND, SettlementPath.PRIMARY)
    if name.startswith("approve"):
        if record.proposal is None:
            return Approve(object())  # type: ignore[arg-type]
        return approval(record, name.removeprefix("approve_"))
    if name == "abandon":
        return Abandon(SignerId("buyer"))
    if name == "broadcast":
        if record.proposal is None:
            return Broadcast(object())  # type: ignore[arg-type]
        return broadcast(record)
    if name == "confirm":
        if record.broadcast is None:
            return Confirm(b"\x00" * 32, 1)
        return confirm(record)
    raise AssertionError(name)


EVENTS = {
    "fund": Fund,
    "cancel": Cancel,
    "expire": Expire,
    "dispute": OpenDispute,
    "release": ProposeRelease,
    "refund": ProposeRefund,
    "approve_buyer": Approve,
    "approve_seller": Approve,
    "approve_arbiter": Approve,
    "abandon": Abandon,
    "broadcast": Broadcast,
    "confirm": Confirm,
}

ALLOWED: dict[Status, set[str]] = {
    Status.DRAFT: {"fund", "cancel", "expire"},
    Status.FUNDED: {"dispute", "release", "refund", "expire"},
    Status.DISPUTED: {"release", "refund", "expire"},
    Status.RELEASE_PENDING: {
        "approve_buyer",
        "approve_seller",
        "approve_arbiter",
        "abandon",
        "expire",
    },
    Status.RELEASE_READY: {"broadcast"},
    Status.RELEASE_BROADCAST: {"confirm"},
    Status.REFUND_PENDING: {
        "approve_buyer",
        "approve_seller",
        "approve_arbiter",
        "abandon",
        "expire",
    },
    Status.REFUND_READY: {"broadcast"},
    Status.REFUND_BROADCAST: {"confirm"},
    Status.EXPIRED: {"refund"},
    Status.RELEASED: set(),
    Status.REFUNDED: set(),
    Status.CANCELLED: set(),
}


def _dummy(name: str) -> object:
    if name == "fund":
        return Fund(object())  # type: ignore[arg-type]
    if name == "cancel":
        return Cancel(SignerId("buyer"))
    if name == "expire":
        return Expire()
    if name == "dispute":
        return OpenDispute(SignerId("buyer"), b"\x00" * 32)
    if name in {"release", "refund"}:
        return (ProposeRelease if name == "release" else ProposeRefund)(SignerId("buyer"), object())  # type: ignore[arg-type]
    if name.startswith("approve"):
        return Approve(object())  # type: ignore[arg-type]
    if name == "abandon":
        return Abandon(SignerId("buyer"))
    if name == "broadcast":
        return Broadcast(object())  # type: ignore[arg-type]
    if name == "confirm":
        return Confirm(b"\x00" * 32, 1)
    raise AssertionError(name)


def test_status_matrix_is_complete() -> None:
    assert set(ALLOWED) == set(Status)


@pytest.mark.parametrize("status", list(Status))
def test_disallowed_events_rejected(status: Status) -> None:
    record = _record(status)
    now = record.updated_at + timedelta(seconds=1)
    for name in EVENTS:
        if name in ALLOWED[status]:
            continue
        with pytest.raises(TransitionError):
            apply(record, _dummy(name), now)  # type: ignore[arg-type]


@given(
    st.lists(
        st.sampled_from(
            [
                "fund",
                "cancel",
                "expire",
                "dispute",
                "release",
                "refund",
                "approve_buyer",
                "approve_seller",
                "approve_arbiter",
                "abandon",
                "broadcast",
                "confirm",
            ]
        ),
        max_size=20,
    )
)
@settings(max_examples=80, deadline=None)
def test_random_event_sequences_preserve_invariants(names: list[str]) -> None:
    record = EscrowRecord.new(base_terms(timelock=True), at(0))
    now = at(0)
    for name in names:
        now += timedelta(seconds=1)
        event = _event(name, record, now)
        try:
            candidate = apply(record, event, now)  # type: ignore[arg-type]
        except TransitionError:
            candidate = None
        if candidate is None:
            continue
        record = candidate
        check(record)
        if record.status in {Status.RELEASED, Status.REFUNDED, Status.CANCELLED}:
            for later in names:
                with pytest.raises(TransitionError):
                    apply(record, _dummy(later), now + timedelta(seconds=1))  # type: ignore[arg-type]
            break
