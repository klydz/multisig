from __future__ import annotations

from enum import StrEnum


class Status(StrEnum):
    DRAFT = "draft"
    FUNDED = "funded"
    DISPUTED = "disputed"
    RELEASE_PENDING = "release_pending"
    RELEASE_READY = "release_ready"
    RELEASE_BROADCAST = "release_broadcast"
    REFUND_PENDING = "refund_pending"
    REFUND_READY = "refund_ready"
    REFUND_BROADCAST = "refund_broadcast"
    EXPIRED = "expired"
    RELEASED = "released"
    REFUNDED = "refunded"
    CANCELLED = "cancelled"


class SettlementAction(StrEnum):
    RELEASE = "release"
    REFUND = "refund"


class SettlementPath(StrEnum):
    PRIMARY = "primary"
    TIMELOCK = "timelock"


TERMINAL = frozenset({Status.RELEASED, Status.REFUNDED, Status.CANCELLED})
PENDING = frozenset({Status.RELEASE_PENDING, Status.REFUND_PENDING})
READY = frozenset({Status.RELEASE_READY, Status.REFUND_READY})
BROADCAST = frozenset({Status.RELEASE_BROADCAST, Status.REFUND_BROADCAST})
SETTLING = PENDING | READY | BROADCAST
RELEASE_STATES = frozenset(
    {
        Status.RELEASE_PENDING,
        Status.RELEASE_READY,
        Status.RELEASE_BROADCAST,
        Status.RELEASED,
    }
)
REFUND_STATES = frozenset(
    {
        Status.REFUND_PENDING,
        Status.REFUND_READY,
        Status.REFUND_BROADCAST,
        Status.REFUNDED,
    }
)


def is_terminal(status: Status) -> bool:
    return status in TERMINAL


def is_pending(status: Status) -> bool:
    return status in PENDING


def is_ready(status: Status) -> bool:
    return status in READY


def is_broadcast(status: Status) -> bool:
    return status in BROADCAST


__all__ = [
    "BROADCAST",
    "PENDING",
    "READY",
    "REFUND_STATES",
    "RELEASE_STATES",
    "SETTLING",
    "TERMINAL",
    "SettlementAction",
    "SettlementPath",
    "Status",
    "is_broadcast",
    "is_pending",
    "is_ready",
    "is_terminal",
]
