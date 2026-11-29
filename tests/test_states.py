from __future__ import annotations

from multisig_escrow.fsm import Status, is_broadcast, is_pending, is_ready, is_terminal


def test_state_helpers() -> None:
    assert is_terminal(Status.RELEASED)
    assert not is_terminal(Status.FUNDED)
    assert is_pending(Status.RELEASE_PENDING)
    assert not is_pending(Status.RELEASE_READY)
    assert is_ready(Status.REFUND_READY)
    assert not is_ready(Status.REFUND_PENDING)
    assert is_broadcast(Status.RELEASE_BROADCAST)
    assert not is_broadcast(Status.RELEASED)
