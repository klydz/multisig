from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

from .addresses import EvmAddress
from .assets import Erc20Asset, NativeAsset
from .safe import SafeAccount, SafeTx


@dataclass(frozen=True, slots=True)
class SafeTransferPlan:
    safe: SafeAccount
    asset: NativeAsset | Erc20Asset
    to: EvmAddress
    amount: int
    nonce: int
    safe_tx: SafeTx
    required_owners: frozenset[EvmAddress] | None = None
    approver_threshold: int | None = None
    arbiter_owners: frozenset[EvmAddress] | None = None

    @property
    def signing_hash(self) -> bytes:
        from .verify import _check_plan, _expected_digest

        return _expected_digest(_check_plan(self))

    def approval_bytes(self, approvals: object) -> bytes:
        from .signatures import approval_bytes

        return approval_bytes(self.safe, self.signing_hash, cast(Any, approvals))

    def execution_calldata(self, approvals: object) -> bytes:
        from .calldata import encode_exec_transaction

        return encode_exec_transaction(self.safe_tx, self.approval_bytes(approvals))

    def outer_transaction(self, approvals: object) -> object:
        from .safe import EvmTransaction

        return EvmTransaction(self.safe.address, 0, self.execution_calldata(approvals))

    def to_canonical(self) -> dict[str, object]:
        return {
            "kind": "evm",
            "safe": self.safe.to_canonical(),
            "asset": self.asset.to_canonical(),
            "to": self.to.to_canonical(),
            "amount": self.amount,
            "nonce": self.nonce,
            "safe_tx": self.safe_tx.to_canonical(),
            "required_owners": None
            if self.required_owners is None
            else [item.value for item in sorted(self.required_owners, key=lambda x: x.to_bytes())],
            "approver_threshold": self.approver_threshold,
            "arbiter_owners": None
            if self.arbiter_owners is None
            else [item.value for item in sorted(self.arbiter_owners, key=lambda x: x.to_bytes())],
        }


__all__ = ["SafeTransferPlan"]
