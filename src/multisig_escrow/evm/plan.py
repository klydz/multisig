from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

from ..core.amounts import MAX_UINT256
from ..core.errors import ValidationError
from ..core.validation import require_int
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

    def __post_init__(self) -> None:
        if not isinstance(self.safe, SafeAccount):
            raise ValidationError("plan safe")
        if not isinstance(self.asset, (NativeAsset, Erc20Asset)):
            raise ValidationError("plan asset")
        if self.asset.chain_id != self.safe.chain_id:
            raise ValidationError("plan asset chain")
        if not isinstance(self.to, EvmAddress) or self.to.is_zero():
            raise ValidationError("plan recipient")
        require_int(self.amount, "plan amount", 1, MAX_UINT256)
        require_int(self.nonce, "plan nonce", 0, MAX_UINT256)
        if not isinstance(self.safe_tx, SafeTx):
            raise ValidationError("plan safe tx")
        if self.required_owners is not None:
            if not isinstance(self.required_owners, frozenset):
                raise ValidationError("plan owners")
            for owner in self.required_owners:
                if not isinstance(owner, EvmAddress):
                    raise ValidationError("plan owners")
        if self.approver_threshold is not None:
            require_int(self.approver_threshold, "plan threshold", 1, 1000)
        if self.arbiter_owners is not None:
            if not isinstance(self.arbiter_owners, frozenset):
                raise ValidationError("plan arbiters")
            for owner in self.arbiter_owners:
                if not isinstance(owner, EvmAddress):
                    raise ValidationError("plan arbiters")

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
