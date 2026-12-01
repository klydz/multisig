from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING

from ..core.amounts import MAX_UINT256
from ..core.capabilities import ChainFamily
from ..core.errors import ValidationError
from ..core.validation import require_bytes, require_int, require_sequence, require_str
from .addresses import EvmAddress

if TYPE_CHECKING:
    from .deployment import SafeDeployment

_OWNERS_MAX = 1000
_NAME_MAX = 64
_DATA_MAX = 64 * 1024
_SIGNATURES_MAX = 65 * 1000
_TRANSACTION_DATA_MAX = _DATA_MAX + _SIGNATURES_MAX + 4096


class SafeVersion(StrEnum):
    V1_3_0 = "1.3.0"
    V1_4_1 = "1.4.1"


@dataclass(frozen=True, slots=True)
class EvmTransaction:
    to: EvmAddress
    value: int
    data: bytes
    gas: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.to, EvmAddress) or self.to.is_zero():
            raise ValidationError("transaction to")
        object.__setattr__(
            self, "value", require_int(self.value, "transaction value", 0, MAX_UINT256)
        )
        object.__setattr__(
            self,
            "data",
            require_bytes(
                self.data,
                "transaction data",
                minimum=0,
                maximum=_TRANSACTION_DATA_MAX,
            ),
        )
        if self.gas is not None:
            object.__setattr__(
                self, "gas", require_int(self.gas, "transaction gas", 1, MAX_UINT256)
            )

    def to_canonical(self) -> dict[str, object]:
        return {
            "to": self.to.to_canonical(),
            "value": self.value,
            "data": self.data.hex(),
            "gas": self.gas,
        }


@dataclass(frozen=True, slots=True)
class SafeTx:
    to: EvmAddress
    value: int
    data: bytes
    operation: int = 0
    safe_tx_gas: int = 0
    base_gas: int = 0
    gas_price: int = 0
    gas_token: EvmAddress = EvmAddress.zero()
    refund_receiver: EvmAddress = EvmAddress.zero()
    nonce: int = 0

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not isinstance(self.to, EvmAddress):
            raise ValidationError("safe tx to")
        if self.to.is_zero():
            raise ValidationError("safe tx zero")
        value = require_int(self.value, "safe tx value", 0, MAX_UINT256)
        data = require_bytes(self.data, "safe tx data", minimum=0, maximum=_DATA_MAX)
        operation = require_int(self.operation, "operation", 0, 0)
        safe_tx_gas = require_int(self.safe_tx_gas, "safe tx gas", 0, 0)
        base_gas = require_int(self.base_gas, "base gas", 0, 0)
        gas_price = require_int(self.gas_price, "gas price", 0, 0)
        nonce = require_int(self.nonce, "nonce", 0, MAX_UINT256)
        gas_token = self.gas_token
        refund_receiver = self.refund_receiver
        if not isinstance(gas_token, EvmAddress) or not gas_token.is_zero():
            raise ValidationError("gas token")
        if not isinstance(refund_receiver, EvmAddress) or not refund_receiver.is_zero():
            raise ValidationError("refund receiver")
        object.__setattr__(self, "value", value)
        object.__setattr__(self, "data", data)
        object.__setattr__(self, "operation", operation)
        object.__setattr__(self, "safe_tx_gas", safe_tx_gas)
        object.__setattr__(self, "base_gas", base_gas)
        object.__setattr__(self, "gas_price", gas_price)
        object.__setattr__(self, "gas_token", gas_token)
        object.__setattr__(self, "refund_receiver", refund_receiver)
        object.__setattr__(self, "nonce", nonce)

    def to_canonical(self) -> dict[str, object]:
        return {
            "to": self.to.to_canonical(),
            "value": self.value,
            "data": self.data.hex(),
            "operation": self.operation,
            "safe_tx_gas": self.safe_tx_gas,
            "base_gas": self.base_gas,
            "gas_price": self.gas_price,
            "gas_token": self.gas_token.to_canonical(),
            "refund_receiver": self.refund_receiver.to_canonical(),
            "nonce": self.nonce,
        }


@dataclass(frozen=True, slots=True)
class SafeAccount:
    address: EvmAddress
    chain_id: int
    owners: tuple[EvmAddress, ...]
    threshold: int
    version: SafeVersion
    deployment: SafeDeployment | None = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not isinstance(self.address, EvmAddress):
            raise ValidationError("safe address")
        if self.address.is_zero():
            raise ValidationError("safe zero")
        chain_id = require_int(self.chain_id, "chain id", 1, MAX_UINT256)
        owners = require_sequence(self.owners, "owners", 2, _OWNERS_MAX)
        normalized: list[EvmAddress] = []
        seen: set[str] = set()
        for owner in owners:
            if not isinstance(owner, EvmAddress):
                raise ValidationError("owner address")
            if owner.is_zero():
                raise ValidationError("owner zero")
            key = owner.value.lower()
            if key in seen:
                raise ValidationError("owner duplicate")
            seen.add(key)
            normalized.append(owner)
        threshold = require_int(self.threshold, "threshold", 2, len(normalized))
        if not isinstance(self.version, SafeVersion):
            raise ValidationError("safe version")
        if self.deployment is not None:
            method = getattr(self.deployment, "to_canonical", None)
            if not callable(method):
                raise ValidationError("safe deployment")
            deployment_chain = getattr(self.deployment, "chain_id", chain_id)
            if deployment_chain != chain_id:
                raise ValidationError("safe deployment")
            deployment_version = getattr(self.deployment, "version", self.version)
            if deployment_version != self.version:
                raise ValidationError("safe deployment")
        object.__setattr__(self, "chain_id", chain_id)
        object.__setattr__(self, "owners", tuple(normalized))
        object.__setattr__(self, "threshold", threshold)

    def build_native_transfer(
        self,
        to: EvmAddress,
        amount: int,
        nonce: int,
    ) -> object:
        from .assets import NativeAsset
        from .verify import SafeTransferPlan

        asset = NativeAsset(self.chain_id)
        asset.validate_amount(amount)
        tx = SafeTx(to, amount, b"", nonce=nonce)
        return SafeTransferPlan(self, asset, to, amount, nonce, tx)

    def build_erc20_transfer(
        self,
        token: EvmAddress,
        to: EvmAddress,
        amount: int,
        nonce: int,
        symbol: str = "ERC20",
        decimals: int = 18,
    ) -> object:
        from .assets import Erc20Asset
        from .calldata import encode_erc20_transfer
        from .verify import SafeTransferPlan

        data = encode_erc20_transfer(to, amount)
        tx = SafeTx(token, 0, data, nonce=nonce)
        asset = Erc20Asset(self.chain_id, token, symbol, decimals)
        return SafeTransferPlan(self, asset, to, amount, nonce, tx)

    def to_canonical(self) -> dict[str, object]:
        deployment = None
        if self.deployment is not None:
            method = getattr(self.deployment, "to_canonical", None)
            if callable(method):
                deployment = method()
        return {
            "address": self.address.to_canonical(),
            "chain_id": self.chain_id,
            "owners": [owner.to_canonical() for owner in self.owners],
            "threshold": self.threshold,
            "version": self.version.value,
            "deployment": deployment,
        }


@dataclass(frozen=True, slots=True)
class EvmChain:
    chain_id: int
    name: str
    safe: SafeAccount
    token_allowlist: frozenset[EvmAddress] | None = None

    def __post_init__(self) -> None:
        chain_id = require_int(self.chain_id, "chain id", 1, MAX_UINT256)
        name = require_str(self.name, "chain name", 1, _NAME_MAX, True)
        if not isinstance(self.safe, SafeAccount):
            raise ValidationError("safe account")
        self.safe.validate()
        if chain_id != self.safe.chain_id:
            raise ValidationError("chain safe")
        allowlist = self.token_allowlist
        if allowlist is not None:
            if not isinstance(allowlist, frozenset):
                try:
                    allowlist = frozenset(allowlist)
                except TypeError as exc:
                    raise ValidationError("token allowlist") from exc
            for token in allowlist:
                if not isinstance(token, EvmAddress) or token.is_zero():
                    raise ValidationError("token allowlist")
            object.__setattr__(self, "token_allowlist", allowlist)
        object.__setattr__(self, "chain_id", chain_id)
        object.__setattr__(self, "name", name)

    @property
    def kind(self) -> str:
        return "evm"

    @property
    def family(self) -> ChainFamily:
        return ChainFamily.EVM

    def to_canonical(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "chain_id": self.chain_id,
            "name": self.name,
            "safe": self.safe.to_canonical(),
            "token_allowlist": (
                None
                if self.token_allowlist is None
                else sorted(token.value for token in self.token_allowlist)
            ),
        }


__all__ = ["EvmChain", "EvmTransaction", "SafeAccount", "SafeTx", "SafeVersion"]
