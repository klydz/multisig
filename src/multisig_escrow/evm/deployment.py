from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import cast

from ..core.amounts import MAX_UINT256
from ..core.errors import DependencyError, ValidationError
from ..core.validation import require_bytes, require_int, require_sequence
from .addresses import EvmAddress
from .safe import SafeVersion

try:
    from eth_abi.abi import encode
except ImportError as exc:
    raise DependencyError("eth-abi") from exc

try:
    from eth_utils.address import to_checksum_address
except ImportError as exc:
    raise DependencyError("eth-utils") from exc

try:
    from eth_utils.crypto import keccak
except ImportError as exc:
    raise DependencyError("eth-utils") from exc

_SETUP_SIGNATURE = (
    "setup(address[],uint256,address,bytes,address,address,uint256,address)"
)
_SETUP_SELECTOR = keccak(text=_SETUP_SIGNATURE)[:4]
_CREATE_PROXY_SIGNATURE = "createProxyWithNonce(address,bytes,uint256)"
_CREATE_PROXY_SELECTOR = keccak(text=_CREATE_PROXY_SIGNATURE)[:4]
_SETUP_TYPES = (
    "address[]",
    "uint256",
    "address",
    "bytes",
    "address",
    "address",
    "uint256",
    "address",
)
_CREATE_PROXY_TYPES = ("address", "bytes", "uint256")
_SALT_LENGTH = 32
_OWNERS_MAX = 1000
_CODE_MAX = 1024 * 1024


def generate_salt_nonce() -> bytes:
    return secrets.token_bytes(_SALT_LENGTH)


@dataclass(frozen=True, slots=True)
class SafeSetupCall:
    to: EvmAddress
    value: int
    data: bytes
    predicted_address: EvmAddress

    def __post_init__(self) -> None:
        if not isinstance(self.to, EvmAddress) or self.to.is_zero():
            raise ValidationError("setup to")
        require_int(self.value, "setup value", 0, 0)
        require_bytes(self.data, "setup data", minimum=1, maximum=_CODE_MAX)
        if not isinstance(self.predicted_address, EvmAddress):
            raise ValidationError("setup address")
        if self.predicted_address.is_zero():
            raise ValidationError("setup zero")

    def to_canonical(self) -> dict[str, object]:
        return {
            "to": self.to.to_canonical(),
            "value": self.value,
            "data": self.data.hex(),
            "predicted_address": self.predicted_address.to_canonical(),
        }


@dataclass(frozen=True, slots=True)
class SafeDeployment:
    chain_id: int
    factory: EvmAddress
    singleton: EvmAddress
    proxy_creation_code: bytes
    fallback_handler: EvmAddress
    version: SafeVersion

    def __post_init__(self) -> None:
        chain_id = require_int(self.chain_id, "chain id", 1, MAX_UINT256)
        if not isinstance(self.factory, EvmAddress) or self.factory.is_zero():
            raise ValidationError("factory")
        if not isinstance(self.singleton, EvmAddress) or self.singleton.is_zero():
            raise ValidationError("singleton")
        require_bytes(
            self.proxy_creation_code,
            "proxy code",
            minimum=1,
            maximum=_CODE_MAX,
        )
        if not isinstance(self.fallback_handler, EvmAddress):
            raise ValidationError("fallback handler")
        if not isinstance(self.version, SafeVersion):
            raise ValidationError("safe version")
        object.__setattr__(self, "chain_id", chain_id)

    def _owners(self, owners: object, threshold: object) -> tuple[EvmAddress, ...]:
        items = require_sequence(owners, "owners", 2, _OWNERS_MAX)
        out: list[EvmAddress] = []
        seen: set[str] = set()
        for owner in items:
            if not isinstance(owner, EvmAddress) or owner.is_zero():
                raise ValidationError("owner")
            key = owner.value.lower()
            if key in seen:
                raise ValidationError("owner duplicate")
            seen.add(key)
            out.append(owner)
        require_int(threshold, "threshold", 2, len(out))
        out.sort(key=lambda owner: owner.to_bytes())
        return tuple(out)

    def _initializer(self, owners: object, threshold: object) -> bytes:
        normalized = self._owners(owners, threshold)
        count = require_int(threshold, "threshold", 2, len(normalized))
        zero = EvmAddress.zero()
        body = encode(
            _SETUP_TYPES,
            [
                [owner.value for owner in normalized],
                count,
                zero.value,
                b"",
                self.fallback_handler.value,
                zero.value,
                0,
                zero.value,
            ],
        )
        return _SETUP_SELECTOR + body

    def _salt(self, salt_nonce: object, initializer: bytes) -> bytes:
        raw = require_bytes(salt_nonce, "salt nonce", _SALT_LENGTH, _SALT_LENGTH)
        return keccak(keccak(initializer) + raw)

    def predict_address(
        self,
        owners: tuple[EvmAddress, ...],
        threshold: int,
        salt_nonce: bytes,
    ) -> EvmAddress:
        initializer = self._initializer(owners, threshold)
        salt = self._salt(salt_nonce, initializer)
        deployment = self.proxy_creation_code + encode(
            ("address",),
            [self.singleton.value],
        )
        raw = keccak(
            b"\xff"
            + self.factory.to_bytes()
            + salt
            + keccak(deployment)
        )[12:]
        try:
            checksum = cast(str, to_checksum_address("0x" + raw.hex()))
        except (ValueError, TypeError) as exc:
            raise ValidationError("create2 address") from exc
        return EvmAddress.parse(checksum)

    def build_setup_call(
        self,
        owners: tuple[EvmAddress, ...],
        threshold: int,
        salt_nonce: bytes,
    ) -> SafeSetupCall:
        initializer = self._initializer(owners, threshold)
        raw_salt = require_bytes(salt_nonce, "salt nonce", _SALT_LENGTH, _SALT_LENGTH)
        salt = int.from_bytes(raw_salt, "big")
        data = _CREATE_PROXY_SELECTOR + encode(
            _CREATE_PROXY_TYPES,
            [self.singleton.value, initializer, salt],
        )
        return SafeSetupCall(
            to=self.factory,
            value=0,
            data=data,
            predicted_address=self.predict_address(owners, threshold, raw_salt),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "chain_id": self.chain_id,
            "factory": self.factory.to_canonical(),
            "singleton": self.singleton.to_canonical(),
            "proxy_creation_code": self.proxy_creation_code.hex(),
            "fallback_handler": self.fallback_handler.to_canonical(),
            "version": self.version.value,
        }


__all__ = ["SafeDeployment", "SafeSetupCall", "generate_salt_nonce"]
