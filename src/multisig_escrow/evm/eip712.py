from __future__ import annotations

from dataclasses import dataclass

from ..core.amounts import MAX_UINT256
from ..core.errors import DependencyError, ValidationError
from ..core.validation import require_int
from .addresses import EvmAddress
from .safe import SafeAccount, SafeTx

try:
    from eth_abi.abi import encode
except ImportError as exc:
    raise DependencyError("eth-abi") from exc

try:
    from eth_utils.crypto import keccak
except ImportError as exc:
    raise DependencyError("eth-utils") from exc

EIP712_DOMAIN_TYPE = "EIP712Domain(uint256 chainId,address verifyingContract)"
SAFE_TX_TYPE = (
    "SafeTx(address to,uint256 value,bytes data,uint8 operation,"
    "uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,"
    "address refundReceiver,uint256 nonce)"
)
EIP712_DOMAIN_TYPEHASH = keccak(text=EIP712_DOMAIN_TYPE)
SAFE_TX_TYPEHASH = keccak(text=SAFE_TX_TYPE)
_DOMAIN_TYPES = ("bytes32", "uint256", "address")
_SAFE_TX_TYPES = (
    "bytes32",
    "address",
    "uint256",
    "bytes32",
    "uint8",
    "uint256",
    "uint256",
    "uint256",
    "address",
    "address",
    "uint256",
)


@dataclass(frozen=True, slots=True)
class Eip712Domain:
    chain_id: int
    verifying_contract: EvmAddress

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "chain_id",
            require_int(self.chain_id, "chain id", 1, MAX_UINT256),
        )
        if not isinstance(self.verifying_contract, EvmAddress):
            raise ValidationError("domain contract")
        if self.verifying_contract.is_zero():
            raise ValidationError("domain zero")

    @classmethod
    def from_safe(cls, safe: SafeAccount) -> Eip712Domain:
        if not isinstance(safe, SafeAccount):
            raise ValidationError("safe account")
        safe.validate()
        return cls(safe.chain_id, safe.address)

    def separator(self) -> bytes:
        return domain_separator(self)

    def to_canonical(self) -> dict[str, object]:
        return {
            "chain_id": self.chain_id,
            "verifying_contract": self.verifying_contract.to_canonical(),
        }


def domain_separator(domain: Eip712Domain) -> bytes:
    if not isinstance(domain, Eip712Domain):
        raise ValidationError("domain")
    return keccak(
        encode(
            _DOMAIN_TYPES,
            [
                EIP712_DOMAIN_TYPEHASH,
                domain.chain_id,
                domain.verifying_contract.value,
            ],
        )
    )


def safe_tx_struct_hash(tx: SafeTx) -> bytes:
    if not isinstance(tx, SafeTx):
        raise ValidationError("safe tx")
    return keccak(
        encode(
            _SAFE_TX_TYPES,
            [
                SAFE_TX_TYPEHASH,
                tx.to.value,
                tx.value,
                keccak(tx.data),
                tx.operation,
                tx.safe_tx_gas,
                tx.base_gas,
                tx.gas_price,
                tx.gas_token.value,
                tx.refund_receiver.value,
                tx.nonce,
            ],
        )
    )


def safe_tx_hash(domain: Eip712Domain, tx: SafeTx) -> bytes:
    if not isinstance(domain, Eip712Domain):
        raise ValidationError("domain")
    if not isinstance(tx, SafeTx):
        raise ValidationError("safe tx")
    return keccak(b"\x19\x01" + domain_separator(domain) + safe_tx_struct_hash(tx))


def digest(domain: Eip712Domain, tx: SafeTx) -> bytes:
    return safe_tx_hash(domain, tx)


__all__ = [
    "EIP712_DOMAIN_TYPE",
    "EIP712_DOMAIN_TYPEHASH",
    "SAFE_TX_TYPE",
    "SAFE_TX_TYPEHASH",
    "Eip712Domain",
    "digest",
    "domain_separator",
    "safe_tx_hash",
    "safe_tx_struct_hash",
]
