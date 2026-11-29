from __future__ import annotations

from collections.abc import Sequence

from ..core.amounts import MAX_UINT256
from ..core.errors import DependencyError, SignatureError, ValidationError
from ..core.validation import require_int, require_sequence
from .addresses import EvmAddress
from .safe import SafeTx
from .signatures import SafeApproval, normalize_signature

try:
    from eth_abi.abi import decode, encode
except ImportError as exc:
    raise DependencyError("eth-abi") from exc

try:
    from eth_utils.crypto import keccak
except ImportError as exc:
    raise DependencyError("eth-utils") from exc

EXEC_TRANSACTION_SIGNATURE = (
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,"
    "address,address,bytes)"
)
ERC20_TRANSFER_SIGNATURE = "transfer(address,uint256)"
EXEC_TRANSACTION_SELECTOR = keccak(text=EXEC_TRANSACTION_SIGNATURE)[:4]
ERC20_TRANSFER_SELECTOR = keccak(text=ERC20_TRANSFER_SIGNATURE)[:4]
NATIVE_TRANSFER_DATA = b""

_EXEC_TYPES = (
    "address",
    "uint256",
    "bytes",
    "uint8",
    "uint256",
    "uint256",
    "uint256",
    "address",
    "address",
    "bytes",
)
_TRANSFER_TYPES = ("address", "uint256")
_SIGNATURE_LENGTH = 65


def encode_erc20_transfer(to: EvmAddress, amount: int) -> bytes:
    if not isinstance(to, EvmAddress):
        raise ValidationError("transfer to")
    if to.is_zero():
        raise ValidationError("transfer zero")
    value = require_int(amount, "amount", 1, MAX_UINT256)
    return ERC20_TRANSFER_SELECTOR + encode(_TRANSFER_TYPES, [to.value, value])


def _signature_items(
    signatures: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> tuple[SafeApproval | bytes, ...]:
    if isinstance(signatures, (SafeApproval, bytes)):
        return (signatures,)
    try:
        items = require_sequence(signatures, "signatures", 1, 1000)
    except ValidationError as exc:
        raise ValidationError("signatures") from exc
    out: list[SafeApproval | bytes] = []
    for item in items:
        if not isinstance(item, (SafeApproval, bytes)):
            raise ValidationError("signature type")
        out.append(item)
    return tuple(out)


def _signature_bytes(
    signatures: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> bytes:
    if isinstance(signatures, bytes):
        raw = signatures
        if not raw or len(raw) > 65_000 or len(raw) % _SIGNATURE_LENGTH != 0:
            raise SignatureError("signature count")
        return b"".join(
            normalize_signature(raw[offset : offset + _SIGNATURE_LENGTH])
            for offset in range(0, len(raw), _SIGNATURE_LENGTH)
        )
    items = _signature_items(signatures)
    return b"".join(
        item.signature if isinstance(item, SafeApproval) else normalize_signature(item)
        for item in items
    )


def _check_inner(tx: SafeTx) -> None:
    if not tx.data:
        return
    if tx.value != 0:
        raise ValidationError("value data")
    if len(tx.data) != 4 + 32 + 32 or tx.data[:4] != ERC20_TRANSFER_SELECTOR:
        raise ValidationError("call data")
    try:
        to_raw, amount = decode(_TRANSFER_TYPES, tx.data[4:])
        to = EvmAddress.parse(to_raw)
        value = int(amount)
    except Exception as exc:
        raise ValidationError("transfer data") from exc
    if to.is_zero() or value <= 0 or value > MAX_UINT256:
        raise ValidationError("transfer data")


def encode_exec_transaction(
    tx: SafeTx,
    signatures: Sequence[SafeApproval | bytes] | SafeApproval | bytes,
) -> bytes:
    if not isinstance(tx, SafeTx):
        raise ValidationError("safe tx")
    tx.__post_init__()
    _check_inner(tx)
    approval_bytes = _signature_bytes(signatures)
    return EXEC_TRANSACTION_SELECTOR + encode(
        _EXEC_TYPES,
        [
            tx.to.value,
            tx.value,
            tx.data,
            tx.operation,
            tx.safe_tx_gas,
            tx.base_gas,
            tx.gas_price,
            tx.gas_token.value,
            tx.refund_receiver.value,
            approval_bytes,
        ],
    )


__all__ = [
    "ERC20_TRANSFER_SELECTOR",
    "ERC20_TRANSFER_SIGNATURE",
    "EXEC_TRANSACTION_SELECTOR",
    "EXEC_TRANSACTION_SIGNATURE",
    "NATIVE_TRANSFER_DATA",
    "encode_erc20_transfer",
    "encode_exec_transaction",
]
