from __future__ import annotations

import hmac
from collections.abc import Sequence
from dataclasses import dataclass
from typing import NoReturn, cast

from ..core.amounts import MAX_UINT256
from ..core.errors import DependencyError, NonceError, SignatureError, VerificationError
from .addresses import EvmAddress
from .assets import Erc20Asset, NativeAsset
from .plan import SafeTransferPlan
from .safe import SafeAccount, SafeTx, SafeVersion

try:
    from eth_abi.abi import decode, encode
except ImportError as exc:
    raise DependencyError("eth-abi") from exc

try:
    from eth_utils.crypto import keccak
except ImportError as exc:
    raise DependencyError("eth-utils") from exc

try:
    from eth_keys.datatypes import Signature as EthSignature
except ImportError as exc:
    raise DependencyError("eth-keys") from exc

_DOMAIN_TYPE = "EIP712Domain(uint256 chainId,address verifyingContract)"
_SAFE_TX_TYPE = (
    "SafeTx(address to,uint256 value,bytes data,uint8 operation,"
    "uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,"
    "address refundReceiver,uint256 nonce)"
)
_DOMAIN_TYPEHASH = keccak(text=_DOMAIN_TYPE)
_SAFE_TX_TYPEHASH = keccak(text=_SAFE_TX_TYPE)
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
_EXEC_TRANSACTION_TYPE = (
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,"
    "address,address,bytes)"
)
EXECUTION_SUCCESS_TOPIC = keccak(text="ExecutionSuccess(bytes32,uint256)")
_EXEC_TRANSACTION_SELECTOR = keccak(text=_EXEC_TRANSACTION_TYPE)[:4]
_ERC20_TRANSFER_TYPE = "transfer(address,uint256)"
_ERC20_TRANSFER_SELECTOR = keccak(text=_ERC20_TRANSFER_TYPE)[:4]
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
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_HALF_N = _SECP256K1_N // 2
_SIGNATURE_LENGTH = 65
_MAX_RLP_DEPTH = 64
_DATA_MAX = 64 * 1024
_SIGNATURES_MAX = _SIGNATURE_LENGTH * 1000
_CALLDATA_MAX = _DATA_MAX + _SIGNATURES_MAX + 4096


@dataclass(frozen=True, slots=True)
class SafeVerification:
    safe_tx_hash: bytes
    owners: tuple[EvmAddress, ...]
    threshold: int
    operation: int
    to: EvmAddress
    value: int
    data: bytes
    nonce: int
    warnings: tuple[str, ...] = ()
    policy_quorum: bool | None = None


@dataclass(frozen=True, slots=True)
class _SafeView:
    address: EvmAddress
    chain_id: int
    owners: tuple[EvmAddress, ...]
    threshold: int


@dataclass(frozen=True, slots=True)
class _Expected:
    safe: _SafeView
    asset: NativeAsset | Erc20Asset
    token: EvmAddress | None
    to: EvmAddress
    amount: int
    nonce: int
    tx_to: EvmAddress
    tx_value: int
    tx_data: bytes


@dataclass(frozen=True, slots=True)
class _DecodedExec:
    to: EvmAddress
    value: int
    data: bytes
    operation: int
    safe_tx_gas: int
    base_gas: int
    gas_price: int
    gas_token: EvmAddress
    refund_receiver: EvmAddress
    signatures: bytes


def _fail(message: str) -> NoReturn:
    raise VerificationError(message)


def _sig_fail(message: str) -> NoReturn:
    raise SignatureError(message)


def _int(value: object, field: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(field)
    return value


def _bytes(
    value: object,
    field: str,
    minimum: int = 0,
    maximum: int = _DATA_MAX,
) -> bytes:
    if type(value) is not bytes or not minimum <= len(value) <= maximum:
        _fail(field)
    return value


def _addr(value: object, field: str, zero: bool = False) -> EvmAddress:
    if not isinstance(value, EvmAddress):
        _fail(field)
    try:
        parsed = EvmAddress.parse(value.value)
    except Exception as exc:
        raise VerificationError(field) from exc
    if zero and parsed.is_zero():
        _fail(field)
    return parsed


def _check_safe(safe: object) -> _SafeView:
    if not isinstance(safe, SafeAccount):
        _fail("safe account")
    address = _addr(safe.address, "safe address", True)
    chain_id = _int(safe.chain_id, "chain id", 1, MAX_UINT256)
    raw_owners = safe.owners
    if isinstance(raw_owners, (str, bytes, bytearray)) or not isinstance(
        raw_owners, Sequence
    ):
        _fail("safe owners")
    if not 2 <= len(raw_owners) <= 1000:
        _fail("safe owners")
    owners: list[EvmAddress] = []
    seen: set[str] = set()
    for owner in raw_owners:
        parsed = _addr(owner, "safe owner", True)
        key = parsed.value.lower()
        if key in seen:
            _fail("owner duplicate")
        seen.add(key)
        owners.append(parsed)
    threshold = _int(safe.threshold, "safe threshold", 2, len(owners))
    if not isinstance(safe.version, SafeVersion):
        _fail("safe version")
    return _SafeView(address, chain_id, tuple(owners), threshold)


def _check_asset(
    asset: object,
    safe: _SafeView,
) -> tuple[NativeAsset | Erc20Asset, EvmAddress | None]:
    if isinstance(asset, NativeAsset):
        chain_id = _int(asset.chain_id, "asset chain", 1, MAX_UINT256)
        if chain_id != safe.chain_id:
            _fail("asset chain")
        return asset, None
    if isinstance(asset, Erc20Asset):
        chain_id = _int(asset.chain_id, "asset chain", 1, MAX_UINT256)
        if chain_id != safe.chain_id:
            _fail("asset chain")
        token = _addr(asset.address, "token address", True)
        return asset, token
    _fail("asset type")


def _decode_transfer(data: bytes) -> tuple[EvmAddress, int]:
    raw = _bytes(data, "transfer data", 4 + 64, 4 + 64)
    if raw[:4] != _ERC20_TRANSFER_SELECTOR:
        _fail("transfer selector")
    try:
        to_raw, amount_raw = decode(_TRANSFER_TYPES, raw[4:], strict=True)
        to = EvmAddress.parse(to_raw)
        amount = _int(amount_raw, "transfer amount", 1, MAX_UINT256)
    except VerificationError:
        raise
    except Exception as exc:
        raise VerificationError("transfer data") from exc
    if to.is_zero():
        _fail("transfer zero")
    return to, amount


def _check_plan(plan: object) -> _Expected:
    if not isinstance(plan, SafeTransferPlan):
        _fail("plan type")
    safe = _check_safe(plan.safe)
    asset, token = _check_asset(plan.asset, safe)
    to = _addr(plan.to, "recipient", True)
    amount = _int(plan.amount, "amount", 1, MAX_UINT256)
    nonce = _int(plan.nonce, "nonce", 0, MAX_UINT256)
    if not isinstance(plan.safe_tx, SafeTx):
        _fail("safe tx")
    tx = plan.safe_tx
    tx_to = _addr(tx.to, "tx to", True)
    tx_value = _int(tx.value, "tx value", 0, MAX_UINT256)
    tx_data = _bytes(tx.data, "tx data", 0, _DATA_MAX)
    operation = _int(tx.operation, "operation", 0, 255)
    safe_tx_gas = _int(tx.safe_tx_gas, "safe tx gas", 0, MAX_UINT256)
    base_gas = _int(tx.base_gas, "base gas", 0, MAX_UINT256)
    gas_price = _int(tx.gas_price, "gas price", 0, MAX_UINT256)
    gas_token = _addr(tx.gas_token, "gas token")
    refund_receiver = _addr(tx.refund_receiver, "refund receiver")
    tx_nonce = _int(tx.nonce, "tx nonce", 0, MAX_UINT256)
    if operation != 0:
        _fail("operation")
    if safe_tx_gas != 0 or base_gas != 0 or gas_price != 0:
        _fail("gas fields")
    if not gas_token.is_zero() or not refund_receiver.is_zero():
        _fail("gas addresses")
    if tx_nonce != nonce:
        raise NonceError("nonce")
    if isinstance(asset, NativeAsset):
        if tx_to != to or tx_value != amount or tx_data != b"":
            _fail("native transfer")
    else:
        if token is None or tx_to != token or tx_value != 0:
            _fail("token transfer")
        recipient, transfer_amount = _decode_transfer(tx_data)
        if recipient != to or transfer_amount != amount:
            _fail("transfer plan")
    return _Expected(
        safe,
        asset,
        token,
        to,
        amount,
        nonce,
        tx_to,
        tx_value,
        tx_data,
    )


def _domain_separator(safe: _SafeView) -> bytes:
    return keccak(
        encode(
            _DOMAIN_TYPES,
            [_DOMAIN_TYPEHASH, safe.chain_id, safe.address.value],
        )
    )


def _struct_hash(
    safe: _SafeView,
    to: EvmAddress,
    value: int,
    data: bytes,
    operation: int,
    safe_tx_gas: int,
    base_gas: int,
    gas_price: int,
    gas_token: EvmAddress,
    refund_receiver: EvmAddress,
    nonce: int,
) -> bytes:
    return keccak(
        encode(
            _SAFE_TX_TYPES,
            [
                _SAFE_TX_TYPEHASH,
                to.value,
                value,
                keccak(data),
                operation,
                safe_tx_gas,
                base_gas,
                gas_price,
                gas_token.value,
                refund_receiver.value,
                nonce,
            ],
        )
    )


def _digest(
    safe: _SafeView,
    to: EvmAddress,
    value: int,
    data: bytes,
    operation: int,
    safe_tx_gas: int,
    base_gas: int,
    gas_price: int,
    gas_token: EvmAddress,
    refund_receiver: EvmAddress,
    nonce: int,
) -> bytes:
    struct_hash = _struct_hash(
        safe,
        to,
        value,
        data,
        operation,
        safe_tx_gas,
        base_gas,
        gas_price,
        gas_token,
        refund_receiver,
        nonce,
    )
    return keccak(b"\x19\x01" + _domain_separator(safe) + struct_hash)


def _expected_digest(expected: _Expected) -> bytes:
    zero = EvmAddress.zero()
    return _digest(
        expected.safe,
        expected.tx_to,
        expected.tx_value,
        expected.tx_data,
        0,
        0,
        0,
        0,
        zero,
        zero,
        expected.nonce,
    )


def _decode_exec(calldata: object) -> _DecodedExec:
    raw = _bytes(calldata, "calldata", 4, _CALLDATA_MAX)
    if raw[:4] != _EXEC_TRANSACTION_SELECTOR:
        _fail("calldata selector")
    try:
        values = decode(_EXEC_TYPES, raw[4:], strict=True)
    except Exception as exc:
        raise VerificationError("calldata") from exc
    if len(values) != 10:
        _fail("calldata fields")
    try:
        canonical = encode(_EXEC_TYPES, values)
    except Exception as exc:
        raise VerificationError("calldata encoding") from exc
    if canonical != raw[4:]:
        _fail("calldata encoding")
    try:
        to = EvmAddress.parse(values[0])
        gas_token = EvmAddress.parse(values[7])
        refund_receiver = EvmAddress.parse(values[8])
    except Exception as exc:
        raise VerificationError("calldata address") from exc
    value = _int(values[1], "calldata value", 0, MAX_UINT256)
    data = _bytes(values[2], "calldata data", 0, _DATA_MAX)
    operation = _int(values[3], "calldata operation", 0, 255)
    safe_tx_gas = _int(values[4], "calldata gas", 0, MAX_UINT256)
    base_gas = _int(values[5], "calldata base gas", 0, MAX_UINT256)
    gas_price = _int(values[6], "calldata gas price", 0, MAX_UINT256)
    signatures = _bytes(values[9], "calldata signatures", 0, _SIGNATURES_MAX)
    return _DecodedExec(
        to,
        value,
        data,
        operation,
        safe_tx_gas,
        base_gas,
        gas_price,
        gas_token,
        refund_receiver,
        signatures,
    )


def _check_decoded(decoded: _DecodedExec, plan: SafeTransferPlan, expected: _Expected) -> None:
    if decoded.operation != 0:
        _fail("operation")
    if (
        decoded.safe_tx_gas != 0
        or decoded.base_gas != 0
        or decoded.gas_price != 0
    ):
        _fail("gas fields")
    if not decoded.gas_token.is_zero() or not decoded.refund_receiver.is_zero():
        _fail("gas addresses")
    if decoded.to != expected.tx_to:
        _fail("target")
    if decoded.value != expected.tx_value:
        _fail("value")
    if decoded.data != expected.tx_data:
        _fail("data")


def _signature_parts(raw: bytes) -> tuple[int, int, int, bytes]:
    if type(raw) is not bytes or len(raw) != _SIGNATURE_LENGTH:
        _sig_fail("signature length")
    r = int.from_bytes(raw[:32], "big")
    s = int.from_bytes(raw[32:64], "big")
    v = raw[64]
    if r == 0 or r >= _SECP256K1_N:
        _sig_fail("signature r")
    if s == 0 or s > _SECP256K1_HALF_N:
        _sig_fail("signature s")
    if v in (0, 1):
        v += 27
    elif v not in (27, 28):
        _sig_fail("signature v")
    return r, s, v, raw[:64] + bytes([v])


def _recover_one(digest: bytes, raw: bytes) -> tuple[EvmAddress, bytes]:
    r, s, v, normalized = _signature_parts(raw)
    try:
        signature = EthSignature(vrs=(v - 27, r, s))
        public = signature.recover_public_key_from_msg_hash(digest)
        checksum = cast(str, public.to_checksum_address())
        owner = EvmAddress.parse(checksum)
    except Exception as exc:
        raise SignatureError("signature recovery") from exc
    return owner, normalized


def _signature_chunks(value: object, field: str) -> tuple[bytes, ...]:
    raw = _bytes(value, field, 0, _SIGNATURES_MAX)
    if not raw:
        return ()
    if len(raw) % _SIGNATURE_LENGTH != 0:
        raise SignatureError("signature count")
    return tuple(
        raw[offset : offset + _SIGNATURE_LENGTH]
        for offset in range(0, len(raw), _SIGNATURE_LENGTH)
    )


def _approval_chunks(approvals: object) -> tuple[bytes, ...]:
    if approvals is None:
        return ()
    if isinstance(approvals, bytes):
        return _signature_chunks(approvals, "approvals")
    if isinstance(approvals, (str, bytearray)):
        _fail("approvals")
    signature = getattr(approvals, "signature", None)
    if type(signature) is bytes:
        return (signature,)
    if not isinstance(approvals, Sequence):
        _fail("approvals")
    out: list[bytes] = []
    for item in approvals:
        signature = getattr(item, "signature", None)
        if type(signature) is bytes:
            out.append(signature)
        elif type(item) is bytes:
            out.append(item)
        else:
            _fail("approval type")
    return tuple(out)


def _allowed(safe: _SafeView) -> set[str]:
    return {owner.value.lower() for owner in safe.owners}


def _recover_ordered(
    safe: _SafeView,
    digest: bytes,
    signatures: bytes,
) -> tuple[tuple[EvmAddress, bytes], ...]:
    chunks = _signature_chunks(signatures, "signatures")
    if not chunks:
        raise SignatureError("signature count")
    allowed = _allowed(safe)
    pairs: list[tuple[EvmAddress, bytes]] = []
    seen: set[str] = set()
    previous: bytes | None = None
    for raw in chunks:
        owner, normalized = _recover_one(digest, raw)
        key = owner.value.lower()
        if key in seen:
            raise SignatureError("owner duplicate")
        if key not in allowed:
            raise SignatureError("owner unknown")
        current = owner.to_bytes()
        if previous is not None and current <= previous:
            raise SignatureError("owner order")
        seen.add(key)
        pairs.append((owner, normalized))
        previous = current
    if len(pairs) < safe.threshold:
        raise SignatureError("threshold")
    return tuple(pairs)


def _check_approvals(
    safe: _SafeView,
    digest: bytes,
    approvals: object,
    calldata_pairs: tuple[tuple[EvmAddress, bytes], ...],
) -> None:
    chunks = _approval_chunks(approvals)
    if not chunks:
        return
    allowed = _allowed(safe)
    pairs: list[tuple[EvmAddress, bytes]] = []
    seen: set[str] = set()
    for raw in chunks:
        owner, normalized = _recover_one(digest, raw)
        key = owner.value.lower()
        if key in seen:
            raise SignatureError("owner duplicate")
        if key not in allowed:
            raise SignatureError("owner unknown")
        seen.add(key)
        pairs.append((owner, normalized))
    if len(pairs) < safe.threshold:
        raise SignatureError("threshold")
    available = {
        (owner.value.lower(), signature) for owner, signature in calldata_pairs
    }
    for owner, signature in pairs:
        if (owner.value.lower(), signature) not in available:
            raise SignatureError("approval set")


def _compare_digest(left: bytes, right: bytes) -> None:
    if not hmac.compare_digest(left, right):
        _fail("digest")


def verify_safe_digest(plan: SafeTransferPlan, digest: bytes) -> None:
    expected = _check_plan(plan)
    value = _bytes(digest, "digest", 32, 32)
    _compare_digest(_expected_digest(expected), value)


def _rlp_item(raw: bytes, offset: int, depth: int = 0) -> tuple[object, int]:
    if depth > _MAX_RLP_DEPTH:
        raise VerificationError("rlp depth")
    if offset >= len(raw):
        raise VerificationError("rlp input")
    prefix = raw[offset]
    if prefix <= 0x7F:
        return bytes([prefix]), offset + 1
    if prefix <= 0xB7:
        length = prefix - 0x80
        start = offset + 1
        end = start + length
        if end > len(raw):
            raise VerificationError("rlp string")
        return raw[start:end], end
    if prefix <= 0xBF:
        length_size = prefix - 0xB7
        start = offset + 1
        end = start + length_size
        if end > len(raw):
            raise VerificationError("rlp string length")
        length = int.from_bytes(raw[start:end], "big")
        if length <= 55:
            raise VerificationError("rlp noncanonical")
        start = end
        end = start + length
        if end > len(raw):
            raise VerificationError("rlp string")
        return raw[start:end], end
    if prefix <= 0xF7:
        length = prefix - 0xC0
        start = offset + 1
        end = start + length
        if end > len(raw):
            raise VerificationError("rlp list")
        items = []
        cursor = start
        while cursor < end:
            item, cursor = _rlp_item(raw, cursor, depth + 1)
            items.append(item)
        if cursor != end:
            raise VerificationError("rlp list")
        return items, end
    length_size = prefix - 0xF7
    start = offset + 1
    end = start + length_size
    if end > len(raw):
        raise VerificationError("rlp list length")
    length = int.from_bytes(raw[start:end], "big")
    if length <= 55:
        raise VerificationError("rlp noncanonical")
    start = end
    end = start + length
    if end > len(raw):
        raise VerificationError("rlp list")
    items = []
    cursor = start
    while cursor < end:
        item, cursor = _rlp_item(raw, cursor, depth + 1)
        items.append(item)
    if cursor != end:
        raise VerificationError("rlp list")
    return items, end


def _outer_data(raw_tx: bytes, safe: EvmAddress | None = None) -> bytes:
    if type(raw_tx) is not bytes or not 1 <= len(raw_tx) <= _CALLDATA_MAX + 4096:
        raise VerificationError("raw tx")
    if raw_tx[:4] == _EXEC_TRANSACTION_SELECTOR:
        return raw_tx
    kind = raw_tx[0] if raw_tx[0] in (1, 2) else 0
    body = raw_tx[1:] if kind in (1, 2) else raw_tx
    try:
        values, end = _rlp_item(body, 0)
    except Exception as exc:
        raise VerificationError("raw tx") from exc
    if end != len(body) or not isinstance(values, list):
        raise VerificationError("raw tx")
    if kind == 0 and len(values) == 9:
        to, value, data = values[3], values[4], values[5]
    elif kind == 1 and len(values) == 11:
        to, value, data = values[4], values[5], values[6]
    elif kind == 2 and len(values) == 12:
        to, value, data = values[5], values[6], values[7]
    else:
        raise VerificationError("raw tx")
    if type(to) is not bytes or len(to) != 20 or type(data) is not bytes:
        raise VerificationError("raw tx target")
    if safe is not None and EvmAddress.parse("0x" + to.hex()) != safe:
        raise VerificationError("raw tx target")
    if type(value) is not bytes or int.from_bytes(value, "big") != 0:
        raise VerificationError("raw tx value")
    if data[:4] != _EXEC_TRANSACTION_SELECTOR:
        raise VerificationError("raw tx calldata")
    return data


def verify_safe_transfer(
    plan: SafeTransferPlan,
    calldata: bytes,
    approvals: object = None,
    *,
    required_owners: frozenset[EvmAddress] | None = None,
    approver_threshold: int | None = None,
    arbiter_required: bool = False,
    arbiter_owners: frozenset[EvmAddress] = frozenset(),
) -> SafeVerification:
    expected = _check_plan(plan)
    if required_owners is None and plan.required_owners is not None:
        required_owners = plan.required_owners
        if approver_threshold is None:
            approver_threshold = plan.approver_threshold
        if plan.arbiter_owners is not None:
            arbiter_owners = plan.arbiter_owners
    decoded = _decode_exec(calldata)
    _check_decoded(decoded, plan, expected)
    recomputed = _digest(
        expected.safe,
        decoded.to,
        decoded.value,
        decoded.data,
        decoded.operation,
        decoded.safe_tx_gas,
        decoded.base_gas,
        decoded.gas_price,
        decoded.gas_token,
        decoded.refund_receiver,
        expected.nonce,
    )
    _compare_digest(_expected_digest(expected), recomputed)
    pairs = _recover_ordered(expected.safe, recomputed, decoded.signatures)
    _check_approvals(expected.safe, recomputed, approvals, pairs)
    policy_quorum = None
    if required_owners is not None:
        threshold = len(required_owners) if approver_threshold is None else approver_threshold
        if not 1 <= threshold <= len(required_owners):
            raise VerificationError("approvers")
        owners = tuple(owner for owner, _ in pairs)
        if any(owner not in required_owners for owner in owners):
            raise SignatureError("owner policy")
        policy_quorum = len(owners) >= threshold
        if arbiter_required:
            policy_quorum = policy_quorum and bool(set(owners).intersection(arbiter_owners))
    return SafeVerification(
        safe_tx_hash=recomputed,
        owners=tuple(owner for owner, _ in pairs),
        threshold=expected.safe.threshold,
        operation=decoded.operation,
        to=decoded.to,
        value=decoded.value,
        data=decoded.data,
        nonce=expected.nonce,
        warnings=(),
        policy_quorum=policy_quorum,
    )


__all__ = [
    "EXECUTION_SUCCESS_TOPIC",
    "SafeTransferPlan",
    "SafeVerification",
    "verify_safe_digest",
    "verify_safe_transfer",
]
