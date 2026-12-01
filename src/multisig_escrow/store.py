from __future__ import annotations

from threading import RLock
from typing import Protocol

from .core.errors import EscrowError, ValidationError
from .core.ids import EscrowId
from .core.validation import require_hash, require_int
from .fsm.invariants import check
from .fsm.record import EscrowRecord


class StoreError(EscrowError):
    code = "store_error"


class StoreConflictError(StoreError):
    code = "store_conflict"


class StoreNotFoundError(StoreError):
    code = "store_not_found"


class Store(Protocol):
    def load(self, escrow_id: EscrowId) -> EscrowRecord: ...

    def save(self, record: EscrowRecord, expected_revision: int) -> None: ...

    def save_payload(
        self,
        escrow_id: EscrowId,
        signature_hash: bytes,
        payload: object,
    ) -> None: ...

    def load_payload(self, escrow_id: EscrowId, signature_hash: bytes) -> object: ...


class MemoryStore:
    def __init__(self) -> None:
        self._records: dict[bytes, EscrowRecord] = {}
        self._payloads: dict[tuple[bytes, bytes], object] = {}
        self._lock = RLock()

    def load(self, escrow_id: EscrowId) -> EscrowRecord:
        if not isinstance(escrow_id, EscrowId):
            raise ValidationError("escrow id")
        with self._lock:
            record = self._records.get(escrow_id.value)
        if record is None:
            raise StoreNotFoundError("escrow missing")
        check(record)
        return record

    def save(self, record: EscrowRecord, expected_revision: int) -> None:
        if not isinstance(record, EscrowRecord):
            raise ValidationError("record")
        expected = require_int(expected_revision, "revision", 0, (1 << 63) - 1)
        check(record)
        key = record.terms.escrow_id.value
        with self._lock:
            current = self._records.get(key)
            if current is None:
                if expected != 0 or record.revision != 0:
                    raise StoreConflictError("revision")
            else:
                if current.revision != expected:
                    raise StoreConflictError("revision")
                if record.revision != expected + 1:
                    raise StoreConflictError("revision")
                if record.terms_hash != current.terms_hash or record.terms != current.terms:
                    raise StoreConflictError("terms")
            self._records[key] = record

    def save_payload(
        self,
        escrow_id: EscrowId,
        signature_hash: bytes,
        payload: object,
    ) -> None:
        if not isinstance(escrow_id, EscrowId):
            raise ValidationError("escrow id")
        require_hash(signature_hash, "signature hash")
        with self._lock:
            self._payloads[(escrow_id.value, signature_hash)] = payload

    def load_payload(self, escrow_id: EscrowId, signature_hash: bytes) -> object:
        if not isinstance(escrow_id, EscrowId):
            raise ValidationError("escrow id")
        require_hash(signature_hash, "signature hash")
        key = (escrow_id.value, signature_hash)
        with self._lock:
            try:
                return self._payloads[key]
            except KeyError:
                raise StoreNotFoundError("payload missing") from None

    def clear(self) -> None:
        with self._lock:
            self._records.clear()
            self._payloads.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)

    def __contains__(self, escrow_id: object) -> bool:
        if not isinstance(escrow_id, EscrowId):
            return False
        with self._lock:
            return escrow_id.value in self._records


InMemoryStore = MemoryStore


__all__ = [
    "InMemoryStore",
    "MemoryStore",
    "Store",
    "StoreConflictError",
    "StoreError",
    "StoreNotFoundError",
]
