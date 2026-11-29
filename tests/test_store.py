from __future__ import annotations

from dataclasses import replace

import pytest

from multisig_escrow import EscrowId
from multisig_escrow.core import StateError, ValidationError
from multisig_escrow.fsm import EscrowRecord
from multisig_escrow.store import (
    InMemoryStore,
    MemoryStore,
    StoreConflictError,
    StoreNotFoundError,
)
from tests.fakes import NOW, make_terms


def record():
    return EscrowRecord.new(make_terms(), NOW)


def test_create_load_and_update() -> None:
    store = MemoryStore()
    first = record()
    store.save(first, 0)
    assert store.load(first.terms.escrow_id) is first
    assert len(store) == 1
    assert first.terms.escrow_id in store
    second = replace(first, revision=1)
    store.save(second, 0)
    assert store.load(first.terms.escrow_id) is second
    assert len(store) == 1


def test_missing_escrow() -> None:
    store = MemoryStore()
    with pytest.raises(StoreNotFoundError):
        store.load(EscrowId(b"\x01" * 32))
    assert EscrowId(b"\x01" * 32) not in store


def test_optimistic_concurrency() -> None:
    store = MemoryStore()
    first = record()
    store.save(first, 0)
    with pytest.raises(StoreConflictError):
        store.save(replace(first, revision=1), 5)
    with pytest.raises(StoreConflictError):
        store.save(replace(first, revision=2), 0)
    with pytest.raises(StoreConflictError):
        store.save(first, 0)


def test_creation_revision_must_be_zero() -> None:
    store = MemoryStore()
    item = record()
    with pytest.raises(StoreConflictError):
        store.save(replace(item, revision=1), 0)
    with pytest.raises(StoreConflictError):
        store.save(item, 1)


def test_invalid_inputs_and_alias() -> None:
    store = InMemoryStore()
    item = record()
    with pytest.raises(ValidationError):
        store.save(object(), 0)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        store.save(item, True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        store.load(object())  # type: ignore[arg-type]
    bad = replace(item, terms_hash=b"\x00" * 32)
    with pytest.raises(StateError):
        store.save(bad, 0)


def test_payload_sidecar() -> None:
    store = MemoryStore()
    item = record()
    signature_hash = b"\x55" * 32
    store.save_payload(item.terms.escrow_id, signature_hash, b"payload")
    assert store.load_payload(item.terms.escrow_id, signature_hash) == b"payload"
    with pytest.raises(StoreNotFoundError):
        store.load_payload(item.terms.escrow_id, b"\x66" * 32)
    with pytest.raises(ValidationError):
        store.save_payload(object(), signature_hash, b"payload")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        store.save_payload(item.terms.escrow_id, b"short", b"payload")
    with pytest.raises(ValidationError):
        store.load_payload(object(), signature_hash)  # type: ignore[arg-type]


def test_clear_and_contains() -> None:
    store = MemoryStore()
    item = record()
    store.save(item, 0)
    store.save_payload(item.terms.escrow_id, b"\x55" * 32, b"payload")
    assert item.terms.escrow_id in store
    assert object() not in store
    store.clear()
    assert len(store) == 0
    assert item.terms.escrow_id not in store
    with pytest.raises(StoreNotFoundError):
        store.load_payload(item.terms.escrow_id, b"\x55" * 32)
