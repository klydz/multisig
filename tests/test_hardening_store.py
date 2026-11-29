from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from threading import Barrier

import pytest

from multisig_escrow import EscrowId
from multisig_escrow.core import StateError, ValidationError
from multisig_escrow.store import (
    MemoryStore,
    StoreConflictError,
    StoreNotFoundError,
)
from tests.fakes import make_terms
from tests.test_store import record


def _race(store: MemoryStore, base, revision: int, workers: int = 8) -> int:
    barrier = Barrier(workers)

    def attempt() -> bool:
        barrier.wait()
        try:
            store.save(replace(base, revision=revision), revision - 1)
        except StoreConflictError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda _: attempt(), range(workers)))
    return sum(results)


def test_concurrent_revision_race() -> None:
    store = MemoryStore()
    first = record()
    store.save(first, 0)
    assert _race(store, first, 1) == 1
    assert store.load(first.terms.escrow_id).revision == 1
    second = replace(first, revision=2)
    assert _race(store, second, 2) == 1
    assert store.load(first.terms.escrow_id).revision == 2


def test_concurrent_payload_sidecar() -> None:
    store = MemoryStore()
    escrow_id = record().terms.escrow_id
    keys = [
        (worker, index, hashlib.sha256(f"{worker}:{index}".encode()).digest())
        for worker in range(8)
        for index in range(64)
    ]

    def write(item) -> None:
        worker, index, key = item
        store.save_payload(escrow_id, key, bytes([worker, index]))

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, keys))
    for worker, index, key in keys:
        assert store.load_payload(escrow_id, key) == bytes([worker, index])


def test_store_tampering_is_rejected() -> None:
    store = MemoryStore()
    first = record()
    store.save(first, 0)
    assert store.load(first.terms.escrow_id) is first
    with pytest.raises(FrozenInstanceError):
        first.revision = 2  # type: ignore[misc]

    alternate = make_terms(escrow_id=first.terms.escrow_id, amount=2_000_000)
    conflicting = replace(first, revision=1, terms=alternate, terms_hash=alternate.terms_hash)
    with pytest.raises(StoreConflictError):
        store.save(conflicting, 0)
    assert store.load(first.terms.escrow_id) is first

    broken = replace(first, revision=1)
    object.__setattr__(broken, "terms", alternate)
    with pytest.raises(StateError):
        store.save(broken, 0)
    assert store.load(first.terms.escrow_id) is first


def test_store_isolation_and_payload_overwrite() -> None:
    first = MemoryStore()
    second = MemoryStore()
    item = record()
    first.save(item, 0)
    with pytest.raises(StoreNotFoundError):
        second.load(item.terms.escrow_id)
    key = b"\x11" * 32
    first.save_payload(item.terms.escrow_id, key, b"one")
    first.save_payload(item.terms.escrow_id, key, b"two")
    assert first.load_payload(item.terms.escrow_id, key) == b"two"
    with pytest.raises(ValidationError):
        first.save_payload(EscrowId.generate(), bytearray(key), b"x")  # type: ignore[arg-type]
    assert item.terms.escrow_id in first
    assert EscrowId.generate() not in first


def test_store_revision_bounds() -> None:
    store = MemoryStore()
    item = record()
    for expected in (-1, True, 1 << 63):
        with pytest.raises(ValidationError):
            store.save(item, expected)  # type: ignore[arg-type]
    assert len(store) == 0
