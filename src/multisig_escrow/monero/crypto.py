from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from ..core.codec import canonical_hash
from ..core.errors import DependencyError, VerificationError
from ..core.validation import (
    require_bytes,
    require_hash,
    require_int,
    require_sequence,
    require_str,
)
from .funding import MoneroRingContext
from .settlement import MoneroOutputBinding, MoneroSignedTxSet

_VERIFIER_ENV = "MONERO_OXIDE_VERIFY_BIN"
_VERIFIER_HASH_ENV = "MONERO_OXIDE_VERIFY_SHA256"
_BACKEND_ID = "monero-oxide"
_BACKEND_VERSION = "0.1.0"
_MAX_OUTPUT = 1024 * 1024


@dataclass(frozen=True, slots=True)
class MoneroCryptoEvidence:
    backend_id: str
    backend_version: str
    txid: bytes
    fee: int
    unlock_time: int
    key_images: tuple[bytes, ...]
    outputs: tuple[MoneroOutputBinding, ...]
    clsag_verified: bool
    range_proof_verified: bool
    balance_verified: bool
    evidence_hash: bytes

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "backend_id",
            require_str(self.backend_id, "backend id", 1, 64, True),
        )
        object.__setattr__(
            self,
            "backend_version",
            require_str(self.backend_version, "backend version", 1, 64, True),
        )
        object.__setattr__(self, "txid", require_hash(self.txid, "txid"))
        object.__setattr__(
            self,
            "fee",
            require_int(self.fee, "fee", 0, (1 << 64) - 1),
        )
        object.__setattr__(
            self,
            "unlock_time",
            require_int(self.unlock_time, "unlock time", 0, (1 << 64) - 1),
        )
        try:
            images = tuple(require_hash(item, "key image") for item in self.key_images)
        except TypeError as exc:
            raise VerificationError("crypto key images") from exc
        if not images:
            raise VerificationError("crypto key images")
        object.__setattr__(self, "key_images", images)
        raw_outputs = require_sequence(self.outputs, "crypto outputs", 1, 4)
        if any(not isinstance(item, MoneroOutputBinding) for item in raw_outputs):
            raise VerificationError("crypto outputs")
        object.__setattr__(
            self,
            "outputs",
            tuple(raw_outputs),
        )
        for field in ("clsag_verified", "range_proof_verified", "balance_verified"):
            if getattr(self, field) is not True:
                raise VerificationError(f"crypto {field}")
        object.__setattr__(
            self,
            "evidence_hash",
            require_bytes(self.evidence_hash, "crypto evidence", 32),
        )


class MoneroCryptoVerifier(Protocol):
    backend_id: str
    backend_version: str

    def verify(
        self,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
    ) -> MoneroCryptoEvidence: ...


class MoneroOxideVerifier:
    backend_id = _BACKEND_ID
    backend_version = _BACKEND_VERSION

    def __init__(
        self,
        path: str | Path,
        expected_sha256: str | bytes | None = None,
    ) -> None:
        self._path = Path(path)
        self._expected_sha256 = self._normalize_hash(expected_sha256)

    @staticmethod
    def _normalize_hash(value: str | bytes | None) -> str | None:
        if value is None:
            return None
        if isinstance(value, bytes):
            if len(value) != 32:
                raise DependencyError("monero verifier hash")
            return value.hex()
        if type(value) is not str or len(value) != 64:
            raise DependencyError("monero verifier hash")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise DependencyError("monero verifier hash") from exc
        return value.lower()

    @classmethod
    def from_env(cls) -> MoneroOxideVerifier:
        path = os.environ.get(_VERIFIER_ENV)
        if not path:
            raise DependencyError("monero verifier")
        return cls(path, os.environ.get(_VERIFIER_HASH_ENV))

    def _check_binary(self) -> None:
        if not self._path.is_file():
            raise DependencyError("monero verifier")
        if self._expected_sha256 is None:
            return
        digest = hashlib.sha256(self._path.read_bytes()).hexdigest()
        if not hmac.compare_digest(digest, self._expected_sha256):
            raise DependencyError("monero verifier hash")

    def verify(
        self,
        signed: MoneroSignedTxSet,
        ring: MoneroRingContext,
    ) -> MoneroCryptoEvidence:
        if not isinstance(signed, MoneroSignedTxSet):
            raise VerificationError("signed tx set")
        if not isinstance(ring, MoneroRingContext):
            raise VerificationError("ring context")
        if not ring.ring_commitments:
            raise VerificationError("ring commitments")
        if len(ring.ring_members) != len(ring.ring_commitments):
            raise VerificationError("ring shape")
        self._check_binary()
        payload = {
            "raw": signed.raw.hex(),
            "rings": [
                [
                    [public.hex(), commitment.hex()]
                    for public, commitment in zip(publics, commits, strict=True)
                ]
                for publics, commits in zip(
                    ring.ring_members,
                    ring.ring_commitments,
                    strict=True,
                )
            ],
        }
        try:
            result = subprocess.run(  # noqa: S603
                [str(self._path)],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
                env={},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise DependencyError("monero verifier") from exc
        if result.returncode != 0 or len(result.stdout) > _MAX_OUTPUT:
            raise VerificationError("monero verifier")
        try:
            data = json.loads(result.stdout)
            if type(data) is not dict or set(data) != {
                "ok",
                "txid",
                "fee",
                "unlock_time",
                "key_images",
                "outputs",
                "clsag",
                "range",
                "balance",
            }:
                raise VerificationError("monero verifier")
            if data["ok"] is not True or data["clsag"] is not True:
                raise VerificationError("monero verifier")
            if data["range"] is not True or data["balance"] is not True:
                raise VerificationError("monero verifier")
            txid = bytes.fromhex(data["txid"])
            fee = data["fee"]
            unlock = data["unlock_time"]
            images = tuple(bytes.fromhex(item) for item in data["key_images"])
            raw_outputs = data["outputs"]
            if type(raw_outputs) is not list or not raw_outputs:
                raise VerificationError("monero verifier")
            outputs: list[MoneroOutputBinding] = []
            for item in raw_outputs:
                if type(item) is not dict or set(item) != {"key", "commitment"}:
                    raise VerificationError("monero verifier")
                outputs.append(
                    MoneroOutputBinding(
                        bytes.fromhex(item["key"]),
                        bytes.fromhex(item["commitment"]),
                    )
                )
            if type(fee) is not int or type(unlock) is not int or type(images) is not tuple:
                raise VerificationError("monero verifier")
            if txid != signed.txid:
                raise VerificationError("monero txid")
            if fee != signed.fee or unlock != signed.unlock_time:
                raise VerificationError("monero fee")
            if set(images) != {item.key_image for item in signed.key_images}:
                raise VerificationError("monero key image")
            evidence = canonical_hash(
                {
                    "backend": _BACKEND_ID,
                    "version": _BACKEND_VERSION,
                    "txid": txid.hex(),
                    "fee": fee,
                    "unlock_time": unlock,
                    "key_images": [item.hex() for item in images],
                    "outputs": [item.to_canonical() for item in outputs],
                }
            )
            return MoneroCryptoEvidence(
                _BACKEND_ID,
                _BACKEND_VERSION,
                txid,
                fee,
                unlock,
                images,
                tuple(outputs),
                True,
                True,
                True,
                evidence,
            )
        except VerificationError:
            raise
        except Exception as exc:
            raise VerificationError("monero verifier") from exc


__all__ = [
    "MoneroCryptoEvidence",
    "MoneroCryptoVerifier",
    "MoneroOxideVerifier",
]
