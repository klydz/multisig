from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from typing import NoReturn, Protocol, Self, SupportsIndex, TypeVar

from ..core.codec import canonical_bytes, canonical_hash
from ..core.errors import VerificationError
from ..core.ids import EscrowId, ProposalId, SignerId
from ..core.terms import EscrowTerms
from ..core.validation import require_bytes, require_hash, require_int, require_str


class _Capability:
    __slots__ = ("key",)

    def __init__(self) -> None:
        self.key = secrets.token_bytes(32)


_CAP = _Capability()


@dataclass(frozen=True, slots=True)
class TokenBinding:
    chain_hash: bytes
    adapter_id: str
    adapter_version: str
    asset_hash: bytes


def binding_for_terms(terms: EscrowTerms) -> TokenBinding:
    if not isinstance(terms, EscrowTerms):
        raise VerificationError("terms type")
    try:
        chain_hash = canonical_hash(terms.chain.to_canonical())
        asset_hash = canonical_hash(terms.asset.to_canonical())
    except Exception as exc:
        raise VerificationError("terms binding") from exc
    return TokenBinding(
        chain_hash=chain_hash,
        adapter_id=terms.adapter_id,
        adapter_version=terms.adapter_version,
        asset_hash=asset_hash,
    )


def _seal(fields: dict[str, object]) -> bytes:
    return hmac.new(_CAP.key, canonical_bytes(fields), hashlib.sha256).digest()


def _base(escrow_id: EscrowId, terms_hash: bytes) -> dict[str, object]:
    return {
        "escrow_id": escrow_id.to_hex(),
        "terms_hash": terms_hash.hex(),
    }


def _binding(
    terms: EscrowTerms | None,
    chain_hash: bytes | None,
    adapter_id: str | None,
    adapter_version: str | None,
    asset_hash: bytes | None,
) -> TokenBinding:
    if terms is not None:
        return binding_for_terms(terms)
    if chain_hash is None or asset_hash is None:
        raise VerificationError("token binding")
    return TokenBinding(
        chain_hash=require_hash(chain_hash, "chain hash"),
        adapter_id=require_str(adapter_id or "", "adapter id", 1, 64, True),
        adapter_version=require_str(
            adapter_version or "",
            "adapter version",
            1,
            64,
            True,
        ),
        asset_hash=require_hash(asset_hash, "asset hash"),
    )


class _Token:
    __slots__ = ()

    def __new__(cls, *args: object, **kwargs: object) -> Self:
        raise TypeError("verified token")

    def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
        raise TypeError("verified token")

    def __copy__(self) -> NoReturn:
        raise TypeError("verified token")

    def __deepcopy__(self, memo: dict[int, object]) -> NoReturn:
        raise TypeError("verified token")


@dataclass(frozen=True, slots=True, init=False)
class VerifiedFunding(_Token):
    escrow_id: EscrowId
    terms_hash: bytes
    chain_hash: bytes
    adapter_id: str
    adapter_version: str
    asset_hash: bytes
    target_hash: bytes
    txid: bytes
    output_index: int
    amount: int
    confirmations: int
    block_height: int | None
    evidence_hash: bytes
    _seal: bytes = field(repr=False, compare=False)

    def _bound(self) -> dict[str, object]:
        return {
            **_base(self.escrow_id, self.terms_hash),
            "chain_hash": self.chain_hash.hex(),
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "asset_hash": self.asset_hash.hex(),
            "target_hash": self.target_hash.hex(),
            "txid": self.txid.hex(),
            "output_index": self.output_index,
            "amount": self.amount,
            "confirmations": self.confirmations,
            "block_height": self.block_height,
            "evidence_hash": self.evidence_hash.hex(),
        }

    def assert_valid(self) -> None:
        if not hmac.compare_digest(self._seal, _seal(self._bound())):
            raise VerificationError("funding token")


@dataclass(frozen=True, slots=True, init=False)
class VerifiedApproval(_Token):
    escrow_id: EscrowId
    terms_hash: bytes
    chain_hash: bytes
    adapter_id: str
    adapter_version: str
    asset_hash: bytes
    proposal_id: ProposalId
    signer_id: SignerId
    payload_hash: bytes
    signature_hash: bytes
    evidence_hash: bytes
    _seal: bytes = field(repr=False, compare=False)

    def _bound(self) -> dict[str, object]:
        return {
            **_base(self.escrow_id, self.terms_hash),
            "chain_hash": self.chain_hash.hex(),
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "asset_hash": self.asset_hash.hex(),
            "proposal_id": self.proposal_id.to_hex(),
            "signer_id": self.signer_id.value,
            "payload_hash": self.payload_hash.hex(),
            "signature_hash": self.signature_hash.hex(),
            "evidence_hash": self.evidence_hash.hex(),
        }

    def assert_valid(self) -> None:
        if not hmac.compare_digest(self._seal, _seal(self._bound())):
            raise VerificationError("approval token")


@dataclass(frozen=True, slots=True, init=False)
class VerifiedBroadcast(_Token):
    escrow_id: EscrowId
    terms_hash: bytes
    chain_hash: bytes
    adapter_id: str
    adapter_version: str
    asset_hash: bytes
    proposal_id: ProposalId
    payload_hash: bytes
    txid: bytes
    raw_tx_hash: bytes | None
    raw_tx: bytes | None
    safe_execution_log: bytes | None
    evidence_hash: bytes
    _seal: bytes = field(repr=False, compare=False)

    def _bound(self) -> dict[str, object]:
        return {
            **_base(self.escrow_id, self.terms_hash),
            "chain_hash": self.chain_hash.hex(),
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "asset_hash": self.asset_hash.hex(),
            "proposal_id": self.proposal_id.to_hex(),
            "payload_hash": self.payload_hash.hex(),
            "txid": self.txid.hex(),
            "raw_tx_hash": None if self.raw_tx_hash is None else self.raw_tx_hash.hex(),
            "raw_tx_sha256": (
                None
                if self.raw_tx is None
                else hashlib.sha256(self.raw_tx).hexdigest()
            ),
            "safe_execution_log_sha256": (
                None
                if self.safe_execution_log is None
                else hashlib.sha256(self.safe_execution_log).hexdigest()
            ),
            "evidence_hash": self.evidence_hash.hex(),
        }

    def assert_valid(self) -> None:
        if not hmac.compare_digest(self._seal, _seal(self._bound())):
            raise VerificationError("broadcast token")


@dataclass(frozen=True, slots=True, init=False)
class VerifiedSettlement(_Token):
    escrow_id: EscrowId
    terms_hash: bytes
    chain_hash: bytes
    adapter_id: str
    adapter_version: str
    asset_hash: bytes
    proposal_id: ProposalId
    payload_hash: bytes
    txid: bytes
    fee: int
    evidence_hash: bytes
    _seal: bytes = field(repr=False, compare=False)

    def _bound(self) -> dict[str, object]:
        return {
            **_base(self.escrow_id, self.terms_hash),
            "chain_hash": self.chain_hash.hex(),
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "asset_hash": self.asset_hash.hex(),
            "proposal_id": self.proposal_id.to_hex(),
            "payload_hash": self.payload_hash.hex(),
            "txid": self.txid.hex(),
            "fee": self.fee,
            "evidence_hash": self.evidence_hash.hex(),
        }

    def assert_valid(self) -> None:
        if not hmac.compare_digest(self._seal, _seal(self._bound())):
            raise VerificationError("settlement token")


class _Sealed(Protocol):
    def _bound(self) -> dict[str, object]: ...

    def assert_valid(self) -> None: ...


_T = TypeVar("_T", bound=_Sealed)


def _issue(cls: type[_T], cap: _Capability, fields: dict[str, object]) -> _T:
    if cap is not _CAP:
        raise TypeError("verified token")
    token = object.__new__(cls)
    for name, value in fields.items():
        object.__setattr__(token, name, value)
    object.__setattr__(token, "_seal", _seal(token._bound()))
    return token


def _issue_funding(
    *,
    escrow_id: EscrowId,
    terms_hash: bytes,
    target_hash: bytes,
    txid: bytes,
    output_index: int,
    amount: int,
    confirmations: int,
    block_height: int | None,
    evidence_hash: bytes,
    terms: EscrowTerms | None = None,
    chain_hash: bytes | None = None,
    adapter_id: str | None = None,
    adapter_version: str | None = None,
    asset_hash: bytes | None = None,
) -> VerifiedFunding:
    if not isinstance(escrow_id, EscrowId):
        raise VerificationError("escrow id")
    require_hash(terms_hash, "terms hash")
    require_hash(target_hash, "target hash")
    require_hash(txid, "txid")
    require_int(output_index, "output index", 0, (1 << 32) - 1)
    require_int(amount, "amount", 1, (1 << 256) - 1)
    require_int(confirmations, "confirmations", 0, (1 << 32) - 1)
    if block_height is not None:
        require_int(block_height, "block height", 0, (1 << 32) - 1)
    require_hash(evidence_hash, "evidence hash")
    binding = _binding(terms, chain_hash, adapter_id, adapter_version, asset_hash)
    fields = {
        "escrow_id": escrow_id,
        "terms_hash": terms_hash,
        "chain_hash": binding.chain_hash,
        "adapter_id": binding.adapter_id,
        "adapter_version": binding.adapter_version,
        "asset_hash": binding.asset_hash,
        "target_hash": target_hash,
        "txid": txid,
        "output_index": output_index,
        "amount": amount,
        "confirmations": confirmations,
        "block_height": block_height,
        "evidence_hash": evidence_hash,
    }
    return _issue(VerifiedFunding, _CAP, fields)


def _issue_approval(
    *,
    escrow_id: EscrowId,
    terms_hash: bytes,
    proposal_id: ProposalId,
    signer_id: SignerId,
    payload_hash: bytes,
    signature_hash: bytes,
    evidence_hash: bytes | None = None,
    terms: EscrowTerms | None = None,
    chain_hash: bytes | None = None,
    adapter_id: str | None = None,
    adapter_version: str | None = None,
    asset_hash: bytes | None = None,
) -> VerifiedApproval:
    if not isinstance(escrow_id, EscrowId):
        raise VerificationError("escrow id")
    if not isinstance(proposal_id, ProposalId):
        raise VerificationError("proposal id")
    if not isinstance(signer_id, SignerId):
        raise VerificationError("signer id")
    require_hash(terms_hash, "terms hash")
    require_hash(payload_hash, "payload hash")
    require_hash(signature_hash, "signature hash")
    evidence = signature_hash if evidence_hash is None else evidence_hash
    require_hash(evidence, "evidence hash")
    binding = _binding(terms, chain_hash, adapter_id, adapter_version, asset_hash)
    fields = {
        "escrow_id": escrow_id,
        "terms_hash": terms_hash,
        "chain_hash": binding.chain_hash,
        "adapter_id": binding.adapter_id,
        "adapter_version": binding.adapter_version,
        "asset_hash": binding.asset_hash,
        "proposal_id": proposal_id,
        "signer_id": signer_id,
        "payload_hash": payload_hash,
        "signature_hash": signature_hash,
        "evidence_hash": evidence,
    }
    return _issue(VerifiedApproval, _CAP, fields)


def _issue_broadcast(
    *,
    escrow_id: EscrowId,
    terms_hash: bytes,
    proposal_id: ProposalId,
    payload_hash: bytes,
    txid: bytes,
    raw_tx_hash: bytes | None,
    raw_tx: bytes | None = None,
    safe_execution_log: bytes | None = None,
    evidence_hash: bytes | None = None,
    terms: EscrowTerms | None = None,
    chain_hash: bytes | None = None,
    adapter_id: str | None = None,
    adapter_version: str | None = None,
    asset_hash: bytes | None = None,
) -> VerifiedBroadcast:
    if not isinstance(escrow_id, EscrowId):
        raise VerificationError("escrow id")
    if not isinstance(proposal_id, ProposalId):
        raise VerificationError("proposal id")
    require_hash(terms_hash, "terms hash")
    require_hash(payload_hash, "payload hash")
    require_hash(txid, "txid")
    if raw_tx_hash is not None:
        require_hash(raw_tx_hash, "raw tx hash")
    if raw_tx is not None:
        require_bytes(raw_tx, "raw tx", minimum=1, maximum=4 * 1024 * 1024)
    if safe_execution_log is not None:
        require_bytes(safe_execution_log, "execution log", minimum=1, maximum=1024 * 1024)
    if evidence_hash is None:
        evidence = raw_tx_hash
        if evidence is None and raw_tx is not None:
            evidence = hashlib.sha256(raw_tx).digest()
        if evidence is None and safe_execution_log is not None:
            evidence = hashlib.sha256(safe_execution_log).digest()
        evidence_hash = txid if evidence is None else evidence
    require_hash(evidence_hash, "evidence hash")
    binding = _binding(terms, chain_hash, adapter_id, adapter_version, asset_hash)
    fields = {
        "escrow_id": escrow_id,
        "terms_hash": terms_hash,
        "chain_hash": binding.chain_hash,
        "adapter_id": binding.adapter_id,
        "adapter_version": binding.adapter_version,
        "asset_hash": binding.asset_hash,
        "proposal_id": proposal_id,
        "payload_hash": payload_hash,
        "txid": txid,
        "raw_tx_hash": raw_tx_hash,
        "raw_tx": raw_tx,
        "safe_execution_log": safe_execution_log,
        "evidence_hash": evidence_hash,
    }
    return _issue(VerifiedBroadcast, _CAP, fields)


def _issue_settlement(
    *,
    escrow_id: EscrowId,
    terms_hash: bytes,
    proposal_id: ProposalId,
    payload_hash: bytes,
    txid: bytes,
    fee: int,
    evidence_hash: bytes | None = None,
    terms: EscrowTerms | None = None,
    chain_hash: bytes | None = None,
    adapter_id: str | None = None,
    adapter_version: str | None = None,
    asset_hash: bytes | None = None,
) -> VerifiedSettlement:
    if not isinstance(escrow_id, EscrowId):
        raise VerificationError("escrow id")
    if not isinstance(proposal_id, ProposalId):
        raise VerificationError("proposal id")
    require_hash(terms_hash, "terms hash")
    require_hash(payload_hash, "payload hash")
    require_hash(txid, "txid")
    require_int(fee, "fee", 0, (1 << 256) - 1)
    evidence = txid if evidence_hash is None else evidence_hash
    require_hash(evidence, "evidence hash")
    binding = _binding(terms, chain_hash, adapter_id, adapter_version, asset_hash)
    fields = {
        "escrow_id": escrow_id,
        "terms_hash": terms_hash,
        "chain_hash": binding.chain_hash,
        "adapter_id": binding.adapter_id,
        "adapter_version": binding.adapter_version,
        "asset_hash": binding.asset_hash,
        "proposal_id": proposal_id,
        "payload_hash": payload_hash,
        "txid": txid,
        "fee": fee,
        "evidence_hash": evidence,
    }
    return _issue(VerifiedSettlement, _CAP, fields)


__all__ = [
    "TokenBinding",
    "VerifiedApproval",
    "VerifiedBroadcast",
    "VerifiedFunding",
    "VerifiedSettlement",
    "binding_for_terms",
]
