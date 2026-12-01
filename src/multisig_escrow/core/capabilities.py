from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from .errors import ConformanceError, ValidationError
from .time import require_seconds
from .validation import require_bool, require_hash, require_int, require_sequence, require_str


class VerificationCapability(StrEnum):
    FULL_OFFLINE = "full_offline"
    PARTIAL_OFFLINE = "partial_offline"
    ONLINE_REQUIRED = "online_required"


class OfflineSigningCapability(StrEnum):
    FULL = "full"
    PARTIAL = "partial"
    NONE = "none"


class FinalityModel(StrEnum):
    PROBABILISTIC = "probabilistic"
    DETERMINISTIC = "deterministic"
    OPTIMISTIC = "optimistic"


class TimelockModel(StrEnum):
    NONE = "none"
    SCRIPT = "script"
    TX_UNLOCK_TIME = "tx_unlock_time"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ChainFamily(StrEnum):
    BITCOIN = "bitcoin"
    EVM = "evm"
    MONERO = "monero"


@dataclass(frozen=True, slots=True)
class ChainTip:
    height: int
    hash: bytes
    timestamp: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "height", require_int(self.height, "tip height", 0))
        object.__setattr__(self, "hash", require_hash(self.hash, "tip hash"))
        object.__setattr__(self, "timestamp", require_seconds(self.timestamp, "tip time"))

    def to_canonical(self) -> dict[str, object]:
        return {"height": self.height, "hash": self.hash, "timestamp": self.timestamp}


@dataclass(frozen=True, slots=True)
class EvidenceContext:
    now: datetime
    tip: ChainTip | None = None
    data: object | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "now", require_seconds(self.now, "evidence now"))
        if self.tip is not None and not isinstance(self.tip, ChainTip):
            raise ValidationError("evidence tip")
        if self.data is not None:
            from .codec import canonical_json
            from .errors import CodecError

            try:
                canonical_json(self.data)
            except CodecError as exc:
                raise ValidationError("evidence data") from exc

    def to_canonical(self) -> dict[str, object]:
        return {
            "now": self.now,
            "tip": None if self.tip is None else self.tip.to_canonical(),
            "data": self.data,
        }


@dataclass(frozen=True, slots=True)
class AdapterCapabilities:
    funding: VerificationCapability
    approval: VerificationCapability
    settlement: VerificationCapability
    broadcast: VerificationCapability
    offline_signing: OfflineSigningCapability
    detached_approvals: bool
    requires_fresh_context: bool
    requires_view_key_attestation: bool
    requires_account_proof: bool
    timelock: TimelockModel
    finality: FinalityModel

    def __post_init__(self) -> None:
        for field, expected in (
            ("funding", VerificationCapability),
            ("approval", VerificationCapability),
            ("settlement", VerificationCapability),
            ("broadcast", VerificationCapability),
            ("offline_signing", OfflineSigningCapability),
            ("timelock", TimelockModel),
            ("finality", FinalityModel),
        ):
            if not isinstance(getattr(self, field), expected):
                raise ValidationError(f"capability {field}")
        for field in (
            "detached_approvals",
            "requires_fresh_context",
            "requires_view_key_attestation",
            "requires_account_proof",
        ):
            object.__setattr__(self, field, require_bool(getattr(self, field), field))

    def to_canonical(self) -> dict[str, object]:
        return {
            "funding": self.funding.value,
            "approval": self.approval.value,
            "settlement": self.settlement.value,
            "broadcast": self.broadcast.value,
            "offline_signing": self.offline_signing.value,
            "detached_approvals": self.detached_approvals,
            "requires_fresh_context": self.requires_fresh_context,
            "requires_view_key_attestation": self.requires_view_key_attestation,
            "requires_account_proof": self.requires_account_proof,
            "timelock": self.timelock.value,
            "finality": self.finality.value,
        }


@dataclass(frozen=True, slots=True)
class ResidualRiskDeclaration:
    risk_id: str
    severity: Severity
    summary: str
    why_remains: str
    control: str
    owner: str
    applies_to: tuple[str, ...]
    requires_chain_state: bool = False

    def __post_init__(self) -> None:
        risk_id = require_str(self.risk_id, "risk id", 2, 16, True)
        if not risk_id.startswith("R") or not risk_id[1:].isdigit():
            raise ValidationError("risk id")
        if not isinstance(self.severity, Severity):
            raise ValidationError("risk severity")
        object.__setattr__(self, "risk_id", risk_id)
        for field in ("summary", "why_remains", "control", "owner"):
            object.__setattr__(
                self,
                field,
                require_str(getattr(self, field), f"risk {field}", 1, 512, True),
            )
        items = require_sequence(self.applies_to, "risk scope", 1, 8)
        out: list[str] = []
        for item in items:
            out.append(require_str(item, "risk scope", 1, 64, True))
        object.__setattr__(self, "applies_to", tuple(out))
        object.__setattr__(
            self,
            "requires_chain_state",
            require_bool(self.requires_chain_state, "risk state"),
        )

    def to_canonical(self) -> dict[str, object]:
        return {
            "risk_id": self.risk_id,
            "severity": self.severity.value,
            "summary": self.summary,
            "why_remains": self.why_remains,
            "control": self.control,
            "owner": self.owner,
            "applies_to": list(self.applies_to),
            "requires_chain_state": self.requires_chain_state,
        }


@dataclass(frozen=True, slots=True)
class AdapterManifest:
    adapter_id: str
    adapter_version: str
    family: ChainFamily
    support_tier: int
    audit_status: str
    terms_schema: str
    payload_schema: str
    approval_schema: str
    capabilities: AdapterCapabilities
    residual_risks: tuple[ResidualRiskDeclaration, ...]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "adapter_id",
            require_str(self.adapter_id, "adapter id", 1, 64, True),
        )
        object.__setattr__(
            self,
            "adapter_version",
            require_str(self.adapter_version, "adapter version", 1, 64, True),
        )
        if not isinstance(self.family, ChainFamily):
            raise ValidationError("adapter family")
        object.__setattr__(
            self,
            "support_tier",
            require_int(self.support_tier, "support tier", 1, 3),
        )
        object.__setattr__(
            self,
            "audit_status",
            require_str(self.audit_status, "audit status", 1, 64, True),
        )
        for field in ("terms_schema", "payload_schema", "approval_schema"):
            object.__setattr__(
                self,
                field,
                require_str(getattr(self, field), f"adapter {field}", 1, 128, True),
            )
        if not isinstance(self.capabilities, AdapterCapabilities):
            raise ValidationError("adapter capabilities")
        risks = require_sequence(self.residual_risks, "residual risks", 1, 64)
        seen: set[str] = set()
        out: list[ResidualRiskDeclaration] = []
        for risk in risks:
            if not isinstance(risk, ResidualRiskDeclaration):
                raise ValidationError("residual risk")
            if risk.risk_id in seen:
                raise ValidationError("residual risk duplicate")
            seen.add(risk.risk_id)
            out.append(risk)
        object.__setattr__(self, "residual_risks", tuple(out))
        self.validate()

    def validate(self) -> None:
        if self.capabilities.funding is VerificationCapability.FULL_OFFLINE:
            if (
                self.capabilities.requires_view_key_attestation
                or self.capabilities.requires_account_proof
            ):
                raise ConformanceError("capability funding")
            if any(risk.requires_chain_state for risk in self.residual_risks):
                raise ConformanceError("capability risk")
        if self.capabilities.settlement is VerificationCapability.FULL_OFFLINE:
            if (
                self.capabilities.requires_account_proof
                or self.capabilities.requires_view_key_attestation
                or self.capabilities.requires_fresh_context
            ):
                raise ConformanceError("capability settlement")

    def to_canonical(self) -> dict[str, object]:
        return {
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "family": self.family.value,
            "support_tier": self.support_tier,
            "audit_status": self.audit_status,
            "terms_schema": self.terms_schema,
            "payload_schema": self.payload_schema,
            "approval_schema": self.approval_schema,
            "capabilities": self.capabilities.to_canonical(),
            "residual_risks": [risk.to_canonical() for risk in self.residual_risks],
        }


__all__ = [
    "AdapterCapabilities",
    "AdapterManifest",
    "ChainFamily",
    "ChainTip",
    "EvidenceContext",
    "FinalityModel",
    "OfflineSigningCapability",
    "ResidualRiskDeclaration",
    "Severity",
    "TimelockModel",
    "VerificationCapability",
]
