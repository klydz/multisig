from __future__ import annotations

from ..core.capabilities import (
    AdapterCapabilities,
    AdapterManifest,
    ChainFamily,
    FinalityModel,
    OfflineSigningCapability,
    ResidualRiskDeclaration,
    Severity,
    TimelockModel,
    VerificationCapability,
)


def _risk(
    risk_id: str,
    severity: Severity,
    summary: str,
    why: str,
    control: str,
    owner: str,
) -> ResidualRiskDeclaration:
    return ResidualRiskDeclaration(
        risk_id,
        severity,
        summary,
        why,
        control,
        owner,
        ("monero",),
    )


MONERO_CAPABILITIES = AdapterCapabilities(
    funding=VerificationCapability.PARTIAL_OFFLINE,
    approval=VerificationCapability.PARTIAL_OFFLINE,
    settlement=VerificationCapability.PARTIAL_OFFLINE,
    broadcast=VerificationCapability.PARTIAL_OFFLINE,
    offline_signing=OfflineSigningCapability.PARTIAL,
    detached_approvals=True,
    requires_fresh_context=True,
    requires_view_key_attestation=True,
    requires_account_proof=False,
    timelock=TimelockModel.TX_UNLOCK_TIME,
    finality=FinalityModel.PROBABILISTIC,
)

MONERO_MANIFEST = AdapterManifest(
    adapter_id="monero",
    adapter_version="3.0",
    family=ChainFamily.MONERO,
    support_tier=2,
    audit_status="experimental",
    terms_schema="escrow.terms.monero.v3",
    payload_schema="escrow.payload.monero.txset.v3",
    approval_schema="escrow.approval.monero.ed25519.v3",
    capabilities=MONERO_CAPABILITIES,
    residual_risks=(
        _risk(
            "R24",
            Severity.CRITICAL,
            "Unknown CLSAG, RingCT, multisig, or parser bug",
            "Complex cryptographic code and wallet differences",
            "Testnet, value caps, independent audit, external verifier",
            "Adapter owner",
        ),
        _risk(
            "R25",
            Severity.HIGH,
            "View key disclosure",
            "Private view key reveals wallet activity",
            "Dedicated wallet, strict sharing, no coordinator access",
            "Operator",
        ),
        _risk(
            "R26",
            Severity.HIGH,
            "Funding and amount evidence trust",
            "Public verifier cannot see ownership or hidden amount",
            "Tx proof, independent scanner, disclosure, value cap",
            "Operator",
        ),
        _risk(
            "R27",
            Severity.HIGH,
            "Key image stale or conflicting",
            "Offline wallet state can be stale",
            "Fresh context, key image binding, re sync",
            "Operator",
        ),
        _risk(
            "R28",
            Severity.HIGH,
            "Pre signed refund tradeoff",
            "Bearer transaction after unlock",
            "Disclose, conservative fee, choose arbiter, testnet",
            "Operator and parties",
        ),
    ),
)

__all__ = ["MONERO_CAPABILITIES", "MONERO_MANIFEST"]
