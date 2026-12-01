from __future__ import annotations


class EscrowError(Exception):
    code = "escrow_error"

    def __init__(self, message: str = "", **context: object) -> None:
        super().__init__(message)
        self.context: dict[str, object] = dict(context)

    def __reduce__(self) -> tuple[object, tuple[object, ...], dict[str, object]]:
        message = self.args[0] if self.args else ""
        return (type(self), (message,), {"context": self.context})


class ValidationError(EscrowError):
    code = "validation_error"


class TermsError(ValidationError):
    code = "invalid_terms"


class PolicyError(ValidationError):
    code = "invalid_policy"


class StateError(EscrowError):
    code = "state_error"


class TransitionError(StateError):
    code = "invalid_transition"


class FundingError(EscrowError):
    code = "funding_error"


class SettlementError(EscrowError):
    code = "settlement_error"


class VerificationError(EscrowError):
    code = "verification_error"


class SignatureError(VerificationError):
    code = "invalid_signature"


class CapabilityError(VerificationError):
    code = "capability_error"


class FreshnessError(VerificationError):
    code = "freshness_error"


class ConformanceError(ValidationError):
    code = "conformance_error"


class ParserError(ValidationError):
    code = "parser_error"


class CodecError(ParserError):
    code = "invalid_codec"


class DependencyError(EscrowError):
    code = "missing_dependency"


class NetworkMismatchError(ValidationError):
    code = "wrong_network"


class TimelockError(VerificationError):
    code = "timelock_error"


class NonceError(VerificationError):
    code = "wrong_nonce"


__all__ = [
    "CapabilityError",
    "CodecError",
    "ConformanceError",
    "DependencyError",
    "EscrowError",
    "FreshnessError",
    "FundingError",
    "NetworkMismatchError",
    "NonceError",
    "ParserError",
    "PolicyError",
    "SettlementError",
    "SignatureError",
    "StateError",
    "TermsError",
    "TimelockError",
    "TransitionError",
    "ValidationError",
    "VerificationError",
]
