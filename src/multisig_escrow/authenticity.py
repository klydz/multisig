"""Terms authenticity helpers.

The store is a consistency layer, not a trust anchor. A persisted record's
``terms_hash`` is self-consistent, but it is not authenticated unless the
caller compares it with a trusted value kept outside the store.

Safe reload pattern::

    escrow = BitcoinEscrow.load(escrow_id, store=store, clock=clock)
    require_trusted_terms(escrow.record, trusted_terms_hash)

Call this on every load before using the record or accepting evidence.
"""

from __future__ import annotations

import hmac

from .core.errors import TermsError, ValidationError
from .core.validation import require_hash
from .fsm.record import EscrowRecord

__all__ = ["require_trusted_terms"]


def require_trusted_terms(
    record: EscrowRecord,
    trusted_terms_hash: bytes,
) -> EscrowRecord:
    """Reject a record unless its terms hash matches an external trust anchor.

    ``trusted_terms_hash`` must be persisted outside the mutable store, for
    example in a signed terms manifest, configuration system, or an
    append-only audit log. The helper does not make the store trusted; it only
    makes the caller's external anchor explicit.
    """

    if not isinstance(record, EscrowRecord):
        raise ValidationError("record")
    trusted = require_hash(trusted_terms_hash, "trusted terms hash")
    if record.terms_hash != record.terms.terms_hash:
        raise TermsError("record terms hash")
    if not hmac.compare_digest(record.terms_hash, trusted):
        raise TermsError("terms not trusted")
    return record
