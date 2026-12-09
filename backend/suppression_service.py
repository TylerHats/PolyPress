from typing import Optional
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from database import SuppressionEntry, Subscriber

_REASON_SEVERITY = {
    "manual": 1,
    "unsubscribe": 2,
    "hard_bounce": 3,
    "complaint": 4,
}


def normalize_email(email: Optional[str]) -> str:
    return (email or "").strip().lower()


def add_suppression(
    db: Session,
    tenant_id: int,
    email: str,
    reason: str = "manual",
    source: Optional[str] = None,
    details: Optional[str] = None,
    sync_subscribers: bool = True,
) -> Optional[SuppressionEntry]:
    """
    Add or upgrade a tenant-wide suppression entry and optionally sync all Subscriber rows
    with that email across every list in the tenant.
    """
    norm = normalize_email(email)
    if not norm or "@" not in norm or not tenant_id:
        return None

    clean_reason = (reason or "manual").strip().lower()
    if clean_reason not in _REASON_SEVERITY:
        clean_reason = "manual"

    def _apply_entry_update(existing: SuppressionEntry):
        old_sev = _REASON_SEVERITY.get(existing.reason, 0)
        new_sev = _REASON_SEVERITY.get(clean_reason, 0)
        if new_sev >= old_sev:
            existing.reason = clean_reason
            if source:
                existing.source = source
            if details:
                existing.details = details

    entry = db.query(SuppressionEntry).filter(
        SuppressionEntry.tenant_id == tenant_id,
        SuppressionEntry.email == norm,
    ).first()

    if entry:
        _apply_entry_update(entry)
    else:
        entry = SuppressionEntry(
            tenant_id=tenant_id,
            email=norm,
            reason=clean_reason,
            source=source,
            details=details,
        )
        try:
            with db.begin_nested():
                db.add(entry)
                db.flush()
        except IntegrityError:
            entry = db.query(SuppressionEntry).filter(
                SuppressionEntry.tenant_id == tenant_id,
                SuppressionEntry.email == norm,
            ).first()
            if entry:
                _apply_entry_update(entry)
            else:
                raise

    if sync_subscribers:
        matching_subs = db.query(Subscriber).filter(
            Subscriber.tenant_id == tenant_id,
            func.lower(Subscriber.email) == norm,
        ).all()
        for sub in matching_subs:
            if clean_reason == "complaint":
                sub.status = "spam"
                if details:
                    sub.complaint_reason = details
                if source:
                    sub.bounce_source_email = source
            elif clean_reason == "hard_bounce":
                if sub.status != "spam":
                    sub.status = "bounced"
                    if details:
                        sub.bounce_reason = details
                    if source:
                        sub.bounce_source_email = source
            else:
                if sub.status in ("active", "pending", "deferred"):
                    sub.status = "unsubscribed"

    return entry


def remove_suppression(
    db: Session,
    tenant_id: int,
    email: str,
    only_reasons: Optional[set[str]] = None,
) -> bool:
    """
    Remove a tenant suppression entry. When only_reasons is given (e.g. {'unsubscribe'}),
    higher-severity records such as 'hard_bounce' and 'complaint' are preserved.
    """
    norm = normalize_email(email)
    if not norm or not tenant_id:
        return False

    entry = db.query(SuppressionEntry).filter(
        SuppressionEntry.tenant_id == tenant_id,
        SuppressionEntry.email == norm,
    ).first()
    if not entry:
        return False
    if only_reasons is not None and entry.reason not in only_reasons:
        return False

    db.delete(entry)
    return True


def is_suppressed(db: Session, tenant_id: Optional[int], email: Optional[str]) -> bool:
    norm = normalize_email(email)
    if not norm or not tenant_id:
        return False
    return db.query(SuppressionEntry.id).filter(
        SuppressionEntry.tenant_id == tenant_id,
        SuppressionEntry.email == norm,
    ).first() is not None


def get_suppressed_email_set(db: Session, tenant_id: Optional[int]) -> set[str]:
    if not tenant_id:
        return set()
    rows = db.query(SuppressionEntry.email).filter(SuppressionEntry.tenant_id == tenant_id).all()
    return {normalize_email(r[0]) for r in rows if r and r[0]}


def get_suppressed_email_map(db: Session, tenant_id: Optional[int]) -> dict[str, str]:
    if not tenant_id:
        return {}
    rows = db.query(SuppressionEntry.email, SuppressionEntry.reason).filter(
        SuppressionEntry.tenant_id == tenant_id
    ).all()
    return {normalize_email(em): reason for em, reason in rows if em}
