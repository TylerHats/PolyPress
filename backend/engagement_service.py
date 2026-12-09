import logging
import threading
import time
from typing import Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from analytics_service import real_tracking_filter
from database import QueueItem, SessionLocal, Subscriber, TrackingLog

logger = logging.getLogger("engagement_service")

DEBOUNCE_SECONDS = 2.0
BATCH_SIZE = 50

_lock = threading.Lock()
_cond = threading.Condition(_lock)
_pending: dict[int, float] = {}
_in_flight: set[int] = set()
_worker_thread: Optional[threading.Thread] = None
_stop_requested = False
_shutting_down = False


def _score_from_counts(total_sent: int, total_opens: int, total_clicks: int) -> int:
    if total_sent <= 0:
        return 3
    score_sum = (total_opens * 1.0) + (total_clicks * 1.5)
    ratio = score_sum / float(total_sent)
    if ratio < 0.1:
        return 1
    if ratio < 0.35:
        return 2
    if ratio < 0.65:
        return 3
    if ratio < 0.85:
        return 4
    return 5


def recalculate_subscriber_engagement(db: Session, subscriber_id: int):
    sub = db.query(Subscriber).filter(Subscriber.id == subscriber_id).first()
    if not sub:
        return

    total_sent = db.query(QueueItem).filter(
        QueueItem.subscriber_id == subscriber_id,
        QueueItem.status == "sent"
    ).count()

    if total_sent == 0:
        sub.engagement_score = 3
        db.commit()
        return

    total_opens = db.query(TrackingLog).filter(
        TrackingLog.subscriber_id == subscriber_id,
        TrackingLog.event_type == "open",
        real_tracking_filter(),
    ).count()

    total_clicks = db.query(TrackingLog).filter(
        TrackingLog.subscriber_id == subscriber_id,
        TrackingLog.event_type == "click",
        real_tracking_filter(),
    ).count()

    sub.engagement_score = _score_from_counts(total_sent, total_opens, total_clicks)
    db.commit()
    logger.info(f"Recalculated engagement for subscriber {sub.email}: {sub.engagement_score} stars")


def recalculate_subscribers_engagement_batch(db: Session, subscriber_ids: list[int]) -> int:
    """Recalculate engagement scores for a batch of subscribers in 3 grouped queries."""
    clean_ids = [int(sid) for sid in subscriber_ids if sid and int(sid) > 0]
    if not clean_ids:
        return 0

    sent_rows = (
        db.query(QueueItem.subscriber_id, func.count(QueueItem.id))
        .filter(QueueItem.subscriber_id.in_(clean_ids), QueueItem.status == "sent")
        .group_by(QueueItem.subscriber_id)
        .all()
    )
    sent_map = {int(sid): int(cnt) for sid, cnt in sent_rows}

    real_filt = real_tracking_filter()
    open_rows = (
        db.query(TrackingLog.subscriber_id, func.count(TrackingLog.id))
        .filter(
            TrackingLog.subscriber_id.in_(clean_ids),
            TrackingLog.event_type == "open",
            real_filt,
        )
        .group_by(TrackingLog.subscriber_id)
        .all()
    )
    open_map = {int(sid): int(cnt) for sid, cnt in open_rows}

    click_rows = (
        db.query(TrackingLog.subscriber_id, func.count(TrackingLog.id))
        .filter(
            TrackingLog.subscriber_id.in_(clean_ids),
            TrackingLog.event_type == "click",
            real_filt,
        )
        .group_by(TrackingLog.subscriber_id)
        .all()
    )
    click_map = {int(sid): int(cnt) for sid, cnt in click_rows}

    subs = db.query(Subscriber).filter(Subscriber.id.in_(clean_ids)).all()
    updated = 0
    for sub in subs:
        new_score = _score_from_counts(
            sent_map.get(sub.id, 0),
            open_map.get(sub.id, 0),
            click_map.get(sub.id, 0),
        )
        if sub.engagement_score != new_score:
            sub.engagement_score = new_score
            updated += 1
    if updated:
        db.commit()
    return updated


def recalculate_subscriber_engagement_task(subscriber_id: int):
    db = SessionLocal()
    try:
        recalculate_subscriber_engagement(db, subscriber_id)
    except Exception as e:
        logger.error(f"Error in recalculate_subscriber_engagement_task: {e}")
    finally:
        db.close()


def _engagement_worker_loop() -> None:
    while True:
        batch_ids: list[int] = []
        with _lock:
            while True:
                if _stop_requested and not _pending:
                    return
                now = time.monotonic()
                due = [sid for sid, due_at in _pending.items() if due_at <= now]
                if due:
                    due.sort(key=lambda sid: _pending[sid])
                    batch_ids = due[:BATCH_SIZE]
                    for sid in batch_ids:
                        _pending.pop(sid, None)
                        _in_flight.add(sid)
                    break
                if _pending:
                    next_due = min(_pending.values())
                    timeout = max(0.05, next_due - now)
                    _cond.wait(timeout=timeout)
                else:
                    _cond.wait(timeout=1.0)

        db = SessionLocal()
        try:
            recalculate_subscribers_engagement_batch(db, batch_ids)
        except Exception as exc:
            logger.error(f"Error in debounced engagement worker: {exc}")
            try:
                db.rollback()
            except Exception:
                pass
        finally:
            db.close()
            with _lock:
                for sid in batch_ids:
                    _in_flight.discard(sid)
                _cond.notify_all()


def _ensure_worker_started_locked() -> None:
    global _worker_thread, _stop_requested
    if _shutting_down:
        return
    _stop_requested = False
    if _worker_thread is None or not _worker_thread.is_alive():
        _worker_thread = threading.Thread(
            target=_engagement_worker_loop,
            name="engagement-recalc-worker",
            daemon=True,
        )
        _worker_thread.start()


def trigger_engagement_recalc(subscriber_id: int):
    """Coalesce and debounce subscriber engagement recalculations on a single background worker."""
    if not subscriber_id or subscriber_id == 0:
        return
    sid = int(subscriber_id)
    due_at = time.monotonic() + DEBOUNCE_SECONDS
    with _lock:
        if _shutting_down:
            return
        _pending[sid] = due_at
        _ensure_worker_started_locked()
        _cond.notify_all()


def flush_engagement_recalc(timeout: float = 5.0) -> bool:
    """Force all queued engagement updates due immediately and wait until drained (useful for tests)."""
    deadline = time.monotonic() + timeout
    with _lock:
        if not _pending and not _in_flight:
            return True
        now = time.monotonic()
        for sid in list(_pending.keys()):
            _pending[sid] = now
        if not _shutting_down:
            _ensure_worker_started_locked()
        _cond.notify_all()
        while _pending or _in_flight:
            if _shutting_down and (_worker_thread is None or not _worker_thread.is_alive()):
                return False
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False
            _cond.wait(timeout=min(0.1, rem))
    return True


def reset_engagement_worker_state() -> None:
    """Allow restarting the engagement worker after shutdown (primarily for server restarts/tests)."""
    global _stop_requested, _shutting_down
    with _lock:
        _shutting_down = False
        _stop_requested = False


def shutdown_engagement_worker(timeout: float = 2.0) -> None:
    """Stop the engagement worker gracefully during application shutdown."""
    global _stop_requested, _shutting_down, _worker_thread
    thread = None
    with _lock:
        _shutting_down = True
        _stop_requested = True
        now = time.monotonic()
        for sid in list(_pending.keys()):
            _pending[sid] = now
        thread = _worker_thread
        _cond.notify_all()
    if thread and thread.is_alive():
        thread.join(timeout=timeout)
    with _lock:
        if _worker_thread is thread and (thread is None or not thread.is_alive()):
            _worker_thread = None
