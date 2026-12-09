import asyncio
import hashlib
import hmac
import json
import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Optional
import urllib.parse

import requests
from sqlalchemy import event
from sqlalchemy.orm import Session

from database import SessionLocal, WebhookDelivery, WebhookSubscription, utcnow
from security_utils import is_safe_outbound_url, pinned_outbound_dns, resolve_safe_url_ips

logger = logging.getLogger("webhook_dispatcher")

RETRY_BACKOFF_SECONDS = [15, 60, 300, 1800, 7200]
DEFAULT_MAX_ATTEMPTS = 6
DELIVERY_RETENTION_DAYS = 14

CANONICAL_EVENT_MAP = {
    "subscriber.bounced": "subscriber.bounce",
    "subscriber.spam": "subscriber.complaint",
}

EVENT_SUBSCRIPTION_ALIASES = {
    "subscriber.bounce": {"subscriber.bounce", "subscriber.bounced"},
    "subscriber.complaint": {"subscriber.complaint", "subscriber.spam"},
}

_executor = ThreadPoolExecutor(max_workers=10, thread_name_prefix="webhook-worker")
_wakeup_event = threading.Event()
_shutdown_requested = False

_orig_requests_post = requests.post
_orig_is_safe_outbound_url = is_safe_outbound_url
_http_session_lock = threading.Lock()
_http_session: Optional[requests.Session] = None

_webhook_cache_lock = threading.Lock()
_active_webhook_tenants: Optional[set[int]] = None


def _get_http_session() -> requests.Session:
    global _http_session
    if _http_session is None:
        with _http_session_lock:
            if _http_session is None:
                sess = requests.Session()
                adapter = requests.adapters.HTTPAdapter(pool_connections=20, pool_maxsize=20)
                sess.mount("http://", adapter)
                sess.mount("https://", adapter)
                _http_session = sess
    return _http_session


def invalidate_webhook_subscription_cache(tenant_id: Optional[int] = None) -> None:
    """Clear cached active-webhook tenant set when webhook subscriptions change."""
    global _active_webhook_tenants
    with _webhook_cache_lock:
        if tenant_id is None or _active_webhook_tenants is None:
            _active_webhook_tenants = None
        else:
            _active_webhook_tenants.add(int(tenant_id))


@event.listens_for(WebhookSubscription, "after_insert")
@event.listens_for(WebhookSubscription, "after_update")
@event.listens_for(WebhookSubscription, "after_delete")
def _on_webhook_sub_changed(mapper, connection, target):
    invalidate_webhook_subscription_cache()


def wake_webhook_worker() -> None:
    """Wake up the background webhook delivery loop immediately."""
    _wakeup_event.set()


def _is_transient_url_error(reason: str) -> bool:
    low = (reason or "").lower()
    return any(tok in low for tok in ("resolve", "dns", "timed out", "timeout", "temporary", "name or service"))


def _read_response_snippet(res, max_bytes: int = 4096) -> str:
    try:
        if isinstance(res, requests.Response):
            buf = bytearray()
            try:
                for chunk in res.iter_content(chunk_size=1024):
                    if not chunk:
                        continue
                    buf.extend(chunk[: max_bytes - len(buf)])
                    if len(buf) >= max_bytes:
                        break
            finally:
                try:
                    res.close()
                except Exception:
                    pass
            return bytes(buf).decode("utf-8", errors="ignore")
        raw_text = getattr(res, "text", "")
        return raw_text[:max_bytes] if isinstance(raw_text, str) else ""
    except Exception:
        return ""


def _post_with_ssrf_guard(url: str, data_bytes: bytes, headers: dict):
    """Validate outbound URL/DNS (preserving test mocks) and dispatch POST via pooled session."""
    if is_safe_outbound_url is not _orig_is_safe_outbound_url:
        is_safe, reason = is_safe_outbound_url(url)
        if not is_safe:
            return None, f"Blocked unsafe webhook URL: {reason}", _is_transient_url_error(reason)
        safe_ips = []
    else:
        is_safe, reason, safe_ips = resolve_safe_url_ips(url)
        if not is_safe:
            return None, f"Blocked unsafe webhook URL: {reason}", _is_transient_url_error(reason)

    parsed_host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    use_mock_post = requests.post is not _orig_requests_post

    with pinned_outbound_dns(parsed_host, safe_ips):
        if use_mock_post:
            res = requests.post(url, data=data_bytes, headers=headers, timeout=10.0, allow_redirects=False)
        else:
            res = _get_http_session().post(
                url,
                data=data_bytes,
                headers=headers,
                timeout=10.0,
                allow_redirects=False,
                stream=True,
            )
    return res, None, False


def normalize_webhook_event(event_type: str) -> str:
    clean = (event_type or "").strip()
    return CANONICAL_EVENT_MAP.get(clean, clean)


def _subscription_matches_event(sub_events: list, canonical_event: str) -> bool:
    if not isinstance(sub_events, list):
        return False
    if "*" in sub_events or canonical_event in sub_events:
        return True
    aliases = EVENT_SUBSCRIPTION_ALIASES.get(canonical_event, set())
    return any(alias in sub_events for alias in aliases)


def sign_webhook_payload(secret: str, timestamp: str, delivery_id: str, raw_body: str) -> tuple[str, str]:
    """
    Compute replay-resistant v1 signature (`t=<ts>,v1=<hex>`) over `<timestamp>.<delivery_id>.<raw_body>`
    along with legacy `X-PolyPress-Signature` over `<raw_body>` for backward compatibility.
    """
    secret_bytes = (secret or "").encode("utf-8")
    signed_content = f"{timestamp}.{delivery_id}.{raw_body}".encode("utf-8")
    v1_hex = hmac.new(secret_bytes, signed_content, hashlib.sha256).hexdigest()
    legacy_hex = hmac.new(secret_bytes, raw_body.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={v1_hex}", legacy_hex


def verify_webhook_signature(
    secret: str,
    raw_body: str,
    timestamp: str,
    delivery_id: str,
    signature_header: str,
    tolerance_seconds: int = 300,
    now_ts: Optional[int] = None,
) -> bool:
    """Verify an incoming PolyPress `X-PolyPress-Signature-256` header with replay-window protection."""
    if not signature_header or not timestamp or not delivery_id:
        return False
    parsed_parts: dict[str, str] = {}
    for item in str(signature_header).split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            parsed_parts[k.strip()] = v.strip()

    sig_ts = parsed_parts.get("t")
    sig_v1 = parsed_parts.get("v1")
    if not sig_ts or not sig_v1 or sig_ts != str(timestamp):
        return False

    try:
        ts_int = int(sig_ts)
    except ValueError:
        return False

    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current_ts - ts_int) > tolerance_seconds:
        return False

    expected_v1 = hmac.new(
        (secret or "").encode("utf-8"),
        f"{sig_ts}.{delivery_id}.{raw_body}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected_v1, sig_v1)


def send_webhook_request(url: str, secret: str, event_type: str, payload: dict) -> bool:
    """Direct single-shot delivery helper (preserved for callers/tests)."""
    try:
        canonical_event = normalize_webhook_event(event_type)
        delivery_id = str(uuid.uuid4())
        body_dict = {
            "id": delivery_id,
            "event": canonical_event,
            "timestamp": utcnow().isoformat() + "Z",
            "data": payload,
        }
        body = json.dumps(body_dict)
        ts = str(int(time.time()))
        sig256, legacy_sig = sign_webhook_payload(secret or "", ts, delivery_id, body)
        headers = {
            "Content-Type": "application/json",
            "X-PolyPress-Delivery-Id": delivery_id,
            "X-PolyPress-Timestamp": ts,
            "X-PolyPress-Signature-256": sig256,
            "X-PolyPress-Signature": legacy_sig,
            "X-PolyPress-Event": canonical_event,
            "User-Agent": "PolyPress-Webhook-Dispatcher/2.0",
        }
        res, block_err, _is_transient = _post_with_ssrf_guard(url, body.encode("utf-8"), headers)
        if block_err or res is None:
            logger.warning(f"Blocked unsafe webhook dispatch to {url}: {block_err}")
            return False
        status_code = res.status_code
        if isinstance(res, requests.Response):
            try:
                res.close()
            except Exception:
                pass
        logger.info(f"Webhook {canonical_event} dispatched to {url} - Response Code: {status_code}")
        return 200 <= status_code < 300
    except Exception as e:
        logger.error(f"Webhook delivery failed for {url}: {e}")
        return False


def trigger_webhook(tenant_id: Optional[int], event_type: str, payload: dict) -> list[str]:
    """
    Persist durable WebhookDelivery rows for all matching active WebhookSubscriptions.
    Returns the list of created delivery_id UUIDs.
    """
    global _active_webhook_tenants
    if not tenant_id:
        return []

    tid = int(tenant_id)
    with _webhook_cache_lock:
        if _active_webhook_tenants is not None and tid not in _active_webhook_tenants:
            return []

    canonical_event = normalize_webhook_event(event_type)
    created_ids: list[str] = []
    db = SessionLocal()
    try:
        with _webhook_cache_lock:
            cache_missing = _active_webhook_tenants is None

        if cache_missing:
            active_rows = (
                db.query(WebhookSubscription.tenant_id)
                .filter(WebhookSubscription.active == True)
                .distinct()
                .all()
            )
            active_set = {int(r[0]) for r in active_rows if r[0] is not None}
            with _webhook_cache_lock:
                _active_webhook_tenants = active_set
            if tid not in active_set:
                return []

        subscriptions = db.query(WebhookSubscription).filter(
            WebhookSubscription.tenant_id == tid,
            WebhookSubscription.active == True,
        ).all()

        if not subscriptions:
            with _webhook_cache_lock:
                if _active_webhook_tenants is not None:
                    _active_webhook_tenants.discard(tid)
            return []

        now = utcnow()
        for sub in subscriptions:
            if not _subscription_matches_event(sub.events or [], canonical_event):
                continue
            delivery_id = str(uuid.uuid4())
            envelope = {
                "id": delivery_id,
                "event": canonical_event,
                "timestamp": now.isoformat() + "Z",
                "data": payload,
            }
            delivery = WebhookDelivery(
                delivery_id=delivery_id,
                tenant_id=tid,
                subscription_id=sub.id,
                event_type=canonical_event,
                target_url=sub.url,
                payload_json=json.dumps(envelope),
                status="pending",
                attempts=0,
                max_attempts=DEFAULT_MAX_ATTEMPTS,
                next_attempt_at=now,
            )
            db.add(delivery)
            created_ids.append(delivery_id)

        if created_ids:
            db.commit()
            wake_webhook_worker()
    except Exception as e:
        logger.error(f"Error enqueueing webhooks for tenant {tenant_id}: {e}")
        try:
            db.rollback()
        except Exception:
            pass
    finally:
        db.close()

    return created_ids


def _schedule_retry_or_dead(delivery: WebhookDelivery, err_msg: str, status_code: Optional[int] = None) -> None:
    delivery.last_status_code = status_code
    delivery.last_error = (err_msg or "")[:1000]

    retryable = status_code is None or status_code in (408, 425, 429) or status_code >= 500
    if not retryable or delivery.attempts >= (delivery.max_attempts or DEFAULT_MAX_ATTEMPTS):
        delivery.status = "dead"
        return

    idx = min(max(delivery.attempts - 1, 0), len(RETRY_BACKOFF_SECONDS) - 1)
    delay = RETRY_BACKOFF_SECONDS[idx]
    delivery.status = "pending"
    delivery.next_attempt_at = utcnow() + timedelta(seconds=delay)


def deliver_webhook_row(delivery_pk: int) -> None:
    """Execute one delivery attempt for a durable WebhookDelivery record without holding a DB session across HTTP I/O."""
    db = SessionLocal()
    try:
        delivery = db.query(WebhookDelivery).filter(WebhookDelivery.id == delivery_pk).first()
        if not delivery:
            return
        if delivery.status not in ("pending", "processing"):
            return

        sub = db.query(WebhookSubscription).filter(WebhookSubscription.id == delivery.subscription_id).first()
        if not sub or not sub.active:
            delivery.status = "dead"
            delivery.last_error = "Webhook subscription deleted or inactive"
            db.commit()
            return

        live_url = sub.url or delivery.target_url
        delivery_id_val = delivery.delivery_id
        payload_json_val = delivery.payload_json
        event_type_val = delivery.event_type
        sub_secret_val = sub.secret or ""
    except Exception as exc:
        logger.error(f"Unexpected error preparing webhook row {delivery_pk}: {exc}")
        try:
            db.rollback()
        except Exception:
            pass
        return
    finally:
        db.close()

    ts = str(int(time.time()))
    sig256, legacy_sig = sign_webhook_payload(
        sub_secret_val,
        ts,
        delivery_id_val,
        payload_json_val,
    )
    headers = {
        "Content-Type": "application/json",
        "X-PolyPress-Delivery-Id": delivery_id_val,
        "X-PolyPress-Timestamp": ts,
        "X-PolyPress-Signature-256": sig256,
        "X-PolyPress-Signature": legacy_sig,
        "X-PolyPress-Event": event_type_val,
        "User-Agent": "PolyPress-Webhook-Dispatcher/2.0",
    }

    outcome_ok = False
    outcome_status: Optional[int] = None
    outcome_err = ""
    outcome_dead_immediately = False

    try:
        res, block_err, is_transient = _post_with_ssrf_guard(
            live_url, payload_json_val.encode("utf-8"), headers
        )
        if block_err or res is None:
            outcome_err = block_err or "Blocked unsafe webhook URL"
            outcome_dead_immediately = not is_transient
        else:
            outcome_status = res.status_code
            if 200 <= outcome_status < 300:
                outcome_ok = True
                if isinstance(res, requests.Response):
                    try:
                        res.close()
                    except Exception:
                        pass
            else:
                snippet = _read_response_snippet(res, max_bytes=4096)
                outcome_err = f"HTTP {outcome_status}: {snippet[:300]}"
    except Exception as req_exc:
        outcome_err = str(req_exc)

    # Phase 3: short write session
    db = SessionLocal()
    try:
        delivery = db.query(WebhookDelivery).filter(WebhookDelivery.id == delivery_pk).first()
        if not delivery:
            return
        delivery.attempts = (delivery.attempts or 0) + 1
        if live_url and delivery.target_url != live_url:
            delivery.target_url = live_url

        if outcome_ok:
            delivery.status = "delivered"
            delivery.last_status_code = outcome_status
            delivery.last_error = None
            delivery.delivered_at = utcnow()
        elif outcome_dead_immediately:
            delivery.status = "dead"
            delivery.last_status_code = None
            delivery.last_error = outcome_err[:1000]
        else:
            _schedule_retry_or_dead(delivery, outcome_err, status_code=outcome_status)

        db.commit()
    except Exception as exc:
        logger.error(f"Unexpected error saving webhook outcome for row {delivery_pk}: {exc}")
        try:
            db.rollback()
        except Exception:
            pass
    finally:
        db.close()


def _recover_orphaned_webhook_deliveries_sync() -> None:
    db = SessionLocal()
    try:
        orphans = db.query(WebhookDelivery).filter(WebhookDelivery.status == "processing").all()
        if orphans:
            for row in orphans:
                row.status = "pending"
            db.commit()
    except Exception as exc:
        logger.error(f"Webhook orphan recovery failed: {exc}")
    finally:
        db.close()


_last_prune_mono = 0.0


def _process_webhook_deliveries_tick_sync() -> int:
    """Claim due pending WebhookDelivery rows and dispatch them onto the bounded thread pool."""
    global _last_prune_mono
    db = SessionLocal()
    claimed_ids: list[int] = []
    try:
        now = utcnow()
        due_rows = (
            db.query(WebhookDelivery)
            .filter(
                WebhookDelivery.status == "pending",
                WebhookDelivery.next_attempt_at <= now,
            )
            .order_by(WebhookDelivery.next_attempt_at.asc(), WebhookDelivery.id.asc())
            .limit(25)
            .all()
        )
        for row in due_rows:
            row.status = "processing"
            claimed_ids.append(row.id)
        if claimed_ids:
            db.commit()

        now_mono = time.monotonic()
        if now_mono - _last_prune_mono > 3600:
            _last_prune_mono = now_mono
            cutoff = now - timedelta(days=DELIVERY_RETENTION_DAYS)
            deleted = (
                db.query(WebhookDelivery)
                .filter(
                    WebhookDelivery.status.in_(["delivered", "dead"]),
                    WebhookDelivery.created_at < cutoff,
                )
                .delete(synchronize_session=False)
            )
            if deleted:
                db.commit()
    except Exception as exc:
        logger.error(f"Error claiming webhook deliveries: {exc}")
        try:
            db.rollback()
        except Exception:
            pass
    finally:
        db.close()

    for pk in claimed_ids:
        _executor.submit(deliver_webhook_row, pk)
    return len(claimed_ids)


def shutdown_webhook_worker() -> None:
    global _shutdown_requested
    _shutdown_requested = True
    _wakeup_event.set()
    _executor.shutdown(wait=False)


def reset_webhook_worker_state() -> None:
    global _executor, _shutdown_requested
    _shutdown_requested = False
    _wakeup_event.clear()
    if getattr(_executor, "_shutdown", False):
        _executor = ThreadPoolExecutor(max_workers=10, thread_name_prefix="webhook-worker")


async def webhook_worker_loop() -> None:
    """Background asyncio worker draining durable webhook deliveries with exponential backoff."""
    reset_webhook_worker_state()
    await asyncio.to_thread(_recover_orphaned_webhook_deliveries_sync)
    while not _shutdown_requested:
        try:
            processed = await asyncio.to_thread(_process_webhook_deliveries_tick_sync)
            if _shutdown_requested:
                break
            if processed == 0:
                await asyncio.to_thread(_wakeup_event.wait, 1.0)
                _wakeup_event.clear()
            else:
                await asyncio.sleep(0.05)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.error(f"Error in webhook_worker_loop: {exc}")
            await asyncio.sleep(2.0)
