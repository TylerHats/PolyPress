import time
import email
import imaplib
import re
import ssl
import logging
import asyncio
from datetime import datetime
from typing import Optional
from sqlalchemy import func
from sqlalchemy.orm import Session
import auth
from database import SessionLocal, Tenant, Subscriber, Campaign, utcnow
from security_utils import is_safe_mail_host
from suppression_service import add_suppression, normalize_email

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("bounce_worker")

def _extract_part_text(part) -> str:
    """Safely extract text from single-part or multipart MIME parts (including message/delivery-status)."""
    try:
        if part.is_multipart():
            chunks = []
            for sub in part.get_payload() or []:
                if hasattr(sub, "as_string"):
                    chunks.append(sub.as_string())
                else:
                    chunks.append(str(sub))
            return "\n\n".join(chunks) if chunks else part.as_string()
        payload = part.get_payload(decode=True)
        if isinstance(payload, (bytes, bytearray)):
            return payload.decode("utf-8", errors="ignore")
        raw_p = part.get_payload()
        return raw_p if isinstance(raw_p, str) else ""
    except Exception:
        try:
            return part.as_string()
        except Exception:
            return ""


def parse_bounce_report(msg_bytes: bytes, expected_tenant_id: Optional[int] = None) -> dict:
    """
    Parse DSN / ARF bounce bytes and cryptographically correlate them using HMAC-signed VERP
    Return-Path addresses or X-PolyPress-Bounce-Sig headers so forged bounce emails cannot
    suppress valid subscribers. Ignores delayed/4xx/delivered notices, OOO auto-replies,
    and FBL 'not-spam' feedback reports.
    """
    msg = email.message_from_bytes(msg_bytes)

    campaign_id = None
    subscriber_id = None
    queue_item_id = None
    bounce_sig = None
    bounced_email = None
    diagnostic_code = None
    dsn_action = None
    dsn_status = None
    feedback_type = None
    has_delivery_status = False
    is_spam = False
    should_ignore = False
    ignore_reason = None
    sender_email = msg.get("From", "Unknown Sender")

    for part in msg.walk():
        content_type = part.get_content_type()
        if content_type == "message/feedback-report":
            report_str = _extract_part_text(part)
            m_ft = re.search(r"Feedback-Type:\s*([^\r\n]+)", report_str, re.IGNORECASE)
            if m_ft:
                feedback_type = m_ft.group(1).strip().lower()
                if feedback_type in ("not-spam", "opt-out"):
                    is_spam = False
                    should_ignore = True
                    ignore_reason = f"Feedback-Type: {feedback_type}"
                elif feedback_type in ("abuse", "fraud", "virus", "other"):
                    is_spam = True
            else:
                is_spam = True
            if not bounced_email:
                m_rcpt = re.search(r"Original-Rcpt-To:\s*<?([^\s>]+)>?", report_str, re.IGNORECASE)
                if m_rcpt:
                    bounced_email = m_rcpt.group(1).strip()

        if content_type == "message/delivery-status":
            has_delivery_status = True
            delivery_str = _extract_part_text(part)
            if delivery_str:
                match_action = re.search(r"Action:\s*([a-zA-Z-]+)", delivery_str, re.IGNORECASE)
                if match_action:
                    dsn_action = match_action.group(1).strip().lower()
                match_status = re.search(r"Status:\s*(\d+\.\d+\.\d+)", delivery_str, re.IGNORECASE)
                if match_status:
                    dsn_status = match_status.group(1).strip()
                match_rec = re.search(
                    r"(?:Final-Recipient|Original-Recipient):\s*(?:rfc822;)?\s*([^\s<>]+@[^\s<>]+)",
                    delivery_str,
                    re.IGNORECASE,
                )
                if match_rec:
                    bounced_email = match_rec.group(1).strip()
                match_diag = re.search(r"Diagnostic-Code:\s*([^\n\r]+)", delivery_str, re.IGNORECASE)
                if match_diag:
                    diagnostic_code = match_diag.group(1).strip()

        if content_type == "message/rfc822":
            payload_list = part.get_payload()
            if isinstance(payload_list, list) and payload_list:
                orig_msg_bytes = payload_list[0].as_bytes()
                orig_msg = email.message_from_bytes(orig_msg_bytes)
                if orig_msg.get("X-PolyPress-Campaign") and str(orig_msg.get("X-PolyPress-Campaign")).strip().isdigit():
                    campaign_id = int(str(orig_msg.get("X-PolyPress-Campaign")).strip())
                if orig_msg.get("X-PolyPress-Subscriber") and str(orig_msg.get("X-PolyPress-Subscriber")).strip().isdigit():
                    subscriber_id = int(str(orig_msg.get("X-PolyPress-Subscriber")).strip())
                if orig_msg.get("X-PolyPress-QueueItem") and str(orig_msg.get("X-PolyPress-QueueItem")).strip().isdigit():
                    queue_item_id = int(str(orig_msg.get("X-PolyPress-QueueItem")).strip())
                if orig_msg.get("X-PolyPress-Bounce-Sig"):
                    bounce_sig = str(orig_msg.get("X-PolyPress-Bounce-Sig")).strip()
                if not bounced_email:
                    bounced_email = orig_msg.get("To")

    raw_text = msg_bytes.decode('utf-8', errors='ignore')

    if campaign_id is None:
        m = re.search(r'X-PolyPress-Campaign:\s*(\d+)', raw_text, re.IGNORECASE)
        if m:
            campaign_id = int(m.group(1))

    if subscriber_id is None:
        m = re.search(r'X-PolyPress-Subscriber:\s*(\d+)', raw_text, re.IGNORECASE)
        if m:
            subscriber_id = int(m.group(1))

    if queue_item_id is None:
        m = re.search(r'X-PolyPress-QueueItem:\s*(\d+)', raw_text, re.IGNORECASE)
        if m:
            queue_item_id = int(m.group(1))

    if not bounce_sig:
        m = re.search(r'X-PolyPress-Bounce-Sig:\s*([0-9a-fA-F]{16})', raw_text, re.IGNORECASE)
        if m:
            bounce_sig = m.group(1).strip()

    if not diagnostic_code:
        m = re.search(r'Diagnostic-Code:\s*([^\n\r]+)', raw_text, re.IGNORECASE)
        if m:
            diagnostic_code = m.group(1).strip()

    if not diagnostic_code:
        m = re.search(r'(\d{3}\s+[\d\.]+[\w\s:-]+)', raw_text)
        if m:
            diagnostic_code = m.group(1).strip()

    if not bounced_email:
        email_pattern = r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'
        fail_matches = re.findall(rf'(?:failed|undeliverable|bounced|recipient|to)\s+<?({email_pattern})>?', raw_text, re.IGNORECASE)
        if fail_matches:
            bounced_email = fail_matches[0]

    # 1. Verify HMAC-signed VERP recipient in envelope/header fields first
    verified = False
    verification_method = None
    tenant_id_resolved = None
    verp_candidates = [
        msg.get("Delivered-To", ""),
        msg.get("X-Original-To", ""),
        msg.get("Envelope-To", ""),
        msg.get("To", ""),
        msg.get("Return-Path", ""),
    ] + msg.get_all("Received", []) + [raw_text]

    for candidate in verp_candidates:
        if not candidate:
            continue
        verp_data = auth.parse_and_verify_verp_address(str(candidate), expected_tenant_id=expected_tenant_id)
        if verp_data:
            verified = True
            verification_method = "verp"
            tenant_id_resolved = verp_data["tenant_id"]
            campaign_id = verp_data["campaign_id"]
            subscriber_id = verp_data["subscriber_id"]
            queue_item_id = verp_data["queue_item_id"]
            break

    # 2. Fallback to HMAC-signed X-PolyPress-Bounce-Sig header correlation
    if (
        not verified
        and expected_tenant_id is not None
        and bounce_sig
        and campaign_id is not None
        and subscriber_id is not None
        and queue_item_id is not None
    ):
        if auth.verify_bounce_token(expected_tenant_id, campaign_id, subscriber_id, queue_item_id, bounce_sig):
            verified = True
            verification_method = "header_hmac"
            tenant_id_resolved = int(expected_tenant_id)

    # Determine whether this notice represents a non-failure (delay/4xx/OOO/not-spam)
    if not should_ignore and not is_spam:
        if dsn_action in ("delayed", "delivered", "relayed", "expanded"):
            should_ignore = True
            ignore_reason = f"Non-failure DSN Action: {dsn_action}"
        elif dsn_status and (dsn_status.startswith("2.") or dsn_status.startswith("4.")):
            should_ignore = True
            ignore_reason = f"Non-permanent DSN Status: {dsn_status}"
        elif not has_delivery_status:
            auto_submitted = (msg.get("Auto-Submitted") or "").strip().lower()
            subj_str = str(msg.get("Subject") or "")
            x_auto = (msg.get("X-Autoreply") or msg.get("X-Autorespond") or "").strip()
            has_perm_5xx = bool(
                re.search(r"(?:^|\s)5\d{2}(?:\s|-|$)", diagnostic_code or "")
                or re.search(r"\b5\.\d+\.\d+\b", (diagnostic_code or "") + " " + raw_text[:4000])
            )
            if not has_perm_5xx and (
                auto_submitted.startswith("auto-replied")
                or bool(x_auto)
                or bool(re.search(r"\b(out of office|automatic reply|auto.?reply|vacation|away from my mail|oof)\b", subj_str, re.IGNORECASE))
            ):
                should_ignore = True
                ignore_reason = "Out-of-Office / Auto-Responder notice"
        elif diagnostic_code and re.search(r"(?:^|\s)4\d{2}(?:\s|-|$)", diagnostic_code) and not re.search(r"(?:^|\s)5\d{2}(?:\s|-|$)", diagnostic_code):
            should_ignore = True
            ignore_reason = f"Transient 4xx DSN diagnostic: {diagnostic_code[:80]}"

    return {
        "tenant_id": tenant_id_resolved,
        "campaign_id": campaign_id,
        "subscriber_id": subscriber_id,
        "queue_item_id": queue_item_id,
        "bounced_email": bounced_email,
        "diagnostic_code": diagnostic_code or "No diagnostic code resolved in DSN.",
        "dsn_action": dsn_action,
        "dsn_status": dsn_status,
        "is_spam": is_spam,
        "ignore": should_ignore,
        "ignore_reason": ignore_reason,
        "sender_email": sender_email,
        "verified": verified,
        "verification_method": verification_method,
    }


def process_tenant_bounces(db: Session, tenant: Tenant):
    if not tenant.imap_host or not tenant.imap_username or not tenant.imap_password:
        return

    is_safe, reason = is_safe_mail_host(tenant.imap_host)
    if not is_safe:
        logger.warning(f"Blocked unsafe IMAP bounce host '{tenant.imap_host}' for tenant {tenant.name}: {reason}")
        return
        
    logger.info(f"Checking bounces for tenant: {tenant.name} via IMAP {tenant.imap_host}")
    imap = None
    try:
        if tenant.imap_use_ssl:
            imap = imaplib.IMAP4_SSL(
                tenant.imap_host,
                tenant.imap_port or 993,
                ssl_context=ssl.create_default_context(),
                timeout=15,
            )
        else:
            imap = imaplib.IMAP4(tenant.imap_host, tenant.imap_port or 143, timeout=15)
            
        imap._encoding = "utf-8"
        imap.login(tenant.imap_username, tenant.imap_password)
        imap.select("INBOX")
        
        status, messages = imap.search(None, "UNSEEN")
        if status != "OK" or not messages or not messages[0]:
            return
            
        msg_ids = messages[0].split()
        logger.info(f"Found {len(msg_ids)} unread bounce emails")
        
        for msg_id in msg_ids:
            try:
                res, data = imap.fetch(msg_id, "(RFC822)")
                if res != "OK" or not data:
                    continue

                msg_bytes = None
                for item in data:
                    if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
                        msg_bytes = bytes(item[1])
                        break
                if not msg_bytes:
                    continue

                bounce_info = parse_bounce_report(msg_bytes, expected_tenant_id=tenant.id)

                if bounce_info.get("ignore"):
                    logger.info(
                        f"Ignoring non-permanent IMAP notice for tenant {tenant.id} ({bounce_info.get('ignore_reason')})"
                    )
                    imap.store(msg_id, "+FLAGS", "\\Seen")
                    continue

                if not bounce_info.get("verified"):
                    logger.warning(
                        f"Rejected unverified/forged IMAP bounce for tenant {tenant.id} from {bounce_info.get('sender_email')}"
                    )
                    imap.store(msg_id, "+FLAGS", "\\Seen")
                    continue
                
                # Locate subscriber strictly within this tenant
                subscriber = None
                if bounce_info["subscriber_id"]:
                    subscriber = db.query(Subscriber).filter(
                        Subscriber.id == bounce_info["subscriber_id"],
                        Subscriber.tenant_id == tenant.id
                    ).first()
                    
                if not subscriber and bounce_info["bounced_email"]:
                    norm_em = normalize_email(bounce_info["bounced_email"])
                    if norm_em:
                        subscriber = db.query(Subscriber).filter(
                            func.lower(Subscriber.email) == norm_em,
                            Subscriber.tenant_id == tenant.id
                        ).first()
                    
                if subscriber:
                    is_spam = bool(bounce_info["is_spam"])
                    new_status = "spam" if is_spam else "bounced"
                    suppression_reason = "complaint" if is_spam else "hard_bounce"
                    webhook_event = "subscriber.complaint" if is_spam else "subscriber.bounce"

                    if subscriber.status != new_status:
                        subscriber.status = new_status
                        if is_spam:
                            subscriber.complaint_reason = bounce_info["diagnostic_code"]
                        else:
                            subscriber.bounce_reason = bounce_info["diagnostic_code"]
                        subscriber.bounce_source_email = bounce_info["sender_email"]
                        
                        logger.info(
                            f"Updated subscriber {subscriber.email} to {new_status} "
                            f"(method={bounce_info['verification_method']}, reason={bounce_info['diagnostic_code']})"
                        )
                        
                        if bounce_info["campaign_id"]:
                            db.query(Campaign).filter(
                                Campaign.id == bounce_info["campaign_id"],
                                Campaign.tenant_id == tenant.id,
                            ).update(
                                {Campaign.bounce_count: func.coalesce(Campaign.bounce_count, 0) + 1},
                                synchronize_session=False,
                            )

                    add_suppression(
                        db,
                        tenant.id,
                        subscriber.email,
                        reason=suppression_reason,
                        source=f"IMAP ({bounce_info.get('verification_method') or 'verp'})",
                        details=bounce_info["diagnostic_code"],
                        sync_subscribers=True,
                    )
                    db.commit()
                    
                    from webhook_dispatcher import trigger_webhook
                    trigger_webhook(tenant.id, webhook_event, {
                        "id": subscriber.id,
                        "email": subscriber.email,
                        "name": subscriber.name,
                        "status": subscriber.status,
                        "reason": bounce_info["diagnostic_code"],
                        "source": bounce_info["sender_email"],
                        "campaign_id": bounce_info["campaign_id"]
                    })
                    
                if getattr(tenant, "imap_delete_processed", False):
                    imap.store(msg_id, "+FLAGS", "\\Deleted")
                else:
                    imap.store(msg_id, "+FLAGS", "\\Seen")
            except Exception as e:
                logger.error(f"Error processing IMAP message {msg_id}: {e}")
                try:
                    db.rollback()
                except Exception:
                    pass
                
        if getattr(tenant, "imap_delete_processed", False):
            imap.expunge()
        try:
            imap.close()
        except Exception:
            pass
    except Exception as e:
        logger.error(f"IMAP connection failed for tenant {tenant.name}: {e}")
    finally:
        if imap:
            try:
                imap.logout()
            except:
                pass

def _process_tenant_bounces_for_id(tenant_id: int):
    db = SessionLocal()
    try:
        tenant = db.query(Tenant).filter(Tenant.id == tenant_id).first()
        if tenant:
            process_tenant_bounces(db, tenant)
    finally:
        db.close()


async def bounce_worker_loop():
    while True:
        db = SessionLocal()
        try:
            tenant_ids = [r[0] for r in db.query(Tenant.id).all()]
        except Exception as e:
            logger.error(f"Error querying tenants in bounce worker loop: {e}")
            tenant_ids = []
        finally:
            db.close()

        for tid in tenant_ids:
            try:
                await asyncio.to_thread(_process_tenant_bounces_for_id, tid)
            except Exception as e:
                logger.error(f"Error in bounce worker for tenant {tid}: {e}")
            await asyncio.sleep(1)

        await asyncio.sleep(300)

def start_bounce_worker():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(bounce_worker_loop())
