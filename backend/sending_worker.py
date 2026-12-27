import time
import logging
import asyncio
from datetime import datetime, timedelta
import hmac
import html as html_lib
import smtplib
import ssl
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate, make_msgid
from email.charset import Charset, QP
from email.policy import SMTP
import re
import errno
import socket
import dns.resolver
try:
    # pyrefly: ignore [missing-import]
    import dkim
except ImportError:
    dkim = None
import threading
from sqlalchemy import func, or_
from sqlalchemy.orm import Session
from database import SessionLocal, QueueItem, Campaign, Tenant, Subscriber, TrackingLog, GlobalSettings, utcnow
from ntp_sync import get_corrected_time, get_cached_corrected_time, refresh_ntp_offset_if_needed
from analytics_service import real_tracking_filter, get_campaign_ab_metrics
from routes.campaign_routes import (
    render_email_template,
    apply_targeting_rules_to_query,
    order_subscribers_for_queue,
    get_effective_ab_variants,
)
from security_utils import is_safe_mail_host, resolve_safe_mx_ips, is_ipv6_disabled
from suppression_service import add_suppression, get_suppressed_email_set, is_suppressed, normalize_email
import auth
import linear_text

_gs_cache_lock = threading.Lock()
_gs_cache_data = None
_gs_cache_ts = 0.0


def invalidate_global_settings_cache() -> None:
    """Clear the 5s GlobalSettings snapshot cache when settings are updated."""
    global _gs_cache_data, _gs_cache_ts
    with _gs_cache_lock:
        _gs_cache_data = None
        _gs_cache_ts = 0.0


def get_cached_global_settings(force_refresh: bool = False) -> dict:
    """Return a thread-safe snapshot of GlobalSettings refreshed every 5 seconds."""
    global _gs_cache_data, _gs_cache_ts
    now_mono = time.monotonic()
    if not force_refresh and _gs_cache_data is not None and (now_mono - _gs_cache_ts) < 5.0:
        return _gs_cache_data
    with _gs_cache_lock:
        now_mono = time.monotonic()
        if not force_refresh and _gs_cache_data is not None and (now_mono - _gs_cache_ts) < 5.0:
            return _gs_cache_data
        db = SessionLocal()
        try:
            gs = db.query(GlobalSettings).first()
            snapshot = {
                "smtp_host": gs.smtp_host if gs else None,
                "smtp_port": (gs.smtp_port or 587) if gs else 587,
                "smtp_username": gs.smtp_username if gs else None,
                "smtp_password": gs.smtp_password if gs else None,
                "smtp_use_ssl": gs.smtp_use_ssl if gs else False,
                "smtp_use_tls": gs.smtp_use_tls if gs else True,
                "smtp_connection_reuse": gs.smtp_connection_reuse if (gs and gs.smtp_connection_reuse is not None) else True,
                "mail_server_identity": gs.mail_server_identity if gs else None,
                "public_url": gs.public_url if gs else None,
                "max_global_sending_threads": (gs.max_global_sending_threads or 50) if (gs and gs.max_global_sending_threads) else 50,
                "max_domain_sending_threads": (gs.max_domain_sending_threads or 20) if (gs and gs.max_domain_sending_threads) else 20,
                "disable_ipv6": bool(getattr(gs, "disable_ipv6", False)) if gs else False,
            }
            _gs_cache_data = snapshot
            _gs_cache_ts = time.monotonic()
            return snapshot
        finally:
            db.close()

# SMTP pool keys carry a per-identity credential generation instead of a password
# digest: when a tenant's SMTP password changes, the generation bumps and a fresh
# authenticated connection is opened.
_SMTP_CRED_GENERATIONS: dict[str, tuple[str, int]] = {}
_SMTP_CRED_LOCK = threading.Lock()


def _smtp_credential_generation(identity: str, password: str) -> int:
    pw = password or ""
    with _SMTP_CRED_LOCK:
        entry = _SMTP_CRED_GENERATIONS.get(identity)
        if entry is not None and hmac.compare_digest(entry[0].encode("utf-8"), pw.encode("utf-8")):
            return entry[1]
        generation = 0 if entry is None else entry[1] + 1
        _SMTP_CRED_GENERATIONS[identity] = (pw, generation)
        return generation

_URL_TOKEN_RE = re.compile(r'https?://[^\s"\'<>]+')
_UNSUB_TAIL_RE = re.compile(r'\d+/\d+(?:\?[^\s"\'<>]*)?')
_UNSUB_PATH = "/api/embed/unsubscribe/"


def _find_list_unsubscribe_url(html: str) -> str:
    """Return the first one-click unsubscribe URL in the HTML, or "".

    Scans URL tokens with linear-time patterns instead of one regex with a
    greedy prefix, which backtracked polynomially on long crafted bodies.
    """
    for token_match in _URL_TOKEN_RE.finditer(html or ""):
        token = token_match.group(0)
        idx = token.rfind(_UNSUB_PATH)
        while idx > 0:
            tail = _UNSUB_TAIL_RE.match(token, idx + len(_UNSUB_PATH))
            if tail:
                return token[:tail.end()]
            idx = token.rfind(_UNSUB_PATH, 0, idx)
    return ""


def html_to_text(html: str) -> str:
    if not html:
        return ""
    # Strip CSS/JS blocks and HTML comments before stripping tags
    # (linear-time scanners; the equivalent regexes backtracked polynomially)
    text = linear_text.strip_style_script_blocks(html)
    text = linear_text.strip_html_comments(text)
    # Replace block tags with newlines
    text = linear_text.block_tags_to_newlines(text)
    # Remove all other tags
    text = linear_text.strip_all_tags(text)
    # Unescape HTML entities cleanly
    text = html_lib.unescape(text).replace('\xa0', ' ')
    # Collapse multiple consecutive newlines
    text = re.sub(r'\n\s*\n', '\n\n', text)
    return text.strip()

def make_mime_text(content: str, subtype: str) -> MIMEText:
    charset = Charset("utf-8")
    charset.body_encoding = QP
    return MIMEText(content, subtype, charset)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sending_worker")

_mx_cache_lock = threading.Lock()
_mx_cache: dict[str, tuple[float, list[str]]] = {}
_MX_CACHE_TTL_SECONDS = 300.0
_MX_CACHE_MAX_ENTRIES = 4096


def clear_mx_cache() -> None:
    with _mx_cache_lock:
        _mx_cache.clear()


def get_mx_records(domain: str) -> list:
    norm_domain = (domain or "").strip().lower()
    if not norm_domain:
        return []
    now_mono = time.monotonic()
    with _mx_cache_lock:
        cached = _mx_cache.get(norm_domain)
        if cached and now_mono < cached[0]:
            return list(cached[1])
    try:
        answers = dns.resolver.resolve(norm_domain, 'MX')
        records = sorted([(ans.preference, str(ans.exchange).rstrip('.')) for ans in answers])
        mx_list = [r[1] for r in records if r[1]]
        if mx_list:
            rr_ttl = getattr(getattr(answers, "rrset", None), "ttl", None)
            ttl = min(_MX_CACHE_TTL_SECONDS, max(30.0, float(rr_ttl))) if rr_ttl else _MX_CACHE_TTL_SECONDS
            with _mx_cache_lock:
                if len(_mx_cache) >= _MX_CACHE_MAX_ENTRIES:
                    _mx_cache.clear()
                _mx_cache[norm_domain] = (time.monotonic() + ttl, list(mx_list))
            return mx_list
    except Exception as e:
        logger.warning(f"Failed to find MX records for {norm_domain}: {e}. Trying A record.")
    return [norm_domain]

def generate_dkim_signature(msg_bytes: bytes, tenant: Tenant) -> bytes:
    if not dkim:
        logger.error("DKIM module not loaded. Cannot sign outbound mail.")
        return msg_bytes
        
    if not tenant.dkim_private_key or not tenant.dkim_domain or not tenant.dkim_selector:
        return msg_bytes
        
    try:
        # RFC 8058 requires List-Unsubscribe and List-Unsubscribe-Post to be signed by DKIM if present
        include_headers = [b'To', b'From', b'Subject', b'Content-Type']
        
        if b'\r\n\r\n' in msg_bytes:
            header_part = msg_bytes.split(b'\r\n\r\n', 1)[0]
        else:
            header_part = msg_bytes.split(b'\n\n', 1)[0]
        if b'list-unsubscribe:' in header_part.lower():
            include_headers.append(b'List-Unsubscribe')
        if b'list-unsubscribe-post:' in header_part.lower():
            include_headers.append(b'List-Unsubscribe-Post')
            
        sig = dkim.sign(
            message=msg_bytes,
            selector=tenant.dkim_selector.encode('utf-8'),
            domain=tenant.dkim_domain.encode('utf-8'),
            privkey=tenant.dkim_private_key.encode('utf-8'),
            include_headers=include_headers
        )
        return sig + msg_bytes
    except Exception as e:
        logger.error(f"DKIM signing failed for tenant {tenant.name}: {e}")
        return msg_bytes

_NON_RECIPIENT_SMTP_KEYWORDS = (
    "relay", "auth", "credential", "login", "sender", "not verified", "unverified",
    "blacklist", "blocklist", "spamhaus", "barracuda", "policy", "dmarc", "dkim",
    "spf", "rbl", "reputation", "client host rejected", "access denied",
    "not configured", "blocked unsafe", "sender address rejected", "relay access denied",
    "authentication required",
)
_RECIPIENT_BOUNCE_PHRASES = (
    "user unknown", "no such user", "mailbox unavailable", "mailbox not found",
    "does not exist", "invalid recipient", "unknown user", "account has been disabled",
    "bad destination", "recipient address rejected", "no such recipient",
    "address rejected", "mailbox disabled", "inactive user",
)


def parse_smtp_exception(e: Exception) -> tuple[bool, int, str, bool]:
    """
    Parse an SMTP/network exception and return:
    (is_transient, code, error_message, is_recipient_bounce).
    Only genuine recipient-level permanent rejections (550/551/553 or 5.1.x DSNs)
    return is_recipient_bounce=True; relay/auth/policy/config 5xx errors never mark
    subscribers as hard-bounced.
    """
    is_transient = True
    code = 400
    msg = str(e)
    is_recipient_refused_exc = isinstance(e, smtplib.SMTPRecipientsRefused) or (
        hasattr(e, "recipients") and not isinstance(e, smtplib.SMTPSenderRefused)
    )

    if hasattr(e, "smtp_code"):
        code = getattr(e, "smtp_code", 400)
        smtp_err = getattr(e, "smtp_error", b"")
        msg = smtp_err.decode("utf-8", errors="ignore") if isinstance(smtp_err, bytes) else str(smtp_err)
        if 500 <= code < 600:
            is_transient = False
    elif hasattr(e, "recipients") and not isinstance(e, smtplib.SMTPSenderRefused):
        refused = getattr(e, "recipients", {})
        if refused:
            first_rec = list(refused.values())[0]
            code = first_rec[0]
            msg = first_rec[1].decode("utf-8", errors="ignore") if isinstance(first_rec[1], bytes) else str(first_rec[1])
            if 500 <= code < 600:
                is_transient = False
    elif isinstance(e, (smtplib.SMTPNotSupportedError, smtplib.SMTPAuthenticationError, smtplib.SMTPHeloError)):
        is_transient = False
        code = getattr(e, "smtp_code", None) or 504
        msg = str(e)
        return False, code, msg, False
    elif isinstance(e, smtplib.SMTPServerDisconnected):
        is_transient = True
        code = 421
        msg = f"SMTP Server Disconnected: {str(e)}"
    elif isinstance(e, ssl.SSLError):
        is_transient = True
        code = 454
        msg = f"TLS / SSL Handshake Error: {str(e)}"
    elif isinstance(e, OSError) and getattr(e, "errno", None) in (
        errno.ENETUNREACH,
        errno.EADDRNOTAVAIL,
        errno.EAFNOSUPPORT,
        errno.EHOSTUNREACH,
    ):
        is_transient = True
        code = 451
        msg = (
            "Network Unreachable / Address Unavailable "
            "(enable 'Disable IPv6' in Global Settings if on an IPv4-only host): "
            f"{str(e)}"
        )
    elif isinstance(e, (socket.timeout, TimeoutError, ConnectionRefusedError, ConnectionResetError, OSError)):
        is_transient = True
        code = 408
        msg = f"Network Timeout / Connection Refused: {str(e)}"

    if is_transient:
        return True, code, msg, False

    if isinstance(e, (
        smtplib.SMTPAuthenticationError,
        smtplib.SMTPHeloError,
        smtplib.SMTPSenderRefused,
        smtplib.SMTPConnectError,
        smtplib.SMTPNotSupportedError,
        smtplib.SMTPServerDisconnected,
    )):
        return False, code, msg, False

    msg_lower = (msg or "").lower()
    has_51x = bool(re.search(r"\b5\.1\.\d+\b", msg_lower)) or "5.2.1" in msg_lower
    has_non_rec_enhanced = bool(re.search(r"\b5\.(?:3|4|5|6|7)\.\d+\b", msg_lower))

    if has_non_rec_enhanced or any(kw in msg_lower for kw in _NON_RECIPIENT_SMTP_KEYWORDS):
        return False, code, msg, False

    if code in (500, 501, 502, 503, 504, 530, 534, 535, 538, 552) and not (is_recipient_refused_exc and has_51x):
        return False, code, msg, False

    is_recipient_bounce = False
    if is_recipient_refused_exc and code in (511, 550, 551, 553):
        is_recipient_bounce = True
    elif has_51x and (is_recipient_refused_exc or code in (511, 550, 551, 553, 554)):
        is_recipient_bounce = True
    elif code in (511, 550, 551, 553) and any(phrase in msg_lower for phrase in _RECIPIENT_BOUNCE_PHRASES):
        is_recipient_bounce = True

    return False, code, msg, is_recipient_bounce


def _build_mime_message_and_envelope(item: QueueItem, tenant: Tenant, body_html_override: str = None) -> tuple[bytes, str]:
    """Assemble MIME email bytes, HMAC bounce correlation headers/VERP Return-Path, and DKIM signature."""
    effective_html = body_html_override if body_html_override is not None else (getattr(item, "body_html", None) or "")
    msg = MIMEMultipart("alternative")
    msg["Subject"] = " ".join(str(item.subject or "").splitlines()).strip()

    sender_domain = tenant.dkim_domain
    if not sender_domain and tenant.bounce_email and "@" in tenant.bounce_email:
        sender_domain = tenant.bounce_email.split("@")[-1]
    if not sender_domain:
        sender_domain = socket.getfqdn()
    if not sender_domain or sender_domain == "localhost":
        sender_domain = tenant.smtp_host or "polypress.local"

    from_email = f"{tenant.mta_from_prefix or 'noreply'}@{sender_domain}"
    safe_sender_name = " ".join(str(tenant.name or "PolyPress").splitlines()).strip()
    msg["From"] = formataddr((safe_sender_name, from_email))
    msg["To"] = " ".join(str(item.email or "").splitlines()).strip()

    tenant_id_val = tenant.id or getattr(item, "tenant_id", 0) or 0
    campaign_id_val = getattr(item, "campaign_id", 0) or 0
    subscriber_id_val = getattr(item, "subscriber_id", 0) or 0
    queue_item_id_val = getattr(item, "id", 0) or 0

    bounce_sig = auth.sign_bounce_token(tenant_id_val, campaign_id_val, subscriber_id_val, queue_item_id_val)
    msg["X-PolyPress-Campaign"] = str(campaign_id_val)
    msg["X-PolyPress-Subscriber"] = str(subscriber_id_val)
    msg["X-PolyPress-QueueItem"] = str(queue_item_id_val)
    msg["X-PolyPress-Bounce-Sig"] = bounce_sig

    verp_enabled = getattr(tenant, "verp_enabled", True)
    if verp_enabled is None:
        verp_enabled = True
    if tenant.bounce_email and "@" in tenant.bounce_email and verp_enabled and (subscriber_id_val > 0 or queue_item_id_val > 0):
        envelope_sender = auth.build_verp_return_path(
            tenant.bounce_email,
            tenant_id_val,
            campaign_id_val,
            subscriber_id_val,
            queue_item_id_val,
        )
    else:
        envelope_sender = tenant.bounce_email or f"bounce@{sender_domain}"
    msg["Return-Path"] = envelope_sender

    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender_domain)

    unsubscribe_url = _find_list_unsubscribe_url(effective_html)
    if unsubscribe_url:
        msg["List-Unsubscribe"] = f"<{unsubscribe_url}>"
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"

    plain_text = html_to_text(effective_html)
    msg.attach(make_mime_text(plain_text, "plain"))
    msg.attach(make_mime_text(effective_html, "html"))

    msg_bytes = msg.as_bytes(policy=SMTP)
    msg_bytes = generate_dkim_signature(msg_bytes, tenant)
    return msg_bytes, envelope_sender


def send_external_smtp(item: QueueItem, tenant: Tenant, body_html_override: str = None) -> tuple[bool, bool, int, str, bool]:
    try:
        port = tenant.smtp_port or 587
        host = (tenant.smtp_host or "").strip() or None
        username = tenant.smtp_username
        password = tenant.smtp_password
        use_ssl = tenant.smtp_use_ssl
        use_tls = tenant.smtp_use_tls

        global_settings = get_cached_global_settings()
        global_host = (global_settings.get("smtp_host") or "").strip() or None
        if not host and global_host:
            host = global_host
            port = global_settings.get("smtp_port") or 587
            username = global_settings.get("smtp_username")
            password = global_settings.get("smtp_password")
            use_ssl = global_settings.get("smtp_use_ssl")
            use_tls = global_settings.get("smtp_use_tls")

        if not host:
            return False, False, 500, "Outbound SMTP server not configured", False

        is_safe, reason = is_safe_mail_host(host)
        if not is_safe:
            return False, False, 550, f"Blocked unsafe SMTP host: {reason}", False

        msg_bytes, envelope_sender = _build_mime_message_and_envelope(item, tenant, body_html_override=body_html_override)
        use_reuse = global_settings.get("smtp_connection_reuse", True)
        cred_gen = _smtp_credential_generation(f"{tenant.id or 0}:{host}:{port}:{username}", password)
        conn_key = f"{tenant.id or 0}:{host}:{port}:{username}:g{cred_gen}:{bool(use_ssl)}:{bool(use_tls)}"

        if use_reuse:
            server = get_pooled_smtp(conn_key, host, port, use_ssl, use_tls, username, password)
            try:
                server.sendmail(envelope_sender, item.email, msg_bytes)
                thread_local.smtp_conns[conn_key] = (server, time.monotonic())
                return True, True, 250, "Sent successfully", False
            except (smtplib.SMTPResponseException, smtplib.SMTPRecipientsRefused) as resp_exc:
                if getattr(resp_exc, "smtp_code", 0) == 421:
                    close_pooled_smtp(conn_key)
                else:
                    raise
            except (smtplib.SMTPServerDisconnected, OSError, TimeoutError, EOFError):
                close_pooled_smtp(conn_key)

        tls_ctx = ssl.create_default_context()
        if use_ssl:
            server = smtplib.SMTP_SSL(host, port, timeout=15.0, context=tls_ctx)
        else:
            server = smtplib.SMTP(host, port, timeout=15.0)
            if use_tls:
                server.ehlo()
                server.starttls(context=tls_ctx)
                server.ehlo()

        if username and password:
            server.login(username, password)

        server.sendmail(envelope_sender, item.email, msg_bytes)
        if not use_reuse:
            server.quit()
        else:
            if not hasattr(thread_local, "smtp_conns"):
                thread_local.smtp_conns = {}
            thread_local.smtp_conns[conn_key] = (server, time.monotonic())

        return True, True, 250, "Sent successfully", False
    except Exception as e:
        logger.error(f"External SMTP failed for QueueItem {item.id}: {e}")
        is_transient, code, msg, is_recipient_bounce = parse_smtp_exception(e)
        return False, is_transient, code, msg, is_recipient_bounce


def _build_direct_mta_tls_context(opportunistic: bool) -> ssl.SSLContext:
    """Build SSL context for port 25 MX STARTTLS (opportunistic unverified vs strict verification)."""
    ctx = ssl.create_default_context()
    if opportunistic:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send_direct_mta(item: QueueItem, tenant: Tenant, body_html_override: str = None) -> tuple[bool, bool, int, str, bool]:
    try:
        domain = item.email.split("@")[-1]
        mx_hosts = get_mx_records(domain)
        if not mx_hosts:
            raise Exception(f"Could not resolve mail servers for domain {domain}")

        msg_bytes, envelope_sender = _build_mime_message_and_envelope(item, tenant, body_html_override=body_html_override)
        helo_domain = get_cached_global_settings().get("mail_server_identity") or (tenant.dkim_domain or "polypress.local")
        raw_opp = getattr(tenant, "direct_send_opportunistic_tls", True)
        opportunistic_tls = True if raw_opp is None else bool(raw_opp)

        connected = False
        last_err = None
        permanent_bounce_err = None
        last_block_reason = None
        skip_ipv6_for_attempt = is_ipv6_disabled()
        ipv6_only_skipped = False
        for mx_host in mx_hosts:
            safe_ok, block_reason, safe_ips = resolve_safe_mx_ips(mx_host)
            if not safe_ok or not safe_ips:
                logger.warning(f"Blocked unsafe MX host '{mx_host}' for recipient {item.email}: {block_reason}")
                last_block_reason = block_reason
                continue
            ordered_ips = sorted(safe_ips, key=lambda ip: (1 if ":" in ip else 0))
            if skip_ipv6_for_attempt:
                ordered_ips = [ip for ip in ordered_ips if ":" not in ip]
                if not ordered_ips:
                    logger.warning(f"Skipping MX host '{mx_host}' for {item.email}: IPv6 unavailable/disabled and no IPv4 address available")
                    ipv6_only_skipped = True
                    continue
            for target_ip in ordered_ips:
                server = None
                try:
                    server = smtplib.SMTP(target_ip, 25, timeout=15.0)
                    # Preserve MX hostname for TLS SNI/certificate verification without second DNS lookup
                    server._host = mx_host
                    server.ehlo(helo_domain)
                    if server.has_extn('STARTTLS'):
                        try:
                            server.starttls(context=_build_direct_mta_tls_context(opportunistic_tls))
                            server.ehlo(helo_domain)
                        except ssl.SSLError as tls_err:
                            raise tls_err
                    server.sendmail(envelope_sender, item.email, msg_bytes)
                    server.quit()
                    connected = True
                    break
                except Exception as e:
                    if server is not None:
                        _close_smtp_conn(server)
                    parsed_transient, _pcode, _pmsg, is_rcpt_bounce = parse_smtp_exception(e)
                    if is_rcpt_bounce and permanent_bounce_err is None:
                        permanent_bounce_err = e
                        last_err = e
                        break
                    logger.warning(f"Connection to MX {mx_host} ({target_ip}) failed: {e}")
                    is_ipv6_unavail = (
                        ":" in target_ip
                        and isinstance(e, OSError)
                        and getattr(e, "errno", None) in (errno.ENETUNREACH, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)
                    )
                    if is_ipv6_unavail:
                        skip_ipv6_for_attempt = True
                    if last_err is None or not is_ipv6_unavail:
                        last_err = e
            if connected or permanent_bounce_err is not None:
                break

        if not connected:
            if permanent_bounce_err is not None:
                raise permanent_bounce_err
            if last_err is None and ipv6_only_skipped:
                return False, True, 451, "No IPv4 MX addresses available while IPv6 is disabled", False
            if last_err is None and last_block_reason:
                return False, False, 550, f"Blocked unsafe MX target: {last_block_reason}", False
            raise last_err or Exception("All MX delivery attempts failed")

        return True, True, 250, "Sent successfully", False
    except Exception as e:
        logger.error(f"Direct MTA delivery failed for QueueItem {item.id}: {e}")
        is_transient, code, msg, is_recipient_bounce = parse_smtp_exception(e)
        return False, is_transient, code, msg, is_recipient_bounce


def send_transactional_email(to_email: str, subject: str, body_html: str, tenant: Tenant):
    """
    Sends a transactional email immediately bypassing the standard outbox queue scheduling.
    """
    class MockItem:
        def __init__(self, to_email, subject, body_html):
            self.id = 0
            self.tenant_id = tenant.id if tenant else 0
            self.campaign_id = 0
            self.subscriber_id = 0
            self.email = to_email
            self.subject = subject
            self.body_html = body_html
            self.error_message = ""
            
    item = MockItem(to_email, subject, body_html)
    logger.info(f"Dispatching transactional email to {to_email} for tenant {tenant.name}...")
    
    if tenant.direct_send:
        success, is_transient, code, msg, _is_bounce = send_direct_mta(item, tenant)
    else:
        success, is_transient, code, msg, _is_bounce = send_external_smtp(item, tenant)
        
    if success:
        logger.info(f"Transactional email sent to {to_email} successfully.")
        return True, "Sent successfully"
    else:
        logger.error(f"Transactional email failed to send to {to_email}: [{code}] {msg}")
        return False, f"[{code}] {msg}"


def send_transactional_email_by_tenant_id(to_email: str, subject: str, body_html: str, tenant_id: int):
    """Background-safe wrapper that opens a short-lived DB session to load Tenant before SMTP I/O."""
    db = SessionLocal()
    tenant = None
    try:
        tenant = db.query(Tenant).filter(Tenant.id == tenant_id).first()
        if not tenant:
            logger.error(f"Transactional email skipped: Tenant ID {tenant_id} not found")
            return False, "Tenant not found"
        db.expunge(tenant)
    finally:
        db.close()
    return send_transactional_email(to_email=to_email, subject=subject, body_html=body_html, tenant=tenant)

from concurrent.futures import ThreadPoolExecutor

class TenantRateLimiter:
    def __init__(self, speed_limit_per_hour: int):
        self._lock = threading.Lock()
        self.speed_limit = speed_limit_per_hour
        self.tokens = 1.0
        self.last_update = time.monotonic()

    def update_limit(self, speed_limit_per_hour: int):
        with self._lock:
            self.speed_limit = speed_limit_per_hour

    def consume(self) -> bool:
        with self._lock:
            if self.speed_limit <= 0:
                return True
            now = time.monotonic()
            elapsed = max(0.0, now - self.last_update)
            self.last_update = now
            # Add tokens: speed_limit / 3600 per second
            self.tokens = min(10.0, self.tokens + elapsed * (self.speed_limit / 3600.0))
            if self.tokens >= 1.0:
                self.tokens -= 1.0
                return True
            return False

active_threads_lock = threading.Lock()
active_threads = {}

domain_active_threads_lock = threading.Lock()
domain_active_threads = {}

SMTP_POOL_IDLE_SECONDS = 60.0
SMTP_POOL_NOOP_INTERVAL_SECONDS = 15.0

# Thread-local storage for persistent SMTP connection pooling
thread_local = threading.local()

def get_active_threads_for_tenant(tenant_id: int) -> int:
    with active_threads_lock:
        return active_threads.get(tenant_id, 0)

def get_active_threads_for_domain(domain: str) -> int:
    if not domain:
        return 0
    with domain_active_threads_lock:
        return domain_active_threads.get(domain.lower(), 0)

def _close_smtp_conn(server) -> None:
    if server is None:
        return
    try:
        server.quit()
    except Exception:
        try:
            server.close()
        except Exception:
            pass


def _evict_idle_smtp_conns():
    if not hasattr(thread_local, "smtp_conns"):
        thread_local.smtp_conns = {}
        return
    now_mono = time.monotonic()
    stale_keys = [
        k for k, entry in thread_local.smtp_conns.items()
        if (now_mono - entry[1]) > SMTP_POOL_IDLE_SECONDS
    ]
    for k in stale_keys:
        entry = thread_local.smtp_conns.pop(k, None)
        if entry:
            _close_smtp_conn(entry[0])


def get_pooled_smtp(key: str, host: str, port: int, use_ssl: bool, use_tls: bool, username: str = None, password: str = None):
    _evict_idle_smtp_conns()

    entry = thread_local.smtp_conns.get(key)
    if entry is not None:
        server, last_used = entry
        now_mono = time.monotonic()
        if (now_mono - last_used) < SMTP_POOL_NOOP_INTERVAL_SECONDS:
            thread_local.smtp_conns[key] = (server, now_mono)
            return server
        try:
            status = server.noop()
            if status[0] == 250:
                thread_local.smtp_conns[key] = (server, time.monotonic())
                return server
        except Exception:
            pass
        thread_local.smtp_conns.pop(key, None)
        _close_smtp_conn(server)

    tls_ctx = ssl.create_default_context()
    if use_ssl:
        server = smtplib.SMTP_SSL(host, port, timeout=15.0, context=tls_ctx)
    else:
        server = smtplib.SMTP(host, port, timeout=15.0)
        if use_tls:
            server.ehlo()
            server.starttls(context=tls_ctx)
            server.ehlo()

    if username and password:
        server.login(username, password)

    thread_local.smtp_conns[key] = (server, time.monotonic())
    return server


def close_pooled_smtp(key: str):
    if hasattr(thread_local, "smtp_conns") and key in thread_local.smtp_conns:
        entry = thread_local.smtp_conns.pop(key, None)
        if entry:
            server = entry[0] if isinstance(entry, tuple) else entry
            _close_smtp_conn(server)

# Global Thread Pool Executor for concurrent sends (scales up to 200 workers)
executor = ThreadPoolExecutor(max_workers=200)
_worker_stop_event = threading.Event()
rate_limiters = {}
_rate_limiters_lock = threading.Lock()

def _reconcile_campaign_status_atomic(db: Session, campaign_id: int, campaign_name: str = ""):
    """Transition campaign status cleanly using conditional SQL updates so paused/cancelled states and pending A/B tests are never prematurely completed."""
    pending_or_sending = db.query(QueueItem).filter(
        QueueItem.campaign_id == campaign_id,
        QueueItem.status.in_(["pending", "sending"])
    ).count()

    deferred_count = db.query(QueueItem).filter(
        QueueItem.campaign_id == campaign_id,
        QueueItem.status == "deferred"
    ).count()

    ab_row = db.query(
        Campaign.ab_testing_enabled,
        Campaign.ab_winning_variant,
        Campaign.ab_variants,
    ).filter(Campaign.id == campaign_id).first()
    awaiting_ab_winner = bool(ab_row and ab_row[0] and ab_row[1] is None and bool(ab_row[2]))

    if pending_or_sending > 0:
        db.query(Campaign).filter(
            Campaign.id == campaign_id,
            Campaign.status == "flushing"
        ).update({Campaign.status: "sending"}, synchronize_session=False)
        db.commit()
    elif deferred_count > 0:
        changed = db.query(Campaign).filter(
            Campaign.id == campaign_id,
            Campaign.status == "sending"
        ).update({Campaign.status: "flushing"}, synchronize_session=False)
        db.commit()
        if changed:
            logger.info(f"Campaign '{campaign_name}' (ID: {campaign_id}) status updated to flushing ({deferred_count} deferred items remaining).")
    elif not awaiting_ab_winner:
        changed = db.query(Campaign).filter(
            Campaign.id == campaign_id,
            Campaign.status.in_(["sending", "flushing"])
        ).update({Campaign.status: "completed"}, synchronize_session=False)
        db.commit()
        if changed:
            logger.info(f"Campaign '{campaign_name}' (ID: {campaign_id}) finished dispatching all items (status: completed).")


def _render_queue_item_html(item: QueueItem, campaign: Campaign, subscriber: Subscriber, global_settings: dict) -> str:
    """Render personalized email HTML lazily in the worker when QueueItem.body_html is None."""
    if item.body_html:
        return item.body_html

    raw_body = (
        campaign.custom_html
        if campaign.is_custom_html
        else campaign.body_html
    ) or campaign.body_html or campaign.custom_html or ""
    preheader = campaign.preheader or ""
    if campaign.ab_testing_enabled and item.ab_variant:
        for v in get_effective_ab_variants(campaign):
            if v.get("id") == item.ab_variant:
                raw_body = (
                    (v.get("custom_html") if v.get("is_custom_html") else v.get("body_html"))
                    or v.get("body_html")
                    or v.get("custom_html")
                    or ""
                )
                preheader = v.get("preheader") if v.get("preheader") is not None else preheader
                break

    tracking_domain = (getattr(campaign, "tracking_domain", None) or global_settings.get("public_url") or "").strip().rstrip("/")
    return render_email_template(
        body_html=raw_body,
        subscriber=subscriber,
        tracking_domain=tracking_domain,
        campaign_id=campaign.id,
        subscriber_id=subscriber.id,
        preheader=preheader,
    )


def _run_scheduled_backup_sync():
    db = SessionLocal()
    try:
        from routes.backup_routes import perform_system_backup
        perform_system_backup(db)
    finally:
        db.close()


def deliver_item_task(
    item_id: int,
    pre_acquired: bool = False,
    pre_tenant_id: int = None,
    pre_domain: str = None,
):
    tenant_id = pre_tenant_id if pre_acquired else None
    dest_domain = pre_domain if pre_acquired else None
    acquired_tenant = bool(pre_acquired and pre_tenant_id is not None)
    acquired_domain = bool(pre_acquired and pre_domain)

    try:
        # Phase 1: Short-lived read session to load entities & render MIME input before network I/O
        db = SessionLocal()
        try:
            item = db.query(QueueItem).filter(QueueItem.id == item_id).first()
            if not item:
                return
            if not pre_acquired:
                tenant_id = item.tenant_id
                if tenant_id is not None:
                    with active_threads_lock:
                        active_threads[tenant_id] = active_threads.get(tenant_id, 0) + 1
                    acquired_tenant = True
                if item.email and "@" in item.email:
                    dest_domain = item.email.split("@")[-1].lower()
                    with domain_active_threads_lock:
                        domain_active_threads[dest_domain] = domain_active_threads.get(dest_domain, 0) + 1
                    acquired_domain = True

            if item.status not in ["sending", "pending", "deferred"]:
                return

            tenant = db.query(Tenant).filter(Tenant.id == item.tenant_id).first()
            campaign = db.query(Campaign).filter(Campaign.id == item.campaign_id).first()
            subscriber = db.query(Subscriber).filter(Subscriber.id == item.subscriber_id).first()

            # Re-check live campaign status before dispatching over SMTP to prevent paused/cancelled race
            if campaign:
                if campaign.status == "paused":
                    item.status = "pending"
                    db.commit()
                    return
                if campaign.status == "cancelled":
                    db.delete(item)
                    db.commit()
                    return
                if campaign.status not in ["sending", "flushing", "automation"]:
                    item.status = "pending"
                    db.commit()
                    return

            if not tenant or not campaign or not subscriber or subscriber.status not in ["active", "deferred"]:
                item.status = "failed"
                item.error_message = "Tenant, Campaign, or active/deferred Subscriber not found"
                item.error_code = 400
                db.commit()
                if campaign and campaign.status in ["sending", "flushing"]:
                    _reconcile_campaign_status_atomic(db, campaign.id, campaign.name or "")
                return

            if is_suppressed(db, tenant.id, item.email):
                item.status = "failed"
                item.error_code = 550
                item.error_message = "Skipped: recipient is on tenant global suppression list"
                item.last_mx_response = item.error_message
                db.query(Campaign).filter(Campaign.id == campaign.id).update(
                    {Campaign.failed_count: func.coalesce(Campaign.failed_count, 0) + 1},
                    synchronize_session=False,
                )
                db.commit()
                db.refresh(campaign)
                if campaign.status in ["sending", "flushing"]:
                    _reconcile_campaign_status_atomic(db, campaign.id, campaign.name or "")
                return

            global_settings = get_cached_global_settings()
            rendered_html = _render_queue_item_html(item, campaign, subscriber, global_settings)

            item_id_val = item.id
            tenant_id_val = tenant.id
            campaign_id_val = campaign.id
            subscriber_id_val = subscriber.id
            use_direct_send = bool(tenant.direct_send)
            retry_mins = getattr(tenant, "retry_interval_minutes", 15) or 15

            db.expunge(tenant)
            db.expunge(item)
        finally:
            db.close()

        # Phase 2: Network SMTP/Direct-MTA I/O with zero DB sessions held
        success = False
        is_transient = False
        code = 400
        msg = ""
        is_recipient_bounce = False
        if use_direct_send:
            success, is_transient, code, msg, is_recipient_bounce = send_direct_mta(
                item, tenant, body_html_override=rendered_html
            )
        else:
            success, is_transient, code, msg, is_recipient_bounce = send_external_smtp(
                item, tenant, body_html_override=rendered_html
            )

        # Phase 3: Short-lived write session to record delivery outcome
        db = SessionLocal()
        try:
            item_live = db.query(QueueItem).filter(QueueItem.id == item_id_val).first()
            campaign_live = db.query(Campaign).filter(Campaign.id == campaign_id_val).first()
            subscriber_live = db.query(Subscriber).filter(Subscriber.id == subscriber_id_val).first()
            if not item_live:
                return

            item_live.retries = (item_live.retries or 0) + 1

            if success:
                item_live.status = "sent"
                item_live.error_code = 250
                item_live.last_mx_response = "Sent successfully"
                if campaign_live:
                    db.query(Campaign).filter(Campaign.id == campaign_live.id).update(
                        {Campaign.sent_count: func.coalesce(Campaign.sent_count, 0) + 1},
                        synchronize_session=False,
                    )
            else:
                item_live.error_code = code
                item_live.last_mx_response = msg
                item_live.error_message = msg

                if is_transient:
                    item_live.status = "deferred"
                    item_live.next_attempt = utcnow() + timedelta(minutes=retry_mins)
                else:
                    item_live.status = "failed"
                    if is_recipient_bounce:
                        if campaign_live:
                            db.query(Campaign).filter(Campaign.id == campaign_live.id).update(
                                {
                                    Campaign.failed_count: func.coalesce(Campaign.failed_count, 0) + 1,
                                    Campaign.bounce_count: func.coalesce(Campaign.bounce_count, 0) + 1,
                                },
                                synchronize_session=False,
                            )
                        dest_dom = item_live.email.split("@")[-1] if (item_live.email and "@" in item_live.email) else "unknown"
                        if subscriber_live:
                            subscriber_live.status = "bounced"
                            subscriber_live.bounce_reason = f"[{code}] {msg}"
                            subscriber_live.bounce_source_email = f"SMTP/MX: {dest_dom}"
                            add_suppression(
                                db,
                                tenant_id_val,
                                subscriber_live.email,
                                reason="hard_bounce",
                                source=f"SMTP/MX: {dest_dom}",
                                details=f"[{code}] {msg}",
                                sync_subscribers=True,
                            )
                    elif campaign_live:
                        db.query(Campaign).filter(Campaign.id == campaign_live.id).update(
                            {Campaign.failed_count: func.coalesce(Campaign.failed_count, 0) + 1},
                            synchronize_session=False,
                        )

            db.commit()

            from engagement_service import trigger_engagement_recalc
            if subscriber_live:
                trigger_engagement_recalc(subscriber_live.id)

            try:
                from webhook_dispatcher import trigger_webhook
                sub_email_out = subscriber_live.email if subscriber_live else item_live.email
                sub_name_out = subscriber_live.name if subscriber_live else ""
                if success:
                    trigger_webhook(tenant_id_val, "email.sent", {
                        "campaign_id": campaign_id_val,
                        "subscriber_id": subscriber_id_val,
                        "email": sub_email_out,
                    })
                elif is_transient:
                    trigger_webhook(tenant_id_val, "email.deferred", {
                        "campaign_id": campaign_id_val,
                        "subscriber_id": subscriber_id_val,
                        "email": sub_email_out,
                        "code": code,
                        "reason": msg,
                    })
                elif is_recipient_bounce:
                    trigger_webhook(tenant_id_val, "subscriber.bounce", {
                        "id": subscriber_id_val,
                        "email": sub_email_out,
                        "name": sub_name_out,
                        "status": subscriber_live.status if subscriber_live else "bounced",
                        "reason": f"[{code}] {msg}",
                        "campaign_id": campaign_id_val,
                    })
                else:
                    trigger_webhook(tenant_id_val, "email.failed", {
                        "campaign_id": campaign_id_val,
                        "subscriber_id": subscriber_id_val,
                        "email": sub_email_out,
                        "code": code,
                        "reason": msg,
                    })
            except Exception as webhook_err:
                logger.error(f"Failed to dispatch webhooks for item {item_id_val}: {webhook_err}")

            if campaign_live:
                db.refresh(campaign_live)
                if campaign_live.status in ["sending", "flushing"]:
                    _reconcile_campaign_status_atomic(db, campaign_live.id, campaign_live.name or "")
        finally:
            db.close()

    except Exception as e:
        logger.exception(f"Error in deliver_item_task for QueueItem {item_id}: {e}")
    finally:
        if acquired_tenant and tenant_id is not None:
            with active_threads_lock:
                active_threads[tenant_id] = max(0, active_threads.get(tenant_id, 0) - 1)
        if acquired_domain and dest_domain:
            with domain_active_threads_lock:
                domain_active_threads[dest_domain] = max(0, domain_active_threads.get(dest_domain, 0) - 1)


def _recover_orphaned_queue_items_sync() -> None:
    db_recovery = SessionLocal()
    try:
        orphans = db_recovery.query(QueueItem).filter(QueueItem.status == "sending").all()
        if orphans:
            logger.info(f"Power Loss Recovery: Resetting {len(orphans)} orphaned QueueItems to pending status.")
            for o in orphans:
                o.status = "pending"
            db_recovery.commit()
    except Exception as e:
        logger.error(f"Failed running Power Loss Recovery check: {e}")
    finally:
        db_recovery.close()


def _evaluate_ab_tests_sync(db: Session, now: datetime) -> None:
    try:
        ab_campaigns = db.query(Campaign).filter(
            Campaign.ab_testing_enabled == True,
            Campaign.ab_winning_variant == None,
            Campaign.status.in_(["sending", "flushing"]),
            Campaign.sent_at != None,
        ).all()
    except Exception as ab_query_err:
        logger.error(f"Error querying A/B test campaigns: {ab_query_err}")
        return

    for ac in ab_campaigns:
        try:
            eval_hours = ac.ab_test_hours if ac.ab_test_hours is not None else 24
            eval_time = ac.sent_at + timedelta(hours=eval_hours)
            if now < eval_time:
                continue

            logger.info(f"Evaluating A/B test campaign '{ac.name}' (ID: {ac.id}) after {eval_hours} hours...")
            variants = get_effective_ab_variants(ac)
            variant_ids = [v.get("id") for v in variants if v.get("id")]
            if not variant_ids:
                continue

            metrics_list = get_campaign_ab_metrics(db, ac.id, variant_ids)
            criteria = ac.ab_winner_criteria or "open_rate"
            best_variant = variant_ids[0]
            best_tuple = (-1.0, -1)
            for m in metrics_list:
                rate = m["open_rate"] if criteria == "open_rate" else m["click_rate"]
                raw_cnt = m["opens"] if criteria == "open_rate" else m["unique_clicks"]
                logger.info(
                    f"Variant '{m['variant']}' scored rate={rate:.4f} (sent={m['sent']}, opens={m['opens']}, unique_clicks={m['unique_clicks']})"
                )
                cand = (float(rate), int(raw_cnt))
                if cand > best_tuple:
                    best_tuple = cand
                    best_variant = m["variant"]

            winner = next((v for v in variants if v.get("id") == best_variant), None)
            winner_subject = (winner.get("subject") if winner else None) or ac.subject

            sent_sub_ids = {
                r[0] for r in db.query(QueueItem.subscriber_id).filter(QueueItem.campaign_id == ac.id).all()
            }
            sent_emails = {
                normalize_email(r[0]) for r in db.query(QueueItem.email).filter(QueueItem.campaign_id == ac.id).all() if r[0]
            }
            suppressed_emails = get_suppressed_email_set(db, ac.tenant_id)

            target_lists = ac.list_ids or ([ac.list_id] if ac.list_id else [])
            sub_query = db.query(Subscriber).filter(
                Subscriber.list_id.in_(target_lists),
                Subscriber.tenant_id == ac.tenant_id,
                Subscriber.status.in_(["active", "deferred"]),
            )
            sub_query = apply_targeting_rules_to_query(sub_query, ac.target_rules or {})
            target_subscribers = sub_query.all()

            unique_subs = {}
            for sub in target_subscribers:
                em = normalize_email(sub.email)
                if not em or em in suppressed_emails or em in sent_emails:
                    continue
                if em not in unique_subs:
                    unique_subs[em] = sub

            remaining_subs = [s for s in unique_subs.values() if s.id not in sent_sub_ids]

            if remaining_subs:
                effective_order = (getattr(ac, "send_order", None) or "inherit").strip().lower()
                if effective_order == "inherit":
                    tenant_obj = db.query(Tenant).filter(Tenant.id == ac.tenant_id).first()
                    effective_order = (getattr(tenant_obj, "queue_send_order", None) or "default").strip().lower()
                remaining_subs = order_subscribers_for_queue(remaining_subs, effective_order)

                if not getattr(ac, "tracking_domain", None):
                    settings_snap = get_cached_global_settings()
                    ac.tracking_domain = (settings_snap.get("public_url") or "").rstrip("/")

            # Atomically claim ab_winning_variant and enqueue winner items in a single transaction
            claimed = db.query(Campaign).filter(
                Campaign.id == ac.id,
                Campaign.ab_winning_variant == None,
                Campaign.status.in_(["sending", "flushing"]),
            ).update({Campaign.ab_winning_variant: best_variant}, synchronize_session=False)
            if not claimed:
                db.rollback()
                continue

            if remaining_subs:
                winner_items = [
                    QueueItem(
                        tenant_id=ac.tenant_id,
                        campaign_id=ac.id,
                        subscriber_id=sub.id,
                        email=sub.email,
                        subject=winner_subject,
                        body_html=None,
                        status="pending",
                        next_attempt=now,
                        ab_variant=best_variant,
                    )
                    for sub in remaining_subs
                ]
                for offset in range(0, len(winner_items), 1000):
                    db.bulk_save_objects(winner_items[offset : offset + 1000])
                db.query(Campaign).filter(Campaign.id == ac.id).update(
                    {
                        Campaign.total_recipients: func.coalesce(Campaign.total_recipients, 0) + len(remaining_subs),
                        Campaign.status: "sending",
                    },
                    synchronize_session=False,
                )
                db.commit()
                logger.info(f"Variant '{best_variant}' declared winner and queued for {len(remaining_subs)} remaining subscribers in '{ac.name}'.")
            else:
                db.commit()
                logger.info(f"Variant '{best_variant}' declared winner for '{ac.name}' (0 remaining recipients).")
                _reconcile_campaign_status_atomic(db, ac.id, ac.name or "")
        except Exception as ab_err:
            logger.error(f"Error evaluating A/B test campaign {getattr(ac, 'id', '?')}: {ab_err}")
            try:
                db.rollback()
            except Exception:
                pass


def _process_queue_tick_sync(last_expiry_check: float) -> tuple[float, float, bool]:
    """Run one synchronous queue scheduler tick off the FastAPI asyncio event loop."""
    db = SessionLocal()
    should_run_backup = False
    try:
        now = get_cached_corrected_time()

        # Evaluate due A/B tests before status reconciliation
        _evaluate_ab_tests_sync(db, now)

        # Promote scheduled campaigns whose scheduled_send_at has arrived
        try:
            scheduled_campaigns = db.query(Campaign).filter(
                Campaign.status == "scheduled",
                Campaign.scheduled_send_at <= now
            ).all()
            for sc in scheduled_campaigns:
                logger.info(f"NTP corrected clock triggered sending for scheduled campaign '{sc.name}' (scheduled at {sc.scheduled_send_at} UTC)")
                sc.status = "sending"
                sc.sent_at = now
                db.commit()
        except Exception as se:
            logger.error(f"Error checking/promoting scheduled campaigns: {se}")

        # Reconcile campaign statuses atomically based on outbox queue items
        try:
            active_campaigns = db.query(Campaign).filter(
                Campaign.status.in_(["sending", "flushing"])
            ).all()
            for camp in active_campaigns:
                sent_items = db.query(QueueItem).filter(QueueItem.campaign_id == camp.id, QueueItem.status == "sent").count()
                failed_items = db.query(QueueItem).filter(QueueItem.campaign_id == camp.id, QueueItem.status == "failed").count()
                updates = {}
                if sent_items > (camp.sent_count or 0):
                    updates[Campaign.sent_count] = sent_items
                if failed_items > (camp.failed_count or 0):
                    updates[Campaign.failed_count] = failed_items
                if updates:
                    db.query(Campaign).filter(Campaign.id == camp.id).update(updates, synchronize_session=False)
                    db.commit()

                _reconcile_campaign_status_atomic(db, camp.id, camp.name or "")
        except Exception as rse:
            logger.error(f"Error reconciling campaign statuses: {rse}")

        # Periodically check for expired queue items (once every 60 seconds, using monotonic clock)
        now_mono = time.monotonic()
        if (last_expiry_check == 0.0) or (now_mono - last_expiry_check > 60):
            last_expiry_check = now_mono
            cutoff_date = now - timedelta(days=3)
            expired_items = (
                db.query(QueueItem)
                .join(Campaign)
                .filter(
                    QueueItem.status.in_(["pending", "deferred"]),
                    QueueItem.created_at < cutoff_date,
                    Campaign.status.in_(["sending", "flushing", "automation"]),
                    or_(
                        Campaign.status == "automation",
                        Campaign.sent_at == None,
                        Campaign.sent_at < cutoff_date,
                    ),
                )
                .all()
            )

            for exp_item in expired_items:
                exp_item.status = "failed"
                exp_item.error_message = "Queue item expired after 3 days of delivery attempts."
                exp_item.error_code = 408

                db.query(Campaign).filter(Campaign.id == exp_item.campaign_id).update(
                    {Campaign.failed_count: func.coalesce(Campaign.failed_count, 0) + 1},
                    synchronize_session=False,
                )

                sub = db.query(Subscriber).filter(Subscriber.id == exp_item.subscriber_id).first()
                if sub:
                    if sub.status == "deferred":
                        sub.status = "failed"
                        sub.bounce_reason = "Consecutive email queue timeouts of 3 days."
                        sub.bounce_source_email = "System Outbox Queue Monitor"
                    else:
                        sub.status = "deferred"
                        sub.bounce_reason = "Email queue delivery timeout of 3 days."
                        sub.bounce_source_email = "System Outbox Queue Monitor"
            if expired_items:
                db.commit()

        # Check automatic background backup schedule
        try:
            settings = db.query(GlobalSettings).first()
            if settings and settings.backup_interval_hours and settings.backup_interval_hours > 0:
                last_backup = settings.last_backup_at
                if not last_backup or (utcnow() - last_backup).total_seconds() >= settings.backup_interval_hours * 3600:
                    should_run_backup = True
        except Exception as backup_err:
            logger.error(f"Error checking automatic scheduled backup: {backup_err}")

        # Fair per-tenant round-robin batching prevents one rate-limited tenant from starving others
        global_settings = get_cached_global_settings()
        max_global_threads = global_settings.get("max_global_sending_threads", 50)
        max_domain_threads = global_settings.get("max_domain_sending_threads", 20)

        with active_threads_lock:
            total_active_threads = sum(active_threads.values())
        if total_active_threads >= max_global_threads:
            return 0.2, last_expiry_check, should_run_backup

        active_tenant_ids = [
            r[0]
            for r in (
                db.query(QueueItem.tenant_id)
                .join(Campaign)
                .filter(
                    QueueItem.status.in_(["pending", "deferred"]),
                    QueueItem.next_attempt <= now,
                    Campaign.status.in_(["sending", "flushing", "automation"]),
                )
                .distinct()
                .all()
            )
        ]
        if not active_tenant_ids:
            return 2.0, last_expiry_check, should_run_backup

        tenant_map = {
            t.id: t for t in db.query(Tenant).filter(Tenant.id.in_(active_tenant_ids)).all()
        }

        per_tenant_queues: list[list[QueueItem]] = []
        per_tenant_fetch = max(10, min(50, max_global_threads))
        for tid in active_tenant_ids:
            t_obj = tenant_map.get(tid)
            max_t_threads = (t_obj.max_sending_threads or 10) if t_obj else 10
            if get_active_threads_for_tenant(tid) >= max_t_threads:
                continue
            q_rows = (
                db.query(QueueItem)
                .join(Campaign)
                .filter(
                    QueueItem.tenant_id == tid,
                    QueueItem.status.in_(["pending", "deferred"]),
                    QueueItem.next_attempt <= now,
                    Campaign.status.in_(["sending", "flushing", "automation"]),
                )
                .order_by(QueueItem.id.asc())
                .limit(per_tenant_fetch)
                .all()
            )
            if q_rows:
                per_tenant_queues.append(q_rows)

        if not per_tenant_queues:
            return 0.25, last_expiry_check, should_run_backup

        campaign_ids_in_batch = {it.campaign_id for q in per_tenant_queues for it in q if it.campaign_id}
        live_camp_status_map = {
            cid: st for cid, st in db.query(Campaign.id, Campaign.status).filter(Campaign.id.in_(campaign_ids_in_batch)).all()
        } if campaign_ids_in_batch else {}

        # Interleave candidates round-robin across tenants so no single tenant starves others
        interleaved_candidates: list[QueueItem] = []
        max_len = max(len(q) for q in per_tenant_queues)
        for idx in range(max_len):
            for q in per_tenant_queues:
                if idx < len(q):
                    interleaved_candidates.append(q[idx])

        selected_items: list[tuple[QueueItem, int, str]] = []
        projected_total = total_active_threads
        projected_tenant: dict[int, int] = {}
        projected_domain: dict[str, int] = {}
        throttled_tenants: set[int] = set()

        for item in interleaved_candidates:
            if projected_total >= max_global_threads or len(selected_items) >= 50:
                break
            live_status = live_camp_status_map.get(item.campaign_id)
            if live_status not in ["sending", "flushing", "automation"]:
                continue

            tenant_id = item.tenant_id
            if tenant_id in throttled_tenants:
                continue

            item_domain = item.email.split("@")[-1].lower() if (item and item.email and "@" in item.email) else ""
            if item_domain:
                cur_dom = get_active_threads_for_domain(item_domain) + projected_domain.get(item_domain, 0)
                if cur_dom >= max_domain_threads:
                    continue

            tenant = tenant_map.get(tenant_id)
            if tenant:
                max_threads = tenant.max_sending_threads or 10
                cur_t = get_active_threads_for_tenant(tenant_id) + projected_tenant.get(tenant_id, 0)
                if cur_t >= max_threads:
                    throttled_tenants.add(tenant_id)
                    continue

            with _rate_limiters_lock:
                if tenant_id not in rate_limiters:
                    limit = tenant.speed_emails_per_hour if tenant else 500
                    rate_limiters[tenant_id] = TenantRateLimiter(limit)
                elif tenant:
                    rate_limiters[tenant_id].update_limit(tenant.speed_emails_per_hour)
                limiter = rate_limiters[tenant_id]

            if not limiter.consume():
                throttled_tenants.add(tenant_id)
                continue

            selected_items.append((item, tenant_id, item_domain))
            projected_total += 1
            if tenant_id is not None:
                projected_tenant[tenant_id] = projected_tenant.get(tenant_id, 0) + 1
            if item_domain:
                projected_domain[item_domain] = projected_domain.get(item_domain, 0) + 1

        if not selected_items:
            return 0.25, last_expiry_check, should_run_backup

        # Batch claim selected items in a single commit before dispatching worker threads
        selected_ids = [pair[0].id for pair in selected_items]
        db.query(QueueItem).filter(
            QueueItem.id.in_(selected_ids),
            QueueItem.status.in_(["pending", "deferred"]),
        ).update({QueueItem.status: "sending"}, synchronize_session=False)
        db.commit()

        for item, tenant_id, item_domain in selected_items:
            if tenant_id is not None:
                with active_threads_lock:
                    active_threads[tenant_id] = active_threads.get(tenant_id, 0) + 1
            if item_domain:
                with domain_active_threads_lock:
                    domain_active_threads[item_domain] = domain_active_threads.get(item_domain, 0) + 1

            try:
                executor.submit(deliver_item_task, item.id, True, tenant_id, item_domain)
            except Exception:
                if tenant_id is not None:
                    with active_threads_lock:
                        active_threads[tenant_id] = max(0, active_threads.get(tenant_id, 0) - 1)
                if item_domain:
                    with domain_active_threads_lock:
                        domain_active_threads[item_domain] = max(0, domain_active_threads.get(item_domain, 0) - 1)
                db.query(QueueItem).filter(QueueItem.id == item.id, QueueItem.status == "sending").update(
                    {QueueItem.status: "pending"}, synchronize_session=False
                )
                db.commit()
                raise

        return 0.1, last_expiry_check, should_run_backup
    finally:
        db.close()


async def process_queue():
    last_expiry_check = 0.0
    last_ntp_refresh = 0.0
    _worker_stop_event.clear()

    await asyncio.to_thread(_recover_orphaned_queue_items_sync)

    while not _worker_stop_event.is_set():
        try:
            now_mono = time.monotonic()
            if (last_ntp_refresh == 0.0) or (now_mono - last_ntp_refresh > 300):
                last_ntp_refresh = now_mono
                await asyncio.to_thread(refresh_ntp_offset_if_needed)

            sleep_secs, last_expiry_check, should_run_backup = await asyncio.to_thread(
                _process_queue_tick_sync,
                last_expiry_check,
            )

            if should_run_backup and not _worker_stop_event.is_set():
                try:
                    logger.info("Automatic backup schedule triggered.")
                    await asyncio.to_thread(_run_scheduled_backup_sync)
                except Exception as backup_err:
                    logger.error(f"Error executing automatic scheduled backup: {backup_err}")

            if _worker_stop_event.is_set():
                break
            await asyncio.sleep(sleep_secs)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.exception(f"Error in process_queue loop: {e}")
            await asyncio.sleep(5)


def start_sending_worker():
    global executor
    _worker_stop_event.clear()
    if getattr(executor, "_shutdown", False):
        executor = ThreadPoolExecutor(max_workers=200)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(process_queue())
    finally:
        loop.close()


def shutdown_sending_worker(wait: bool = True):
    """Signal the sending worker to stop and shut down its executor cleanly."""
    _worker_stop_event.set()
    try:
        executor.shutdown(wait=wait, cancel_futures=False)
    except Exception as e:
        logger.debug(f"Sending worker executor shutdown note: {e}")
