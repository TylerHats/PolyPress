from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
import os
import re
from database import get_db, User, GlobalSettings
import auth
from acme_helper import ACMEClient, acme_log_buffer, acme_lock, clear_acme_logs, log_progress
from cryptography import x509

router = APIRouter(prefix="/api/ssl", tags=["ssl"])

BASE_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
CERTS_DIR = os.path.join(BASE_DIR, "certs")

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
def _is_valid_contact_email(email: str) -> bool:
    """local@domain.tld check without a backtracking regex (CodeQL py/polynomial-redos)."""
    if len(email) > 254 or any(ch.isspace() for ch in email):
        return False
    local, sep, domain = email.partition("@")
    if not sep or not local or "@" in domain:
        return False
    return "." in domain[1:-1]


@router.get("/status")
def get_ssl_status(request: Request, db: Session = Depends(get_db), current_user: User = Depends(auth.require_super_admin)):
    is_proxy_https = request.url.scheme == "https"

    settings = db.query(GlobalSettings).first()
    if settings and settings.public_url and settings.public_url.lower().startswith("https://"):
        is_proxy_https = True

    priv_key_path = os.path.join(CERTS_DIR, "privkey.pem")
    cert_path = os.path.join(CERTS_DIR, "fullchain.pem")

    import ntp_sync
    ntp_drift = float(getattr(ntp_sync, "NTP_DRIFT_OFFSET", 0.0) or 0.0)

    status_payload = {
        "configured": False,
        "is_proxy_https": is_proxy_https,
        "ntp_drift_seconds": ntp_drift,
        "ntp_drift_warning": abs(ntp_drift) > 10.0,
        "acme_in_progress": acme_lock.locked(),
    }

    if not os.path.exists(priv_key_path) or not os.path.exists(cert_path):
        return status_payload

    try:
        with open(cert_path, "rb") as f:
            cert_data = f.read()
            cert = x509.load_pem_x509_certificate(cert_data)

        expiry = getattr(cert, "not_valid_after_utc", None)
        if not expiry:
            expiry = cert.not_valid_after

        issuer = cert.issuer.rfc4514_string()
        subject = cert.subject.rfc4514_string()

        status_payload.update({
            "configured": True,
            "expiry": expiry.isoformat(),
            "issuer": issuer,
            "subject": subject
        })
        return status_payload
    except Exception as e:
        status_payload.update({"error": str(e)})
        return status_payload


@router.post("/generate")
def generate_ssl_certificate(payload: dict, current_user: User = Depends(auth.require_super_admin)):
    domain = str(payload.get("domain") or "").strip().lower().rstrip(".")
    email = str(payload.get("email") or "").strip()
    use_staging = bool(payload.get("use_staging", True))

    if not domain or not email:
        raise HTTPException(status_code=400, detail="Domain name and email address are required")
    if not _DOMAIN_RE.match(domain):
        raise HTTPException(status_code=400, detail="Invalid domain hostname format (FQDN required, no wildcards or URLs)")
    if not _is_valid_contact_email(email):
        raise HTTPException(status_code=400, detail="Invalid contact email address")

    if not acme_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="SSL certificate generation is already in progress.")

    try:
        clear_acme_logs()
        log_progress(f"Starting SSL/TLS generation request for {domain}...")

        os.makedirs(CERTS_DIR, exist_ok=True)
        client = ACMEClient(domain=domain, email=email, use_staging=use_staging)
        client.request_certificates(CERTS_DIR)
        return {
            "status": "success",
            "logs": acme_log_buffer
        }
    except Exception as e:
        log_progress(f"ERROR: SSL generation failed: {e}")
        return {
            "status": "failed",
            "logs": acme_log_buffer
        }
    finally:
        acme_lock.release()

@router.get("/logs")
def get_ssl_logs(current_user: User = Depends(auth.require_super_admin)):
    return acme_log_buffer
