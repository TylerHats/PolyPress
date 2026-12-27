import os
import json
import sqlite3
import tempfile
from datetime import datetime, timezone
from typing import List, Optional
from sqlalchemy import create_engine, Column, Integer, String, Boolean, DateTime, ForeignKey, Text, JSON, Float, UniqueConstraint, text, inspect, event, func, case
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from sqlalchemy.pool import NullPool
from sqlalchemy.types import TypeDecorator
from crypto_utils import encrypt_secret, decrypt_secret, is_encrypted


def utcnow() -> datetime:
    """Return current UTC time as a naive datetime compatible with existing SQLite columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


_SECRET_TABLE_COLUMNS = [
    ("global_settings", "oidc_client_secret"),
    ("global_settings", "smtp_password"),
    ("global_settings", "external_backup_auth_header"),
    ("global_settings", "backup_token"),
    ("tenants", "smtp_password"),
    ("tenants", "imap_password"),
    ("tenants", "dkim_private_key"),
    ("tenants", "bounce_webhook_token"),
    ("users", "totp_secret"),
    ("webhook_subscriptions", "secret"),
]

_UNSAFE_BRANDING_EXTS = {".html", ".htm", ".xhtml", ".svg", ".svgz", ".js", ".mjs", ".php"}


def validate_backup_zip_file(zip_path: str, write_log_fn=None) -> tuple[bool, str, str]:
    """
    Extract zip_path to a temporary directory and verify:
    1. Valid archive without Zip Slip / zip-bombs
    2. Contains polypress.db passing SQLite PRAGMA quick_check
    3. Any enc:v1: secrets inside polypress.db can be decrypted with the active master key.
    Returns (is_valid, reason, temp_extract_dir). Caller must remove temp_extract_dir when done.
    """
    import shutil
    from security_utils import safe_extract_zip

    temp_extract = tempfile.mkdtemp(prefix="polypress_restore_val_")
    try:
        safe_extract_zip(zip_path, temp_extract)
        restored_db = os.path.join(temp_extract, "polypress.db")
        if not os.path.isfile(restored_db):
            return False, "Backup archive does not contain polypress.db", temp_extract

        conn = sqlite3.connect(restored_db)
        try:
            qc_rows = conn.execute("PRAGMA quick_check;").fetchall()
            if not qc_rows or str(qc_rows[0][0]).lower() != "ok":
                return False, f"SQLite integrity check failed on restored polypress.db: {qc_rows}", temp_extract

            tables = {
                r[0].lower()
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            for table_name, col_name in _SECRET_TABLE_COLUMNS:
                if table_name.lower() not in tables:
                    continue
                cols = {r[1].lower() for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
                if col_name.lower() not in cols:
                    continue
                rows = conn.execute(
                    f"SELECT id, {col_name} FROM {table_name} WHERE {col_name} IS NOT NULL AND {col_name} != ''"
                ).fetchall()
                for row_id, raw_val in rows:
                    if isinstance(raw_val, str) and is_encrypted(raw_val):
                        if decrypt_secret(raw_val) is None:
                            return (
                                False,
                                f"Master key mismatch: cannot decrypt {table_name}.{col_name} (row id={row_id}). "
                                "Set matching POLYPRESS_MASTER_KEY or restore matching .polypress_master.key before restoring.",
                                temp_extract,
                            )
        finally:
            conn.close()

        restored_history_db = os.path.join(temp_extract, "polypress_history.db")
        if os.path.isfile(restored_history_db):
            hconn = sqlite3.connect(restored_history_db)
            try:
                h_qc = hconn.execute("PRAGMA quick_check;").fetchall()
                if not h_qc or str(h_qc[0][0]).lower() != "ok":
                    return False, f"SQLite integrity check failed on restored polypress_history.db: {h_qc}", temp_extract
            finally:
                hconn.close()

        return True, "", temp_extract
    except Exception as exc:
        if write_log_fn:
            write_log_fn(f"Backup validation error: {exc}")
        shutil.rmtree(temp_extract, ignore_errors=True)
        return False, str(exc), ""


BASE_DIR = os.path.realpath(os.path.dirname(__file__))
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'polypress.db')}")

def check_and_apply_restore():
    root_dir = os.path.realpath(os.path.join(BASE_DIR, ".."))
    backup_dir = os.path.join(root_dir, "backups")
    restore_zip = os.path.join(backup_dir, "restore.zip")
    log_file = os.path.join(backup_dir, "restore.log")
    
    if os.path.exists(restore_zip):
        def write_log(msg):
            print(msg)
            try:
                with open(log_file, "a") as f:
                    f.write(f"{utcnow().isoformat()} - {msg}\n")
            except Exception:
                pass
                
        write_log("\n" + "="*80)
        write_log("=== OUT-OF-BAND RESTORE SYSTEM ACTIVATED ===")
        write_log(f"Found restore zip at: {restore_zip} (Size: {os.path.getsize(restore_zip)} bytes)")

        import shutil
        temp_extract = ""
        rollback_backups = []
        try:
            write_log("Validating and extracting zip archive securely...")
            valid, reason, temp_extract = validate_backup_zip_file(restore_zip, write_log_fn=write_log)
            if not valid:
                write_log(f"RESTORE ABORTED: {reason}")
                return

            restored_db = os.path.join(temp_extract, "polypress.db")
            write_log(f"Validated restored database: {restored_db} (Size: {os.path.getsize(restored_db)} bytes)")

            target_db_url = DATABASE_URL
            if target_db_url.startswith("sqlite:///"):
                target_db_path = target_db_url.replace("sqlite:///", "")
            else:
                target_db_path = os.path.realpath(os.path.join(BASE_DIR, "polypress.db"))
            write_log(f"Target database path resolved to: {target_db_path}")

            target_history_url = os.getenv("HISTORY_DATABASE_URL")
            if not target_history_url:
                if target_db_url.startswith("sqlite:///"):
                    db_dir = os.path.dirname(target_db_path) or "."
                    target_history_path = os.path.join(db_dir, "polypress_history.db")
                else:
                    target_history_path = os.path.realpath(os.path.join(BASE_DIR, "polypress_history.db"))
            else:
                if target_history_url.startswith("sqlite:///"):
                    target_history_path = target_history_url.replace("sqlite:///", "")
                else:
                    target_history_path = os.path.realpath(os.path.join(BASE_DIR, "polypress_history.db"))
            write_log(f"Target history database path resolved to: {target_history_path}")

            # Stage existing DBs as rollback copies rather than deleting irreversibly first
            for path in [target_db_path, target_history_path]:
                for ext in ["", "-wal", "-shm"]:
                    file_to_move = path + ext
                    if os.path.exists(file_to_move):
                        bak_path = file_to_move + ".pre_restore.bak"
                        shutil.move(file_to_move, bak_path)
                        rollback_backups.append((bak_path, file_to_move))

            try:
                os.makedirs(os.path.dirname(target_db_path) or ".", exist_ok=True)
                shutil.copy2(restored_db, target_db_path)
                write_log(f"Restored base database file to: {target_db_path} (Size: {os.path.getsize(target_db_path)} bytes)")

                restored_history_db = os.path.join(temp_extract, "polypress_history.db")
                if os.path.isfile(restored_history_db):
                    os.makedirs(os.path.dirname(target_history_path) or ".", exist_ok=True)
                    shutil.copy2(restored_history_db, target_history_path)
                    write_log(f"Restored history database file to: {target_history_path} (Size: {os.path.getsize(target_history_path)} bytes)")
                else:
                    write_log("No history database file found in backup ZIP.")

                # Remove rollback DB copies after verified copy success
                for bak_path, _orig_path in rollback_backups:
                    if os.path.exists(bak_path):
                        try:
                            os.remove(bak_path)
                        except Exception:
                            pass
                rollback_backups.clear()
            except Exception as copy_err:
                write_log(f"Error copying restored databases, rolling back: {copy_err}")
                for bak_path, orig_path in rollback_backups:
                    if os.path.exists(bak_path):
                        shutil.move(bak_path, orig_path)
                raise

            # Restore branding folder safely (only if directory, skipping active content scripts)
            restored_branding = os.path.join(temp_extract, "branding")
            if os.path.isdir(restored_branding):
                branding_dest = os.path.join(root_dir, "branding")
                write_log(f"Restoring branding assets to: {branding_dest}")
                if os.path.exists(branding_dest):
                    for item in os.listdir(branding_dest):
                        item_p = os.path.join(branding_dest, item)
                        try:
                            if os.path.isdir(item_p):
                                shutil.rmtree(item_p)
                            else:
                                os.remove(item_p)
                        except Exception:
                            pass
                else:
                    os.makedirs(branding_dest, exist_ok=True)

                for root_b, _dirs_b, files_b in os.walk(restored_branding):
                    rel_dir = os.path.relpath(root_b, restored_branding)
                    dst_dir = branding_dest if rel_dir == "." else os.path.join(branding_dest, rel_dir)
                    os.makedirs(dst_dir, exist_ok=True)
                    for fname in files_b:
                        ext = os.path.splitext(fname)[1].lower()
                        if ext in _UNSAFE_BRANDING_EXTS:
                            write_log(f"Skipped unsafe branding asset file: {fname}")
                            continue
                        shutil.copy2(os.path.join(root_b, fname), os.path.join(dst_dir, fname))
                write_log("Restored branding assets successfully.")
            else:
                write_log("No branding assets directory found in backup ZIP.")

            write_log("Restore completed successfully.")
        except Exception as e:
            write_log(f"RESTORE CRITICAL ERROR: {e}")
        finally:
            if temp_extract and os.path.exists(temp_extract):
                shutil.rmtree(temp_extract, ignore_errors=True)
            if os.path.exists(restore_zip):
                try:
                    os.remove(restore_zip)
                    write_log(f"Deleted trigger zip file: {restore_zip}")
                except Exception as de:
                    write_log(f"Error deleting trigger zip file: {de}")
        write_log("=== OUT-OF-BAND RESTORE SYSTEM COMPLETED ===")
        write_log("="*80 + "\n")

# Run it immediately during import sequence
check_and_apply_restore()

def _configure_sqlite_connection(dbapi_conn, connection_record):
    """Configure SQLite busy timeout, WAL concurrency, foreign keys, and memory pragmas in safe order."""
    cursor = dbapi_conn.cursor()
    cursor.execute("PRAGMA busy_timeout=10000;")
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.execute("PRAGMA temp_store=MEMORY;")
    cursor.execute("PRAGMA cache_size=-64000;")
    cursor.close()


def _create_configured_engine(db_url: str):
    if db_url.startswith("sqlite"):
        kwargs = {"connect_args": {"check_same_thread": False, "timeout": 15.0}}
        if ":memory:" not in db_url:
            kwargs["poolclass"] = NullPool
        eng = create_engine(db_url, **kwargs)
        event.listen(eng, "connect", _configure_sqlite_connection)
        return eng
    return create_engine(db_url, pool_size=20, max_overflow=30, pool_pre_ping=True)


engine = _create_configured_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

CURRENT_SCHEMA_VERSION = 19
SCHEMA_MISMATCH = False
DB_SCHEMA_VERSION = 0
CURRENT_HISTORY_SCHEMA_VERSION = 1
DB_HISTORY_SCHEMA_VERSION = 0


class EncryptedString(TypeDecorator):
    """Transparently encrypts string secrets at rest in SQLite/SQL using Fernet."""
    impl = String
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None or value == "":
            return value
        return encrypt_secret(value)

    def process_result_value(self, value, dialect):
        if value is None or value == "":
            return value
        return decrypt_secret(value)


class EncryptedText(TypeDecorator):
    """Transparently encrypts multi-line text secrets (such as DKIM PEM keys) at rest."""
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None or value == "":
            return value
        return encrypt_secret(value)

    def process_result_value(self, value, dialect):
        if value is None or value == "":
            return value
        return decrypt_secret(value)

class GlobalSettings(Base):
    __tablename__ = "global_settings"
    
    id = Column(Integer, primary_key=True, index=True)
    app_name = Column(String, default="PolyPress")
    app_logo = Column(String, nullable=True) # Base64 or local file path
    public_url = Column(String, nullable=True) # Public facing domain base URL
    trusted_proxy_ips = Column(String, default="127.0.0.1,::1") # Trusted reverse proxy IPs/CIDRs/presets
    oidc_enabled = Column(Boolean, default=False)
    oidc_issuer = Column(String, nullable=True)
    oidc_client_id = Column(String, nullable=True)
    oidc_client_secret = Column(EncryptedString, nullable=True)
    oidc_redirect_url = Column(String, nullable=True)
    
    # Access controls
    allowed_domains = Column(String, nullable=True) # Comma-separated domains (e.g. "company.com,org.net")
    auto_create_tenants = Column(Boolean, default=True) # Automatically create a tenant for a new OIDC domain
    local_login_enabled = Column(Boolean, default=True) # Disable local email/pass login if OIDC is only option
    oidc_require_email_verified = Column(Boolean, default=False) # Enforce email_verified claim only when opted in
    mail_server_identity = Column(String, nullable=True) # Domain name for HELO/EHLO handshake
    sending_ip_override = Column(String, nullable=True) # IP override for reverse DNS / SPF diagnostics
    disable_ipv6 = Column(Boolean, nullable=True, default=None) # Force IPv4-only outbound DNS/connections (None = auto-detect on launch)
    
    # Global Worker & Concurrency Scaling Settings
    max_global_sending_threads = Column(Integer, default=50)
    max_domain_sending_threads = Column(Integer, default=20)
    smtp_connection_reuse = Column(Boolean, default=True)
    
    # Global SMTP relay fallback settings
    smtp_host = Column(String, nullable=True)
    smtp_port = Column(Integer, nullable=True)
    smtp_username = Column(String, nullable=True)
    smtp_password = Column(EncryptedString, nullable=True)
    smtp_use_ssl = Column(Boolean, default=False)
    smtp_use_tls = Column(Boolean, default=True)
    
    # Auto-updates and Backups API
    auto_update = Column(Boolean, default=False)
    update_channel = Column(String, default="stable")
    backup_token = Column(EncryptedString, nullable=True)
    external_backup_url = Column(String, nullable=True)
    external_backup_auth_header = Column(EncryptedString, nullable=True)
    schema_version = Column(Integer, default=CURRENT_SCHEMA_VERSION)
    legacy_unsub_cutoff_campaign_id = Column(Integer, default=0)
    
    # Dynamic OIDC claim mappings
    oidc_role_claim = Column(String, default="role")
    oidc_tenant_claim = Column(String, default="tenant")
    oidc_super_admin_value = Column(String, default="super_admin")
    oidc_tenant_admin_value = Column(String, default="tenant_admin")
    oidc_tenant_user_value = Column(String, default="tenant_user")
    
    # Auto-backup scheduler
    backup_interval_hours = Column(Integer, default=0)
    backup_retention_count = Column(Integer, default=10)
    last_backup_at = Column(DateTime, nullable=True)
    
    # History logs settings
    history_retention_days = Column(Integer, default=30)
    history_record_frequency_hours = Column(Integer, default=24)
    
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

class Tenant(Base):
    __tablename__ = "tenants"
    
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, unique=True, index=True)
    logo_path = Column(String, nullable=True)
    
    # Outgoing Email Server Settings
    smtp_host = Column(String, nullable=True)
    smtp_port = Column(Integer, nullable=True)
    smtp_username = Column(String, nullable=True)
    smtp_password = Column(EncryptedString, nullable=True)
    smtp_use_ssl = Column(Boolean, default=False)
    smtp_use_tls = Column(Boolean, default=True)
    
    # Direct Send (MTA) & DKIM
    direct_send = Column(Boolean, default=False)
    direct_send_opportunistic_tls = Column(Boolean, default=True)
    dkim_selector = Column(String, default="polypress")
    dkim_domain = Column(String, nullable=True)
    dkim_private_key = Column(EncryptedText, nullable=True)
    dkim_public_key = Column(Text, nullable=True) # Public key portion of DNS record
    
    # Bounce handling settings (IMAP)
    bounce_email = Column(String, nullable=True) # Bounce address, e.g. bounce@domain.com
    verp_enabled = Column(Boolean, default=True)
    imap_host = Column(String, nullable=True)
    imap_port = Column(Integer, nullable=True)
    imap_username = Column(String, nullable=True)
    imap_password = Column(EncryptedString, nullable=True)
    imap_use_ssl = Column(Boolean, default=True)
    imap_delete_processed = Column(Boolean, default=False)
    
    # Bounce handling provider & Webhook secret
    bounce_provider = Column(String, default="imap")
    bounce_webhook_token = Column(EncryptedString, nullable=True)
    
    # Speed Limit Configuration
    mta_from_prefix = Column(String, default="noreply")
    speed_emails_per_hour = Column(Integer, default=500) # 0 means unlimited
    max_sending_threads = Column(Integer, default=10)
    double_opt_in = Column(Boolean, default=False)
    sending_ip_override = Column(String, nullable=True)
    retry_interval_minutes = Column(Integer, default=15)
    double_opt_in_subject = Column(String, default="Confirm Your Subscription")
    double_opt_in_body_blocks = Column(JSON, nullable=True)
    double_opt_in_body_html = Column(Text, nullable=True)
    double_opt_in_is_custom_html = Column(Boolean, default=False)
    double_opt_in_custom_html = Column(Text, nullable=True)
    email_footer_blocks = Column(JSON, nullable=True)
    email_footer_html = Column(Text, nullable=True)
    email_footer_is_custom_html = Column(Boolean, default=False)
    email_footer_custom_html = Column(Text, nullable=True)
    
    # Custom opt-in & unsub success HTML templates
    subscription_confirmed_html = Column(Text, nullable=True)
    unsubscribed_html = Column(Text, nullable=True)
    
    # History logs settings
    history_retention_days = Column(Integer, default=30)
    history_record_frequency_hours = Column(Integer, default=24)
    queue_send_order = Column(String, default="default") # default, random, alphabetical, alphabetical_desc, domain_interleaved
    
    created_at = Column(DateTime, default=utcnow)
    
    users = relationship("User", back_populates="tenant", cascade="all, delete-orphan")
    subscriber_lists = relationship("SubscriberList", back_populates="tenant", cascade="all, delete-orphan")
    subscribers = relationship("Subscriber", back_populates="tenant", cascade="all, delete-orphan")
    campaigns = relationship("Campaign", back_populates="tenant", cascade="all, delete-orphan")

class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=True) # Null for Super Admin
    email = Column(String, unique=True, index=True)
    name = Column(String, nullable=True)
    role = Column(String, default="tenant_user") # super_admin, tenant_admin, tenant_user
    password_hash = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    totp_secret = Column(EncryptedString, nullable=True)
    totp_enabled = Column(Boolean, default=False)
    allowed_tenants = Column(JSON, default=list)
    auth_type = Column(String, default="local") # local, oidc
    password_reset_token = Column(String, nullable=True)
    password_reset_expires_at = Column(DateTime, nullable=True)
    token_version = Column(Integer, default=1, nullable=False)
    created_at = Column(DateTime, default=utcnow)
    
    tenant = relationship("Tenant", back_populates="users")

class SubscriberList(Base):
    __tablename__ = "subscriber_lists"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    name = Column(String, index=True)
    description = Column(String, nullable=True)
    
    # JSON definition of subscriber attributes (e.g. city, gender, etc.)
    # Format: [{"key": "city", "label": "City", "type": "text"}]
    custom_fields = Column(JSON, default=list)
    form_settings = Column(JSON, default=dict)
    
    created_at = Column(DateTime, default=utcnow)
    
    tenant = relationship("Tenant", back_populates="subscriber_lists")
    subscribers = relationship("Subscriber", back_populates="subscriber_list", cascade="all, delete-orphan")
    campaigns = relationship("Campaign", back_populates="subscriber_list")

class Subscriber(Base):
    __tablename__ = "subscribers"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    list_id = Column(Integer, ForeignKey("subscriber_lists.id"), index=True)
    email = Column(String, index=True)
    name = Column(String, nullable=True)
    status = Column(String, default="active", index=True) # active, unsubscribed, bounced, spam
    
    # JSON key-value store mapping list custom fields
    # Format: {"city": "New York", "gender": "male"}
    custom_data = Column(JSON, default=dict)
    
    # Source tag (e.g. from embedded forms, CSV, etc.)
    source_tag = Column(String, nullable=True)
    
    # Advanced Segmentation: engagement score (1 to 5 stars) and tags list
    engagement_score = Column(Integer, default=3, index=True)
    tags = Column(JSON, default=list)
    
    # Double Opt-In and Bounce Diagnostics
    double_opt_in_token = Column(String, unique=True, index=True, nullable=True)
    bounce_reason = Column(Text, nullable=True)
    complaint_reason = Column(Text, nullable=True)
    bounce_source_email = Column(String, nullable=True)
    
    ip_location = Column(String, nullable=True)
    
    # Live opened tracking
    last_open_at = Column(DateTime, nullable=True)
    opens_count = Column(Integer, default=0)
    
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    
    tenant = relationship("Tenant", back_populates="subscribers")
    subscriber_list = relationship("SubscriberList", back_populates="subscribers")

class SubscriberActivity(Base):
    __tablename__ = "subscriber_activities"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    subscriber_id = Column(Integer, ForeignKey("subscribers.id", ondelete="CASCADE"), index=True)
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    platform = Column(String, nullable=True)
    app = Column(String, nullable=True)
    location = Column(String, nullable=True)
    created_at = Column(DateTime, default=utcnow)
    
    subscriber = relationship("Subscriber")

class Campaign(Base):
    __tablename__ = "campaigns"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    list_id = Column(Integer, ForeignKey("subscriber_lists.id"), nullable=True)
    list_ids = Column(JSON, default=list)
    name = Column(String, index=True)
    subject = Column(String)
    preheader = Column(String, nullable=True)
    description = Column(String, nullable=True)
    # Visual Builder blocks representation (JSON)
    # Format: [{"type": "header", "content": "Welcome"}, ...]
    body_blocks = Column(JSON, default=list)
    body_html = Column(Text) # Exported raw HTML for actual email transmission
    is_custom_html = Column(Boolean, default=False)
    custom_html = Column(Text, nullable=True)
    
    # A/B Testing Configuration
    ab_testing_enabled = Column(Boolean, default=False)
    ab_test_ratio = Column(Float, default=0.2)
    ab_test_hours = Column(Integer, default=24)
    ab_winner_criteria = Column(String, default="open_rate")
    ab_variants = Column(JSON, default=list)
    ab_winning_variant = Column(String, nullable=True)
    
    status = Column(String, default="draft") # draft, queued, sending, flushing, paused, sent, completed, cancelled
    send_order = Column(String, default="inherit") # inherit, default, random, alphabetical, alphabetical_desc, domain_interleaved
    target_rules = Column(JSON, default=dict)
    
    # Statistics
    total_recipients = Column(Integer, default=0)
    sent_count = Column(Integer, default=0)
    failed_count = Column(Integer, default=0)
    bounce_count = Column(Integer, default=0)
    open_count = Column(Integer, default=0)
    click_count = Column(Integer, default=0)
    
    created_at = Column(DateTime, default=utcnow)
    sent_at = Column(DateTime, nullable=True)
    scheduled_send_at = Column(DateTime, nullable=True)
    tracking_domain = Column(String, nullable=True)
    
    tenant = relationship("Tenant", back_populates="campaigns")
    subscriber_list = relationship("SubscriberList", back_populates="campaigns")
    queue_items = relationship("QueueItem", back_populates="campaign", cascade="all, delete-orphan")
    tracking_logs = relationship("TrackingLog", back_populates="campaign", cascade="all, delete-orphan")

class QueueItem(Base):
    __tablename__ = "queue_items"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    campaign_id = Column(Integer, ForeignKey("campaigns.id"), index=True)
    subscriber_id = Column(Integer, ForeignKey("subscribers.id"), index=True)
    
    email = Column(String)
    subject = Column(String)
    body_html = Column(Text, nullable=True)
    
    status = Column(String, default="pending", index=True) # pending, sending, sent, failed
    retries = Column(Integer, default=0)
    next_attempt = Column(DateTime, default=utcnow, index=True)
    error_message = Column(Text, nullable=True)
    last_mx_response = Column(Text, nullable=True)
    error_code = Column(Integer, nullable=True)
    ab_variant = Column(String, nullable=True)
    
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    
    campaign = relationship("Campaign", back_populates="queue_items")

class TrackingLog(Base):
    __tablename__ = "tracking_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    campaign_id = Column(Integer, ForeignKey("campaigns.id"), index=True)
    subscriber_id = Column(Integer, ForeignKey("subscribers.id"), index=True)
    
    event_type = Column(String, index=True) # open, click
    link_url = Column(String, nullable=True) # Null for email open event
    
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    ab_variant = Column(String, nullable=True)
    is_bot = Column(Boolean, default=False, index=True)
    created_at = Column(DateTime, default=utcnow)
    
    campaign = relationship("Campaign", back_populates="tracking_logs")
    
class ApiKey(Base):
    __tablename__ = "api_keys"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    name = Column(String)
    prefix = Column(String)
    key_hash = Column(String, unique=True, index=True)
    created_at = Column(DateTime, default=utcnow)
    last_used_at = Column(DateTime, nullable=True)

class WebhookSubscription(Base):
    __tablename__ = "webhook_subscriptions"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    url = Column(String)
    secret = Column(EncryptedString)
    events = Column(JSON, default=list)
    active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)


class SuppressionEntry(Base):
    """Tenant-wide global suppression list preventing re-mailing of bounced, complained, or unsubscribed contacts across all lists."""
    __tablename__ = "suppressions"
    __table_args__ = (UniqueConstraint("tenant_id", "email", name="uq_suppressions_tenant_email"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    email = Column(String, index=True, nullable=False)
    reason = Column(String, default="manual", nullable=False)  # hard_bounce, complaint, unsubscribe, manual
    source = Column(String, nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow)


class WebhookDelivery(Base):
    """Durable outbound webhook delivery queue with exponential-backoff retry state."""
    __tablename__ = "webhook_deliveries"

    id = Column(Integer, primary_key=True, index=True)
    delivery_id = Column(String, unique=True, index=True, nullable=False)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True, nullable=False)
    subscription_id = Column(Integer, ForeignKey("webhook_subscriptions.id", ondelete="CASCADE"), index=True, nullable=False)
    event_type = Column(String, index=True, nullable=False)
    target_url = Column(String, nullable=False)
    payload_json = Column(Text, nullable=False)
    status = Column(String, default="pending", index=True)  # pending, processing, delivered, dead
    attempts = Column(Integer, default=0)
    max_attempts = Column(Integer, default=6)
    next_attempt_at = Column(DateTime, default=utcnow, index=True)
    last_status_code = Column(Integer, nullable=True)
    last_error = Column(Text, nullable=True)
    delivered_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow, index=True)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)

class AutomationFlow(Base):
    __tablename__ = "automation_flows"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    name = Column(String, index=True)
    description = Column(String, nullable=True)
    flow_data = Column(JSON, default=dict)
    is_active = Column(Boolean, default=False)
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    
    tenant = relationship("Tenant")
    states = relationship("AutomationState", back_populates="flow", cascade="all, delete-orphan")
    logs = relationship("AutomationLog", back_populates="flow", cascade="all, delete-orphan")

class AutomationState(Base):
    __tablename__ = "automation_states"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    flow_id = Column(Integer, ForeignKey("automation_flows.id", ondelete="CASCADE"), index=True)
    subscriber_id = Column(Integer, ForeignKey("subscribers.id", ondelete="CASCADE"), index=True)
    
    current_node_id = Column(String, nullable=True)
    status = Column(String, default="waiting", index=True) # waiting, completed, failed
    scheduled_for = Column(DateTime, nullable=True, index=True)
    state_metadata = Column(JSON, default=dict)
    
    created_at = Column(DateTime, default=utcnow)
    updated_at = Column(DateTime, default=utcnow, onupdate=utcnow)
    
    flow = relationship("AutomationFlow", back_populates="states")
    subscriber = relationship("Subscriber")

class AutomationLog(Base):
    __tablename__ = "automation_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), index=True)
    flow_id = Column(Integer, ForeignKey("automation_flows.id", ondelete="CASCADE"), index=True)
    subscriber_id = Column(Integer, ForeignKey("subscribers.id", ondelete="CASCADE"), index=True)
    
    node_id = Column(String)
    node_type = Column(String) # trigger, action, delay, condition
    action_taken = Column(String)
    details = Column(Text, nullable=True)
    
    created_at = Column(DateTime, default=utcnow)
    
    flow = relationship("AutomationFlow", back_populates="logs")
    subscriber = relationship("Subscriber")

# History Logs Separate Database Engine
HISTORY_DATABASE_URL = os.getenv("HISTORY_DATABASE_URL")
if not HISTORY_DATABASE_URL:
    if DATABASE_URL.startswith("sqlite:///"):
        db_path = DATABASE_URL.replace("sqlite:///", "")
        db_dir = os.path.dirname(db_path)
        if not db_dir:
            db_dir = "."
        HISTORY_DATABASE_URL = f"sqlite:///{os.path.join(db_dir, 'polypress_history.db')}"
    else:
        HISTORY_DATABASE_URL = f"sqlite:///{os.path.join(BASE_DIR, 'polypress_history.db')}"

history_engine = _create_configured_engine(HISTORY_DATABASE_URL)
HistorySessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=history_engine)
HistoryBase = declarative_base()

class HistoricalMetric(HistoryBase):
    __tablename__ = "historical_metrics"
    
    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, index=True, nullable=True) # Null for system-wide metrics
    recorded_at = Column(DateTime, default=utcnow, index=True)
    subscriber_count = Column(Integer, default=0)
    emails_sent = Column(Integer, default=0)
    email_opens = Column(Integer, default=0)
    link_clicks = Column(Integer, default=0)
    bounces = Column(Integer, default=0)

class HistorySettings(HistoryBase):
    __tablename__ = "history_settings"
    id = Column(Integer, primary_key=True)
    schema_version = Column(Integer, default=CURRENT_HISTORY_SCHEMA_VERSION)

def get_history_db():
    db = HistorySessionLocal()
    try:
        yield db
    finally:
        db.close()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def _encrypt_plaintext_secrets_in_db(conn) -> None:
    """Encrypt any legacy plaintext secret column values in place during startup migration."""
    secret_columns = [
        ("global_settings", "oidc_client_secret"),
        ("global_settings", "smtp_password"),
        ("global_settings", "external_backup_auth_header"),
        ("global_settings", "backup_token"),
        ("tenants", "smtp_password"),
        ("tenants", "imap_password"),
        ("tenants", "dkim_private_key"),
        ("tenants", "bounce_webhook_token"),
        ("users", "totp_secret"),
        ("webhook_subscriptions", "secret"),
    ]
    inspector = inspect(conn)
    for table_name, col_name in secret_columns:
        if not inspector.has_table(table_name):
            continue
        cols = {c["name"].lower() for c in inspector.get_columns(table_name)}
        if col_name.lower() not in cols:
            continue
        rows = conn.execute(
            text(f"SELECT id, {col_name} FROM {table_name} WHERE {col_name} IS NOT NULL AND {col_name} != ''")
        ).fetchall()
        for row_id, raw_val in rows:
            if isinstance(raw_val, str) and not is_encrypted(raw_val):
                enc_val = encrypt_secret(raw_val)
                conn.execute(
                    text(f"UPDATE {table_name} SET {col_name} = :enc WHERE id = :row_id"),
                    {"enc": enc_val, "row_id": row_id},
                )


def init_db():
    global SCHEMA_MISMATCH, DB_SCHEMA_VERSION, DB_HISTORY_SCHEMA_VERSION
    
    # 0. Storage Write Permissions Diagnostics Check
    if DATABASE_URL.startswith("sqlite:///"):
        db_path = DATABASE_URL.replace("sqlite:///", "")
        db_dir = os.path.dirname(db_path)
        if not db_dir:
            db_dir = "."
        else:
            try:
                os.makedirs(db_dir, exist_ok=True)
            except Exception as e:
                print(f"CRITICAL WARNING: Failed to create database directory '{db_dir}': {e}")
        
        # Test file write permissions
        try:
            test_file = os.path.join(db_dir, ".polypress_write_test")
            with open(test_file, "w") as f:
                f.write("write_test")
            os.remove(test_file)
            print(f"Diagnostics: Verified database directory '{db_dir}' is writable.")
        except Exception as e:
            print("\n" + "="*80)
            print(f"CRITICAL PERMISSION WARNING: The database directory '{db_dir}' is NOT writable!")
            print(f"Detailed Error: {e}")
            print("PolyPress will fail to persist any configuration changes or user updates!")
            print("Ensure that absolute host paths have the correct write permissions for the container.")
            print("="*80 + "\n")
            
    # 1. Create tables first (so schema_version column exists on new databases)
    Base.metadata.create_all(bind=engine)
    HistoryBase.metadata.create_all(bind=history_engine)
    
    # 2. Check if schema_version exists in database
    db_schema_version = 1
    try:
        with engine.begin() as conn:
            # Check global_settings table columns
            res = conn.execute(text("PRAGMA table_info(global_settings)")).fetchall()
            cols = [r[1] for r in res]
            
            # If schema_version column doesn't exist, we must create it first
            if "schema_version" not in cols:
                conn.execute(text("ALTER TABLE global_settings ADD COLUMN schema_version INTEGER DEFAULT 1"))
                
            # Now fetch the schema_version value
            res_val = conn.execute(text("SELECT schema_version FROM global_settings LIMIT 1")).fetchone()
            if res_val is not None and res_val[0] is not None:
                db_schema_version = int(res_val[0])
                DB_SCHEMA_VERSION = db_schema_version
    except Exception as e:
        print(f"Error checking DB schema version: {e}")
        
    # 2.5 Check if history_schema_version exists in history database
    db_history_schema_version = 1
    try:
        with history_engine.begin() as conn:
            # Check history_settings table info
            res = conn.execute(text("PRAGMA table_info(history_settings)")).fetchall()
            cols = [r[1] for r in res]
            
            if "schema_version" not in cols:
                conn.execute(text("ALTER TABLE history_settings ADD COLUMN schema_version INTEGER DEFAULT 1"))
                
            res_val = conn.execute(text("SELECT schema_version FROM history_settings LIMIT 1")).fetchone()
            if res_val is None:
                conn.execute(text(f"INSERT INTO history_settings (schema_version) VALUES ({CURRENT_HISTORY_SCHEMA_VERSION})"))
                db_history_schema_version = CURRENT_HISTORY_SCHEMA_VERSION
            else:
                db_history_schema_version = int(res_val[0])
            DB_HISTORY_SCHEMA_VERSION = db_history_schema_version
    except Exception as e:
        print(f"Error checking History DB version: {e}")
        
    # 3. Mismatch check
    if db_schema_version > CURRENT_SCHEMA_VERSION or db_history_schema_version > CURRENT_HISTORY_SCHEMA_VERSION:
        print(f"CRITICAL ERROR: Main Database version ({db_schema_version}) or History Database version ({db_history_schema_version}) is newer than code versions ({CURRENT_SCHEMA_VERSION} / {CURRENT_HISTORY_SCHEMA_VERSION})!")
        SCHEMA_MISMATCH = True
        DB_SCHEMA_VERSION = db_schema_version
        DB_HISTORY_SCHEMA_VERSION = db_history_schema_version
        return  # Block migrations and initialization
        
    # 4. If compatible, run dynamic column reconciliation for main database
    run_v17_backfill = False
    run_v18_backfill = False
    try:
        with engine.begin() as conn:
            inspector = inspect(engine)
            for table_name, table_obj in Base.metadata.tables.items():
                if not inspector.has_table(table_name):
                    continue
                
                existing_cols = {col["name"].lower(): col for col in inspector.get_columns(table_name)}
                
                for col_name, col_obj in table_obj.columns.items():
                    if col_name.lower() not in existing_cols:
                        col_type_str = str(col_obj.type).split('(')[0]
                        if "VARCHAR" in col_type_str.upper() or "STRING" in col_type_str.upper():
                            col_type_str = "VARCHAR"
                        elif "BOOLEAN" in col_type_str.upper():
                            col_type_str = "BOOLEAN"
                        elif "INTEGER" in col_type_str.upper():
                            col_type_str = "INTEGER"
                        elif "TEXT" in col_type_str.upper():
                            col_type_str = "TEXT"
                        elif "JSON" in col_type_str.upper():
                            col_type_str = "JSON"
                        elif "DATETIME" in col_type_str.upper():
                            col_type_str = "DATETIME"
                        
                        default_clause = ""
                        if col_obj.default is not None:
                            if hasattr(col_obj.default, 'arg') and not callable(col_obj.default.arg):
                                arg = col_obj.default.arg
                                if isinstance(arg, bool):
                                    default_clause = f" DEFAULT {1 if arg else 0}"
                                elif isinstance(arg, (int, float)):
                                    default_clause = f" DEFAULT {arg}"
                                elif isinstance(arg, str):
                                    default_clause = f" DEFAULT '{arg}'"
                        
                        alter_query = f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type_str}{default_clause}"
                        print(f"Migrating schema: Running query '{alter_query}'")
                        conn.execute(text(alter_query))
                        
            inspector_idx = inspect(engine)
            index_statements = []
            if inspector_idx.has_table("queue_items"):
                index_statements.extend([
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_status_next_attempt ON queue_items (status, next_attempt)",
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_campaign_status ON queue_items (campaign_id, status)",
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_tenant_status ON queue_items (tenant_id, status)",
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_subscriber_status ON queue_items (subscriber_id, status)",
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_tenant_status_updated ON queue_items (tenant_id, status, updated_at)",
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_status_updated ON queue_items (status, updated_at)",
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_status_created ON queue_items (status, created_at)",
                    "CREATE INDEX IF NOT EXISTS ix_queue_items_campaign_subscriber ON queue_items (campaign_id, subscriber_id)",
                ])
            if inspector_idx.has_table("suppressions"):
                index_statements.append(
                    "CREATE INDEX IF NOT EXISTS ix_suppressions_tenant_email ON suppressions (tenant_id, email)"
                )
            if inspector_idx.has_table("webhook_deliveries"):
                index_statements.extend([
                    "CREATE INDEX IF NOT EXISTS ix_webhook_deliveries_status_next ON webhook_deliveries (status, next_attempt_at)",
                    "CREATE INDEX IF NOT EXISTS ix_webhook_deliveries_tenant_created ON webhook_deliveries (tenant_id, created_at)",
                ])
            if inspector_idx.has_table("tracking_logs"):
                index_statements.extend([
                    "CREATE INDEX IF NOT EXISTS ix_tracking_logs_camp_event_bot_sub ON tracking_logs (campaign_id, event_type, is_bot, subscriber_id)",
                    "CREATE INDEX IF NOT EXISTS ix_tracking_logs_sub_event_bot ON tracking_logs (subscriber_id, event_type, is_bot)",
                ])
            if inspector_idx.has_table("subscribers"):
                index_statements.extend([
                    "CREATE INDEX IF NOT EXISTS ix_subscribers_list_status_email ON subscribers (list_id, status, email)",
                    "CREATE INDEX IF NOT EXISTS ix_subscribers_tenant_status ON subscribers (tenant_id, status)",
                    "CREATE INDEX IF NOT EXISTS ix_subscribers_tenant_email ON subscribers (tenant_id, email)",
                    "CREATE INDEX IF NOT EXISTS ix_subscribers_list_created ON subscribers (list_id, created_at)",
                ])
            if inspector_idx.has_table("campaigns"):
                index_statements.extend([
                    "CREATE INDEX IF NOT EXISTS ix_campaigns_tenant_status ON campaigns (tenant_id, status)",
                    "CREATE INDEX IF NOT EXISTS ix_campaigns_status_scheduled ON campaigns (status, scheduled_send_at)",
                    "CREATE INDEX IF NOT EXISTS ix_campaigns_tenant_created ON campaigns (tenant_id, created_at)",
                ])
            if inspector_idx.has_table("subscriber_lists"):
                index_statements.append("CREATE INDEX IF NOT EXISTS ix_subscriber_lists_tenant ON subscriber_lists (tenant_id)")
            if inspector_idx.has_table("api_keys"):
                index_statements.append("CREATE INDEX IF NOT EXISTS ix_api_keys_tenant ON api_keys (tenant_id)")
            if inspector_idx.has_table("webhook_subscriptions"):
                index_statements.append("CREATE INDEX IF NOT EXISTS ix_webhook_subscriptions_tenant ON webhook_subscriptions (tenant_id)")
            if inspector_idx.has_table("automation_flows"):
                index_statements.append("CREATE INDEX IF NOT EXISTS ix_automation_flows_tenant ON automation_flows (tenant_id)")
            if inspector_idx.has_table("automation_states"):
                index_statements.extend([
                    "CREATE INDEX IF NOT EXISTS ix_automation_states_status_sched ON automation_states (status, scheduled_for)",
                    "CREATE INDEX IF NOT EXISTS ix_automation_states_flow_sub ON automation_states (flow_id, subscriber_id)",
                ])
            if inspector_idx.has_table("subscriber_activities"):
                index_statements.append("CREATE INDEX IF NOT EXISTS ix_subscriber_activities_sub_created ON subscriber_activities (subscriber_id, created_at)")
            for idx_sql in index_statements:
                conn.execute(text(idx_sql))

            _encrypt_plaintext_secrets_in_db(conn)

            prev_ver_row = conn.execute(text("SELECT schema_version FROM global_settings LIMIT 1")).fetchone()
            prev_schema_version = int(prev_ver_row[0]) if prev_ver_row and prev_ver_row[0] is not None else CURRENT_SCHEMA_VERSION
            run_v17_backfill = prev_schema_version < 17
            run_v18_backfill = prev_schema_version < 18
    except Exception as migration_error:
        print(f"Database migration error: {migration_error}")

    # 4.5. If compatible, run dynamic column reconciliation for History DB
    try:
        with history_engine.begin() as conn:
            inspector = inspect(history_engine)
            for table_name, table_obj in HistoryBase.metadata.tables.items():
                if not inspector.has_table(table_name):
                    continue
                
                existing_cols = {col["name"].lower(): col for col in inspector.get_columns(table_name)}
                
                for col_name, col_obj in table_obj.columns.items():
                    if col_name.lower() not in existing_cols:
                        col_type_str = str(col_obj.type).split('(')[0]
                        if "VARCHAR" in col_type_str.upper() or "STRING" in col_type_str.upper():
                            col_type_str = "VARCHAR"
                        elif "BOOLEAN" in col_type_str.upper():
                            col_type_str = "BOOLEAN"
                        elif "INTEGER" in col_type_str.upper():
                            col_type_str = "INTEGER"
                        elif "TEXT" in col_type_str.upper():
                            col_type_str = "TEXT"
                        elif "JSON" in col_type_str.upper():
                            col_type_str = "JSON"
                        elif "DATETIME" in col_type_str.upper():
                            col_type_str = "DATETIME"
                        
                        default_clause = ""
                        if col_obj.default is not None:
                            if hasattr(col_obj.default, 'arg') and not callable(col_obj.default.arg):
                                arg = col_obj.default.arg
                                if isinstance(arg, bool):
                                    default_clause = f" DEFAULT {1 if arg else 0}"
                                elif isinstance(arg, (int, float)):
                                    default_clause = f" DEFAULT {arg}"
                                elif isinstance(arg, str):
                                    default_clause = f" DEFAULT '{arg}'"
                        
                        alter_query = f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type_str}{default_clause}"
                        print(f"Migrating history schema: Running query '{alter_query}'")
                        conn.execute(text(alter_query))

            if inspect(history_engine).has_table("historical_metrics"):
                conn.execute(text("CREATE INDEX IF NOT EXISTS ix_historical_metrics_tenant_recorded ON historical_metrics (tenant_id, recorded_at)"))
            conn.execute(text(f"UPDATE history_settings SET schema_version = {CURRENT_HISTORY_SCHEMA_VERSION}"))
            DB_HISTORY_SCHEMA_VERSION = CURRENT_HISTORY_SCHEMA_VERSION
    except Exception as history_migration_error:
        print(f"History Database migration error: {history_migration_error}")

    backfills_ok = True
    db = SessionLocal()
    try:
        # Seed settings if empty
        settings = db.query(GlobalSettings).first()
        if not settings:
            settings = GlobalSettings(app_name="PolyPress", schema_version=CURRENT_SCHEMA_VERSION)
            db.add(settings)
            db.commit()
            
        # Migrate SubscriberList custom_fields to ensure Name field exists by default
        from sqlalchemy.orm.attributes import flag_modified
        sub_lists = db.query(SubscriberList).all()
        for sl in sub_lists:
            cf = sl.custom_fields
            if not isinstance(cf, list):
                cf = []
            if not any(isinstance(f, dict) and f.get("key") == "name" for f in cf):
                cf.insert(0, {
                    "key": "name",
                    "label": "Name",
                    "type": "text",
                    "required": False,
                    "show_on_form": True,
                    "form_order": 1
                })
                sl.custom_fields = list(cf)
                flag_modified(sl, "custom_fields")
        # Self-healing: Repair any Campaigns and Subscribers that were orphaned with tenant_id = NULL
        orphaned_campaigns = db.query(Campaign).filter(Campaign.tenant_id == None).all()
        for c in orphaned_campaigns:
            if c.list_id:
                sub_list = db.query(SubscriberList).filter(SubscriberList.id == c.list_id).first()
                if sub_list:
                    c.tenant_id = sub_list.tenant_id
                    
        orphaned_subscribers = db.query(Subscriber).filter(Subscriber.tenant_id == None).all()
        for s in orphaned_subscribers:
            if s.list_id:
                sub_list = db.query(SubscriberList).filter(SubscriberList.id == s.list_id).first()
                if sub_list:
                    s.tenant_id = sub_list.tenant_id
        db.commit()

        if run_v17_backfill:
            try:
                from location_helper import is_bot_or_proxy
                from analytics_service import reconcile_campaign_counts_bulk
                logs_to_check = db.query(TrackingLog).filter(
                    (TrackingLog.is_bot == False) | (TrackingLog.is_bot == None)
                ).yield_per(500)
                updated_bots = 0
                for tl in logs_to_check:
                    is_b = is_bot_or_proxy(tl.user_agent or "")
                    if is_b or tl.is_bot is None:
                        tl.is_bot = bool(is_b)
                        updated_bots += 1
                if updated_bots:
                    db.flush()
                all_campaigns = db.query(Campaign).all()
                reconcile_campaign_counts_bulk(db, all_campaigns)
                max_camp_id = db.query(func.max(Campaign.id)).scalar() or 0
                if settings and not (settings.legacy_unsub_cutoff_campaign_id or 0):
                    settings.legacy_unsub_cutoff_campaign_id = int(max_camp_id)
                db.commit()
            except Exception as backfill_err:
                backfills_ok = False
                print(f"v17 analytics backfill warning: {backfill_err}")
                db.rollback()
        if run_v18_backfill:
            try:
                suppressed_subs = db.query(Subscriber).filter(
                    Subscriber.tenant_id != None,
                    Subscriber.status.in_(["bounced", "spam"]),
                ).order_by(
                    case((Subscriber.status == "spam", 0), else_=1).asc(),
                    Subscriber.id.asc(),
                ).all()
                existing_pairs = {
                    (s_tid, (s_em or "").strip().lower()): s_reason
                    for s_tid, s_em, s_reason in db.query(SuppressionEntry.tenant_id, SuppressionEntry.email, SuppressionEntry.reason).all()
                }
                added_sup = 0
                for sub in suppressed_subs:
                    norm_email = (sub.email or "").strip().lower()
                    if not norm_email:
                        continue
                    is_spam = sub.status == "spam"
                    key = (sub.tenant_id, norm_email)
                    if key in existing_pairs:
                        if is_spam and existing_pairs[key] != "complaint":
                            existing_entry = db.query(SuppressionEntry).filter(
                                SuppressionEntry.tenant_id == sub.tenant_id,
                                SuppressionEntry.email == norm_email,
                            ).first()
                            if existing_entry:
                                existing_entry.reason = "complaint"
                                if sub.complaint_reason:
                                    existing_entry.details = sub.complaint_reason
                                existing_pairs[key] = "complaint"
                                added_sup += 1
                        continue
                    existing_pairs[key] = "complaint" if is_spam else "hard_bounce"
                    db.add(SuppressionEntry(
                        tenant_id=sub.tenant_id,
                        email=norm_email,
                        reason="complaint" if is_spam else "hard_bounce",
                        source=sub.bounce_source_email or "v18 Migration Backfill",
                        details=sub.complaint_reason if is_spam else sub.bounce_reason,
                    ))
                    added_sup += 1
                if added_sup:
                    db.commit()
            except Exception as sup_err:
                backfills_ok = False
                print(f"v18 suppression backfill warning: {sup_err}")
                db.rollback()
    finally:
        db.close()

    if backfills_ok:
        try:
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE global_settings SET schema_version = :ver"),
                    {"ver": CURRENT_SCHEMA_VERSION},
                )
            DB_SCHEMA_VERSION = CURRENT_SCHEMA_VERSION
        except Exception as ver_err:
            print(f"Schema version finalize warning: {ver_err}")
