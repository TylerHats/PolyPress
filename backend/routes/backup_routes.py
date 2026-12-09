import os
import hmac
import re
import sqlite3
import threading
import uuid
import zipfile
import shutil
import glob
import requests
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, status, BackgroundTasks, Header, Request
from fastapi.responses import FileResponse
from sqlalchemy import func
from sqlalchemy.orm import Session
from database import (
    get_db,
    User,
    engine,
    GlobalSettings,
    DATABASE_URL,
    HISTORY_DATABASE_URL,
    utcnow,
    validate_backup_zip_file,
)
import auth
from security_utils import (
    is_safe_outbound_url,
    is_path_within,
    backup_export_rate_limiter,
    safe_http_request,
)

router = APIRouter(prefix="/api/admin/backups", tags=["backups"])

_BACKUP_LOCK = threading.Lock()
_BACKUP_FILENAME_RE = re.compile(r"^polypress_backup_[A-Za-z0-9_-]+\.zip$")
MAX_RESTORE_UPLOAD_BYTES = int(os.getenv("POLYPRESS_MAX_BACKUP_MB", "512")) * 1024 * 1024

BASE_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
BACKUP_DIR = os.path.join(BASE_DIR, "backups")
BRANDING_DIR = os.path.join(BASE_DIR, "branding")

# Resolve database file paths dynamically supporting sqlite overrides
if DATABASE_URL.startswith("sqlite:///"):
    DB_PATH = DATABASE_URL.replace("sqlite:///", "")
else:
    DB_PATH = os.path.realpath(os.path.join(BASE_DIR, "backend", "polypress.db"))

if HISTORY_DATABASE_URL.startswith("sqlite:///"):
    HISTORY_DB_PATH = HISTORY_DATABASE_URL.replace("sqlite:///", "")
else:
    HISTORY_DB_PATH = os.path.realpath(os.path.join(BASE_DIR, "backend", "polypress_history.db"))

def run_sqlite_backup(src: str, dest: str):
    src_conn = sqlite3.connect(src)
    dest_conn = sqlite3.connect(dest)
    try:
        src_conn.backup(dest_conn)
    finally:
        dest_conn.close()
        src_conn.close()

def get_backups_list():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    pattern = os.path.join(BACKUP_DIR, "polypress_backup_*.zip")
    files = glob.glob(pattern)
    backups = []
    for f in files:
        stat = os.stat(f)
        backups.append({
            "filename": os.path.basename(f),
            "size": stat.st_size,
            "created_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()
        })
    # Sort by creation date desc
    backups.sort(key=lambda x: x["filename"], reverse=True)
    return backups

@router.get("")
def list_backups(current_user: User = Depends(auth.require_super_admin)):
    return get_backups_list()

def push_backup_to_external(zip_path: str, url: str, auth_header: str = None):
    try:
        is_safe, reason = is_safe_outbound_url(url)
        if not is_safe:
            print(f"Blocked unsafe external backup URL '{url}': {reason}")
            return
        headers = {}
        if auth_header:
            headers["Authorization"] = auth_header
        
        with open(zip_path, "rb") as f:
            files = {"file": (os.path.basename(zip_path), f, "application/zip")}
            response = safe_http_request(requests.post, url, files=files, headers=headers, timeout=300.0, allow_redirects=False)
            response.raise_for_status()
            print(f"Successfully pushed backup to external URL: {url}")
    except Exception as e:
        print(f"Failed to push backup to external URL: {e}")


def _build_backup_archive_locked(db: Session, background_tasks: BackgroundTasks = None) -> tuple[str, str]:
    """Create a timestamped backup ZIP safely under _BACKUP_LOCK with unique temp DB files."""
    os.makedirs(BACKUP_DIR, exist_ok=True)
    timestamp = utcnow().strftime("%Y%m%d_%H%M%S")
    suffix = uuid.uuid4().hex[:6]
    zip_filename = f"polypress_backup_{timestamp}_{suffix}.zip"
    zip_path = os.path.join(BACKUP_DIR, zip_filename)

    temp_db = os.path.join(BACKUP_DIR, f"temp_db_{suffix}.db")
    temp_history_db = os.path.join(BACKUP_DIR, f"temp_history_{suffix}.db")

    try:
        try:
            with sqlite3.connect(DB_PATH) as conn:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except Exception as e:
            print(f"Warning: Failed to checkpoint main DB WAL: {e}")

        run_sqlite_backup(DB_PATH, temp_db)

        history_exists = os.path.exists(HISTORY_DB_PATH)
        if history_exists:
            try:
                with sqlite3.connect(HISTORY_DB_PATH) as conn:
                    conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception as e:
                print(f"Warning: Failed to checkpoint history DB WAL: {e}")
            run_sqlite_backup(HISTORY_DB_PATH, temp_history_db)

        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            zipf.write(temp_db, "polypress.db")
            if history_exists:
                zipf.write(temp_history_db, "polypress_history.db")
            if os.path.exists(BRANDING_DIR):
                for root, _dirs, files in os.walk(BRANDING_DIR):
                    for file in files:
                        full_p = os.path.join(root, file)
                        rel_p = os.path.relpath(full_p, os.path.dirname(BRANDING_DIR))
                        zipf.write(full_p, rel_p)
    finally:
        for tmp_p in (temp_db, temp_history_db):
            if os.path.exists(tmp_p):
                try:
                    os.remove(tmp_p)
                except Exception:
                    pass

    settings = db.query(GlobalSettings).first()
    if settings and settings.external_backup_url:
        if background_tasks:
            background_tasks.add_task(
                push_backup_to_external,
                zip_path,
                settings.external_backup_url,
                settings.external_backup_auth_header,
            )
        else:
            try:
                push_backup_to_external(zip_path, settings.external_backup_url, settings.external_backup_auth_header)
            except Exception as push_err:
                print(f"Background external backup push failed: {push_err}")

    retention_count = 10
    if settings and settings.backup_retention_count is not None:
        retention_count = int(settings.backup_retention_count)

    if retention_count > 0:
        backups = glob.glob(os.path.join(BACKUP_DIR, "polypress_backup_*.zip"))
        backups.sort()
        if len(backups) > retention_count:
            for b_file in backups[:-retention_count]:
                if os.path.realpath(b_file) == os.path.realpath(zip_path):
                    continue
                try:
                    os.remove(b_file)
                except Exception as b_err:
                    print(f"Warning: Failed to purge old backup file {b_file}: {b_err}")

    if settings:
        settings.last_backup_at = utcnow()
        db.commit()

    return zip_filename, zip_path


def perform_system_backup(db: Session, background_tasks: BackgroundTasks = None) -> str:
    with _BACKUP_LOCK:
        zip_filename, _zip_path = _build_backup_archive_locked(db, background_tasks=background_tasks)
        return zip_filename

@router.post("/create")
def create_backup(background_tasks: BackgroundTasks, current_user: User = Depends(auth.require_super_admin), db: Session = Depends(get_db)):
    try:
        perform_system_backup(db, background_tasks)
        return {"detail": "Backup created successfully", "backups": get_backups_list()}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to create backup: {e}")

@router.get("/export")
def export_backup(
    request: Request,
    background_tasks: BackgroundTasks,
    token: str = None, 
    x_polypress_backup_token: str = Header(None), 
    db: Session = Depends(get_db)
):
    client_ip = request.client.host if request.client else "unknown"
    if not backup_export_rate_limiter.check_and_record(f"backup_export:{client_ip}", 10, 300):
        raise HTTPException(status_code=429, detail="Too many backup export requests. Please try again later.")

    settings = db.query(GlobalSettings).first()
    configured_token = settings.backup_token if settings else None
    
    provided_token = token or x_polypress_backup_token
    if not configured_token or not provided_token or not hmac.compare_digest(str(configured_token), str(provided_token)):
        raise HTTPException(status_code=401, detail="Unauthorized backup token")
        
    try:
        with _BACKUP_LOCK:
            zip_filename, zip_path = _build_backup_archive_locked(db, background_tasks=background_tasks)
        return FileResponse(zip_path, media_type="application/zip", filename=zip_filename)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export backup: {e}")

def _resolve_verified_backup_file(filename: str) -> str:
    if not _BACKUP_FILENAME_RE.match(filename or ""):
        raise HTTPException(status_code=400, detail="Invalid backup filename")
    real_path = os.path.realpath(os.path.join(BACKUP_DIR, filename))
    if not is_path_within(real_path, BACKUP_DIR):
        raise HTTPException(status_code=403, detail="Access denied")
    if not os.path.isfile(real_path):
        raise HTTPException(status_code=404, detail="Backup file not found")
    return real_path

@router.get("/download/{filename}")
def download_backup(filename: str, current_user: User = Depends(auth.require_super_admin)):
    real_path = _resolve_verified_backup_file(filename)
    return FileResponse(real_path, media_type="application/zip", filename=os.path.basename(real_path))

def restart_server():
    import time
    import signal
    time.sleep(1.5)
    print("Out-of-band restore initiated. Stopping server process to apply backup...")
    os.kill(os.getpid(), signal.SIGTERM)

@router.post("/restore")
def restore_backup(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...), 
    current_user: User = Depends(auth.require_super_admin)
):
    tmp_path = None
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        tmp_path = os.path.join(BACKUP_DIR, f"restore_upload_{uuid.uuid4().hex}.zip")
        total_bytes = 0
        with open(tmp_path, "wb") as buffer:
            while True:
                chunk = file.file.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_RESTORE_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Backup upload exceeds maximum allowed size")
                buffer.write(chunk)

        ok, err_msg, _summary = validate_backup_zip_file(tmp_path)
        if not ok:
            raise HTTPException(status_code=400, detail=f"Invalid backup archive: {err_msg}")

        restore_zip_path = os.path.join(BACKUP_DIR, "restore.zip")
        os.replace(tmp_path, restore_zip_path)
        tmp_path = None

        background_tasks.add_task(restart_server)
        return {"detail": "System is restarting to apply the restore backup. This will take a moment."}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to initiate restore: {e}")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass

@router.post("/restore-local")
def restore_local_backup(
    background_tasks: BackgroundTasks,
    filename: str, 
    current_user: User = Depends(auth.require_super_admin)
):
    real_path = _resolve_verified_backup_file(filename)
    ok, err_msg, _summary = validate_backup_zip_file(real_path)
    if not ok:
        raise HTTPException(status_code=400, detail=f"Invalid backup archive: {err_msg}")
        
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        restore_zip_path = os.path.join(BACKUP_DIR, "restore.zip")
        shutil.copy2(real_path, restore_zip_path)
        
        background_tasks.add_task(restart_server)
        return {"detail": "System is restarting to apply the local restore backup. This will take a moment."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to initiate local restore: {e}")

@router.delete("/{filename}")
def delete_backup(filename: str, current_user: User = Depends(auth.require_super_admin)):
    real_path = _resolve_verified_backup_file(filename)
    os.remove(real_path)
    return {"detail": "Backup file deleted", "backups": get_backups_list()}

@router.get("/system-stats")
def get_system_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(auth.require_super_admin)
):
    db_size = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
    history_db_size = os.path.getsize(HISTORY_DB_PATH) if os.path.exists(HISTORY_DB_PATH) else 0
    
    assets_size = 0
    assets_count = 0
    if os.path.exists(BRANDING_DIR):
        for root, dirs, files in os.walk(BRANDING_DIR):
            for file in files:
                filepath = os.path.join(root, file)
                try:
                    assets_size += os.path.getsize(filepath)
                    assets_count += 1
                except Exception:
                    pass
                    
    from database import Tenant, Subscriber, SubscriberList, Campaign, User as UserModel, QueueItem
    tenants = db.query(Tenant).all()
    sub_counts = dict(
        db.query(SubscriberList.tenant_id, func.count(Subscriber.id))
        .join(Subscriber, Subscriber.list_id == SubscriberList.id)
        .group_by(SubscriberList.tenant_id)
        .all()
    )
    list_counts = dict(
        db.query(SubscriberList.tenant_id, func.count(SubscriberList.id))
        .group_by(SubscriberList.tenant_id)
        .all()
    )
    camp_counts = dict(
        db.query(Campaign.tenant_id, func.count(Campaign.id))
        .group_by(Campaign.tenant_id)
        .all()
    )
    user_counts = dict(
        db.query(UserModel.tenant_id, func.count(UserModel.id))
        .group_by(UserModel.tenant_id)
        .all()
    )
    tenant_stats = [
        {
            "id": t.id,
            "name": t.name,
            "subscribers": int(sub_counts.get(t.id, 0)),
            "lists": int(list_counts.get(t.id, 0)),
            "campaigns": int(camp_counts.get(t.id, 0)),
            "users": int(user_counts.get(t.id, 0)),
        }
        for t in tenants
    ]
        
    # Calculate estimated max emails per hour based on global thread pool capacity and connection pooling
    global_settings = db.query(GlobalSettings).first()
    max_global_threads = global_settings.max_global_sending_threads if (global_settings and global_settings.max_global_sending_threads) else 50
    connection_reuse = global_settings.smtp_connection_reuse if (global_settings and global_settings.smtp_connection_reuse is not None) else True
    
    # Base estimated throughput: 25ms per email with pooling (144,000/hr per thread), 250ms without pooling (14,400/hr per thread)
    emails_per_thread_per_hour = 144000 if connection_reuse else 14400
    est_max_per_hour = max_global_threads * 1000 # Realistic conservative hardware capacity baseline
    
    recent_sent = db.query(QueueItem).filter(
        QueueItem.status == "sent"
    ).order_by(QueueItem.updated_at.desc()).limit(100).all()
    recent_sent = [r for r in recent_sent if r.updated_at]
    
    if len(recent_sent) >= 5:
        recent_sent.sort(key=lambda x: x.updated_at)
        max_rate = 0.0
        window_size = min(10, len(recent_sent))
        for i in range(len(recent_sent) - window_size + 1):
            t1 = recent_sent[i].updated_at
            t2 = recent_sent[i + window_size - 1].updated_at
            delta = (t2 - t1).total_seconds()
            if delta > 0.05:
                rate = (window_size - 1) / delta
                if rate > max_rate:
                    max_rate = rate
        if max_rate > 0.0:
            est_max_per_hour = max(est_max_per_hour, int(max_rate * 3600))
        
    return {
        "db_size": db_size,
        "history_db_size": history_db_size,
        "assets_size": assets_size,
        "assets_count": assets_count,
        "tenant_stats": tenant_stats,
        "est_max_per_hour": est_max_per_hour,
        "max_global_sending_threads": max_global_threads,
        "max_domain_sending_threads": global_settings.max_domain_sending_threads if (global_settings and global_settings.max_domain_sending_threads) else 20,
        "smtp_connection_reuse": connection_reuse
    }
