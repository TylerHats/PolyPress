import os
import signal
import asyncio
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Response, Request
from sqlalchemy import func, text
from sqlalchemy.orm import Session
from database import get_db, User, GlobalSettings
import auth
from security_utils import schema_bypass_rate_limiter, check_and_record_totp_step
from update_worker import (
    is_running_in_docker,
    check_for_updates_internal,
    get_cached_update_status,
    run_update_process,
)

router = APIRouter(prefix="/api/admin/update", tags=["update"])


async def schedule_restart():
    # Delay slightly to allow HTTP response to flush
    await asyncio.sleep(2)
    print("Restarting PolyPress process to apply updates...")
    os.kill(os.getpid(), signal.SIGTERM)


def _build_status_payload(db: Session, force: bool = False) -> dict:
    import database
    settings = db.query(GlobalSettings).first()
    channel = settings.update_channel if settings else "stable"
    auto_update = settings.auto_update if settings else False
    payload = get_cached_update_status(channel=channel, auto_update=auto_update, force=force)
    payload["db_schema_version"] = database.DB_SCHEMA_VERSION
    payload["db_history_schema_version"] = database.DB_HISTORY_SCHEMA_VERSION
    return payload


@router.get("/status")
def get_update_status(
    response: Response,
    force: bool = False,
    db: Session = Depends(get_db),
    current_user: User = Depends(auth.require_super_admin),
):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    return _build_status_payload(db, force=force)


@router.post("/check")
def check_updates(
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(auth.require_super_admin),
):
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    try:
        return _build_status_payload(db, force=True)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to check for updates: {e}")


@router.post("/install")
def install_updates(background_tasks: BackgroundTasks, db: Session = Depends(get_db), current_user: User = Depends(auth.require_super_admin)):
    if is_running_in_docker():
        raise HTTPException(
            status_code=400,
            detail="In-container git updates are disabled for Docker deployments. Run 'docker compose pull && docker compose up -d' on the host.",
        )

    settings = db.query(GlobalSettings).first()
    channel = settings.update_channel if settings else "stable"
    
    # 1. Verify update is available
    update_available, target_ver, _, _ = check_for_updates_internal(channel, fetch_remote=True)
    if not update_available:
        raise HTTPException(status_code=400, detail="System is already up to date.")

    # 2. Run update process (beta channel pulls latest branch rather than older release tag)
    target_arg = None if channel == "beta" else target_ver
    success = run_update_process(channel, target_arg)
    if not success:
        raise HTTPException(status_code=500, detail="Update failed during git pulls or requirement setup. Check logs.")
        
    # 3. Schedule restart
    background_tasks.add_task(schedule_restart)
    return {"detail": "Update applied successfully. Server is restarting..."}


@router.post("/force-beta")
def force_beta_update(background_tasks: BackgroundTasks, db: Session = Depends(get_db), current_user: User = Depends(auth.require_super_admin)):
    if is_running_in_docker():
        raise HTTPException(
            status_code=400,
            detail="In-container git updates are disabled for Docker deployments. Pull the latest container image instead.",
        )

    # Force updating: switch to beta and pull the latest commits on active branch
    success = run_update_process("beta")
    if not success:
        raise HTTPException(status_code=500, detail="Force update failed. Check logs.")
        
    background_tasks.add_task(schedule_restart)
    return {"detail": "Force pull successful. Server is restarting..."}

@router.get("/schema-status")
def get_schema_status():
    import database
    return {
        "schema_mismatch": database.SCHEMA_MISMATCH,
        "current_code_version": database.CURRENT_SCHEMA_VERSION,
        "db_schema_version": database.DB_SCHEMA_VERSION,
        "current_history_code_version": database.CURRENT_HISTORY_SCHEMA_VERSION,
        "db_history_schema_version": database.DB_HISTORY_SCHEMA_VERSION
    }

@router.post("/bypass-schema-check")
def bypass_schema_check(payload: dict, request: Request, background_tasks: BackgroundTasks):
    import database
    from auth import verify_password

    if not database.SCHEMA_MISMATCH:
        raise HTTPException(status_code=400, detail="Schema mismatch is not active")

    email = (payload.get("email") or "").strip()
    password = payload.get("password") or ""
    totp_code = payload.get("totp_code") or payload.get("code")
    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required")

    client_ip = request.client.host if request.client else "unknown"
    email_norm = email.lower()
    if (
        not schema_bypass_rate_limiter.check_and_record(f"bypass:{client_ip}:{email_norm}", 5, 300)
        or not schema_bypass_rate_limiter.check_and_record(f"bypass_ip:{client_ip}", 20, 300)
    ):
        raise HTTPException(status_code=429, detail="Too many schema bypass attempts. Please wait 5 minutes and try again.")

    db = database.SessionLocal()
    try:
        user = db.query(database.User).filter(
            func.lower(database.User.email) == email_norm,
            database.User.role == "super_admin",
            database.User.is_active == True,
            database.User.auth_type == "local",
        ).first()

        invalid_exc = HTTPException(
            status_code=401,
            detail="Invalid admin credentials or 2FA verification code",
        )

        if not user or not user.password_hash or not verify_password(password, user.password_hash):
            raise invalid_exc

        if user.totp_enabled:
            if not totp_code or not user.totp_secret:
                raise invalid_exc
            matched_step = auth.verify_totp_with_step(user.totp_secret, str(totp_code))
            if matched_step is None or not check_and_record_totp_step(user.id, matched_step):
                raise invalid_exc

        with database.engine.begin() as conn:
            conn.execute(
                text("UPDATE global_settings SET schema_version = :ver"),
                {"ver": database.CURRENT_SCHEMA_VERSION},
            )
        with database.history_engine.begin() as hconn:
            hconn.execute(
                text("UPDATE history_settings SET schema_version = :ver"),
                {"ver": database.CURRENT_HISTORY_SCHEMA_VERSION},
            )

        database.DB_SCHEMA_VERSION = database.CURRENT_SCHEMA_VERSION
        database.DB_HISTORY_SCHEMA_VERSION = database.CURRENT_HISTORY_SCHEMA_VERSION
        database.SCHEMA_MISMATCH = False
        background_tasks.add_task(schedule_restart)
        return {"detail": "Schema version bypass applied. Rebooting server..."}
    finally:
        db.close()
