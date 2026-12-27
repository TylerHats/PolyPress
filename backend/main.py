import os
import re
import json
import html as html_lib
import logging
import asyncio
import threading
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Response, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse, HTMLResponse
from sqlalchemy import event
from sqlalchemy.orm import Session
from typing import Optional
from acme_helper import active_challenges

import database as db_mod
from database import init_db, get_db, SessionLocal, User, Tenant, GlobalSettings, utcnow
import auth as auth_mod
import proxy_utils
import security_utils
from auth import hash_password
from sending_worker import process_queue, shutdown_sending_worker
from bounce_worker import bounce_worker_loop
from update_worker import auto_update_worker_loop, get_installed_version_info
from automation_worker import process_automation_states
from analytics_service import get_bulk_campaign_metrics
from location_helper import download_geoip_db, close_geoip_reader
from webhook_dispatcher import webhook_worker_loop, shutdown_webhook_worker, reset_webhook_worker_state
from engagement_service import shutdown_engagement_worker, reset_engagement_worker_state

# Import routers
from routes import auth_routes, tenant_routes, campaign_routes, list_routes, tracking_routes, embed_routes, ssl_routes, developer_routes, backup_routes, update_routes, user_routes, report_routes, automation_routes

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("polypress")

# Resolve running version cleanly from VERSION file / env / git tag for cache invalidation
APP_VERSION, _, _ = get_installed_version_info()
if not APP_VERSION or APP_VERSION == "v0.0.0":
    APP_VERSION = "1.0.0"

def seed_bootstrap_data():
    db = SessionLocal()
    try:
        # Create default GlobalSettings
        settings = db.query(GlobalSettings).first()
        if not settings:
            settings = GlobalSettings(
                app_name="PolyPress",
                oidc_enabled=False
            )
            db.add(settings)
            db.commit()
            logger.info("Initialized default Global Settings.")
        proxy_utils.set_runtime_trusted_proxies(getattr(settings, "trusted_proxy_ips", None))
        if getattr(settings, "disable_ipv6", None) is None:
            ipv6_ok, ipv6_reason = security_utils.probe_ipv6_outbound_available()
            settings.disable_ipv6 = not ipv6_ok
            db.commit()
            if ipv6_ok:
                logger.info("IPv6 auto-detection: keeping IPv6 enabled (%s).", ipv6_reason)
            else:
                logger.info("IPv6 auto-detection: automatically disabling IPv6 / enabling IPv4-only mode (%s).", ipv6_reason)
        security_utils.set_runtime_disable_ipv6(bool(getattr(settings, "disable_ipv6", False)))
    except Exception as e:
        logger.error(f"Error seeding bootstrap data: {e}")
    finally:
        db.close()

def record_historical_metrics():
    from database import SessionLocal, HistorySessionLocal, Tenant, GlobalSettings, HistoricalMetric, Subscriber, Campaign
    from datetime import datetime, timedelta
    
    db = SessionLocal()
    history_db = HistorySessionLocal()

    def _compute_totals(camp_list):
        if not camp_list:
            return 0, 0, 0, 0
        metrics_map = get_bulk_campaign_metrics(db, [c.id for c in camp_list])
        sent_t = sum(max(metrics_map.get(c.id, {}).get("sent", 0), c.sent_count or 0) for c in camp_list)
        opens_t = sum(metrics_map.get(c.id, {}).get("opens", 0) for c in camp_list)
        clicks_t = sum(metrics_map.get(c.id, {}).get("clicks", 0) for c in camp_list)
        bounces_t = sum((c.bounce_count or 0) for c in camp_list)
        return sent_t, opens_t, clicks_t, bounces_t
    
    try:
        global_settings = db.query(GlobalSettings).first()
        global_freq = global_settings.history_record_frequency_hours if global_settings else 24
        global_ret = global_settings.history_retention_days if global_settings else 30
        
        # 1. Record Global Metrics
        now = utcnow()
        latest_global = history_db.query(HistoricalMetric).filter(HistoricalMetric.tenant_id == None).order_by(HistoricalMetric.recorded_at.desc()).first()
        
        if not latest_global or (now - latest_global.recorded_at) >= timedelta(hours=global_freq):
            # Calculate global metrics using unified bot-filtered analytics
            sub_count = db.query(Subscriber).filter(Subscriber.status == "active").count()
            campaigns = db.query(Campaign).all()
            sent, opens, clicks, bounces = _compute_totals(campaigns)
            
            metric = HistoricalMetric(
                tenant_id=None,
                recorded_at=now,
                subscriber_count=sub_count,
                emails_sent=sent,
                email_opens=opens,
                link_clicks=clicks,
                bounces=bounces
            )
            history_db.add(metric)
            
            # Clean up global metrics older than global_ret
            cutoff = now - timedelta(days=global_ret)
            history_db.query(HistoricalMetric).filter(HistoricalMetric.tenant_id == None, HistoricalMetric.recorded_at < cutoff).delete()
            history_db.commit()
            
        # 2. Record Tenant Metrics
        tenants = db.query(Tenant).all()
        for tenant in tenants:
            tenant_freq = tenant.history_record_frequency_hours or 24
            tenant_ret = tenant.history_retention_days or 30
            
            latest_tenant = history_db.query(HistoricalMetric).filter(HistoricalMetric.tenant_id == tenant.id).order_by(HistoricalMetric.recorded_at.desc()).first()
            
            if not latest_tenant or (now - latest_tenant.recorded_at) >= timedelta(hours=tenant_freq):
                # Calculate tenant metrics using unified bot-filtered analytics
                sub_count = db.query(Subscriber).filter(Subscriber.tenant_id == tenant.id, Subscriber.status == "active").count()
                campaigns = db.query(Campaign).filter(Campaign.tenant_id == tenant.id).all()
                sent, opens, clicks, bounces = _compute_totals(campaigns)
                
                metric = HistoricalMetric(
                    tenant_id=tenant.id,
                    recorded_at=now,
                    subscriber_count=sub_count,
                    emails_sent=sent,
                    email_opens=opens,
                    link_clicks=clicks,
                    bounces=bounces
                )
                history_db.add(metric)
                
                # Clean up tenant metrics older than tenant_ret
                cutoff = now - timedelta(days=tenant_ret)
                history_db.query(HistoricalMetric).filter(HistoricalMetric.tenant_id == tenant.id, HistoricalMetric.recorded_at < cutoff).delete()
                history_db.commit()
                
    except Exception as e:
        logger.error(f"Error in record_historical_metrics: {e}")
    finally:
        db.close()
        history_db.close()

async def historical_metrics_worker_loop():
    logger.info("Starting historical metrics worker...")
    # Initial run offloaded so startup isn't blocked
    try:
        await asyncio.to_thread(record_historical_metrics)
    except Exception as e:
        logger.error(f"Error doing initial historical metrics check: {e}")
        
    while True:
        try:
            # Sleep 1 hour between checks
            await asyncio.sleep(3600)
            await asyncio.to_thread(record_historical_metrics)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Error in historical metrics loop: {e}")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup actions
    logger.info("Initializing Database...")
    init_db()

    worker_tasks = []
    if db_mod.SCHEMA_MISMATCH:
        logger.warning(
            "Database schema mismatch active (DB v%s > Code v%s); skipping seeding and background workers until resolved.",
            db_mod.DB_SCHEMA_VERSION,
            db_mod.CURRENT_SCHEMA_VERSION,
        )
    else:
        logger.info("Seeding bootstrap data...")
        seed_bootstrap_data()

        reset_engagement_worker_state()
        reset_webhook_worker_state()

        # Warm offline GeoIP database without blocking server readiness
        worker_tasks.append(asyncio.create_task(asyncio.to_thread(download_geoip_db)))

        logger.info("Launching background sending queue worker...")
        worker_tasks.append(asyncio.create_task(process_queue()))

        logger.info("Launching background IMAP bounce processing worker...")
        worker_tasks.append(asyncio.create_task(bounce_worker_loop()))

        logger.info("Launching background auto-update worker...")
        worker_tasks.append(asyncio.create_task(auto_update_worker_loop()))

        logger.info("Launching background historical metrics worker...")
        worker_tasks.append(asyncio.create_task(historical_metrics_worker_loop()))

        logger.info("Launching background automation flow state processing worker...")
        worker_tasks.append(asyncio.create_task(process_automation_states()))

        logger.info("Launching durable outbound webhook delivery worker...")
        worker_tasks.append(asyncio.create_task(webhook_worker_loop()))

    yield

    # Shutdown actions (stop sending worker & drain threads before closing downstream workers)
    logger.info("Shutting down background workers...")
    for task in worker_tasks:
        task.cancel()
    try:
        if worker_tasks:
            await asyncio.gather(*worker_tasks, return_exceptions=True)
    except Exception as e:
        logger.warning(f"Error while cleaning background tasks: {e}")

    await asyncio.to_thread(shutdown_sending_worker, True)
    shutdown_engagement_worker()
    shutdown_webhook_worker()
    close_geoip_reader()
    logger.info("Shutdown complete.")

app = FastAPI(
    title="PolyPress API",
    description="Multitenant email newsletter management system",
    lifespan=lifespan
)

app.add_middleware(GZipMiddleware, minimum_size=500)

# CORS configuration (never pair wildcard origins with allow_credentials=True)
_cors_env = os.getenv("CORS_ALLOW_ORIGINS", "").strip()
if _cors_env and _cors_env != "*":
    _parsed_origins = [o.strip() for o in _cors_env.split(",") if o.strip()]
    if not _parsed_origins or "*" in _parsed_origins:
        _cors_origins = ["*"]
        _cors_credentials = False
    else:
        _cors_origins = _parsed_origins
        _cors_credentials = True
else:
    _cors_origins = ["*"]
    _cors_credentials = False

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=_cors_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.middleware("http")
async def static_cache_and_schema_guard(request: Request, call_next):
    import database
    path = request.url.path
    if database.SCHEMA_MISMATCH:
        allowed_paths = [
            "/api/admin/update/schema-status",
            "/api/admin/update/bypass-schema-check",
            "/static/",
            "/branding/"
        ]
        is_allowed = any(path.startswith(p) for p in allowed_paths) or path == "/"
        if not is_allowed and path.startswith("/api/"):
            return JSONResponse(
                status_code=503,
                content={
                    "detail": "Database schema is newer than the running code. Administration required.",
                    "schema_mismatch": True,
                    "code_version": database.CURRENT_SCHEMA_VERSION,
                    "db_version": database.DB_SCHEMA_VERSION
                }
            )
    response = await call_next(request)
    if (path.startswith("/static/") or path.startswith("/branding/")) and response.status_code == 200:
        if "Cache-Control" not in response.headers:
            if request.query_params.get("v"):
                response.headers["Cache-Control"] = "public, max-age=604800, immutable"
            else:
                response.headers["Cache-Control"] = "public, max-age=300"
    # Baseline HTTP security headers
    if "X-Content-Type-Options" not in response.headers:
        response.headers["X-Content-Type-Options"] = "nosniff"
    if "Referrer-Policy" not in response.headers:
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    if "X-Frame-Options" not in response.headers and not path.startswith("/api/embed/"):
        response.headers["X-Frame-Options"] = "DENY"
    if "Permissions-Policy" not in response.headers:
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    ctype = (response.headers.get("content-type") or "").lower()
    if "text/html" in ctype and "Content-Security-Policy" not in response.headers:
        frame_ancestors = "*" if path.startswith("/api/embed/subscribe/") else "'self'"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://unpkg.com https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com data:; "
            "img-src 'self' data: https: http:; "
            "connect-src 'self' https://unpkg.com https://cdn.jsdelivr.net; "
            "object-src 'none'; "
            "base-uri 'self'; "
            f"frame-ancestors {frame_ancestors}"
        )
    if proxy_utils.is_https_request(request) and "Strict-Transport-Security" not in response.headers:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

# Include routers
app.include_router(auth_routes.router)
app.include_router(tenant_routes.router)
app.include_router(campaign_routes.router)
app.include_router(list_routes.router)
app.include_router(tracking_routes.router)
app.include_router(embed_routes.router)
app.include_router(ssl_routes.router)
app.include_router(developer_routes.router)
app.include_router(backup_routes.router)
app.include_router(update_routes.router)
app.include_router(user_routes.router)
app.include_router(report_routes.router)
app.include_router(automation_routes.router)

# Mount branding folder for custom assets
BASE_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), ".."))
branding_dir = os.path.join(BASE_DIR, "branding")
os.makedirs(branding_dir, exist_ok=True)
# Copy default logo if it is in place
logo_source = os.path.join(BASE_DIR, "PolyPressLogo.png")
logo_dest = os.path.join(branding_dir, "logo.png")
if os.path.exists(logo_source) and not os.path.exists(logo_dest):
    try:
        import shutil
        shutil.copy(logo_source, logo_dest)
        logger.info("Copied logo to branding folder.")
    except Exception as e:
        logger.warning(f"Could not copy logo to branding: {e}")

app.mount("/branding", StaticFiles(directory=branding_dir), name="branding")

# Serve Static Frontend
static_path = os.path.join(BASE_DIR, "backend", "static")
os.makedirs(static_path, exist_ok=True)
app.mount("/static", StaticFiles(directory=static_path), name="static")

@app.get("/api/setup/proxy-check")
def setup_proxy_check(
    request: Request,
    trust: Optional[str] = None,
    spoofProbe: Optional[str] = None,
    db: Session = Depends(get_db),
):
    if db.query(User).count() > 0:
        raise HTTPException(status_code=403, detail="Setup has already been completed")
    return proxy_utils.inspect_proxy_request(request, candidate_trust=trust, spoof_probe=(spoofProbe == "1"))


@app.get("/api/admin/proxy-check")
def admin_proxy_check(
    request: Request,
    trust: Optional[str] = None,
    spoofProbe: Optional[str] = None,
    _user: User = Depends(auth_mod.require_super_admin),
):
    return proxy_utils.inspect_proxy_request(request, candidate_trust=trust, spoof_probe=(spoofProbe == "1"))


@app.get("/.well-known/acme-challenge/{token}")
def serve_acme_challenge(token: str):
    if token in active_challenges:
        return Response(content=active_challenges[token], media_type="text/plain")
    raise HTTPException(status_code=404, detail="Challenge token not found")

_index_cache_lock = threading.Lock()
_cached_index_html = None
_cached_index_mtime = None


def invalidate_index_cache() -> None:
    """Clear the cached rendered SPA index.html (call after GlobalSettings branding updates)."""
    global _cached_index_html, _cached_index_mtime
    with _index_cache_lock:
        _cached_index_html = None
        _cached_index_mtime = None


@event.listens_for(GlobalSettings, "after_insert")
@event.listens_for(GlobalSettings, "after_update")
def _on_global_settings_changed(mapper, connection, target):
    proxy_utils.set_runtime_trusted_proxies(getattr(target, "trusted_proxy_ips", None))
    if getattr(target, "disable_ipv6", None) is not None:
        security_utils.set_runtime_disable_ipv6(bool(target.disable_ipv6))
    invalidate_index_cache()


def get_index_html_response() -> HTMLResponse:
    global _cached_index_html, _cached_index_mtime
    index_file = os.path.join(static_path, "index.html")
    if os.path.exists(index_file):
        try:
            current_mtime = os.path.getmtime(index_file)
            with _index_cache_lock:
                if _cached_index_html is not None and _cached_index_mtime == current_mtime:
                    html = _cached_index_html
                else:
                    html = None
            if html is None:
                with open(index_file, "r", encoding="utf-8") as f:
                    raw_html = f.read()

                # Query custom app name and logo from global settings
                app_name = "PolyPress"
                app_logo = "/branding/logo.png"
                db = SessionLocal()
                try:
                    settings = db.query(GlobalSettings).first()
                    if settings and settings.app_name:
                        app_name = settings.app_name
                    if settings and settings.app_logo:
                        app_logo = settings.app_logo
                except Exception:
                    pass
                finally:
                    db.close()

                # Replace scripts and links to force cache busting (including hardcoded ?v=... suffixes)
                safe_app_name = html_lib.escape(app_name or "PolyPress", quote=True)
                logo_clean = (app_logo or "/branding/logo.png").strip()
                if not (logo_clean.startswith("/") and not logo_clean.startswith("//")) and not logo_clean.lower().startswith(("http://", "https://")):
                    logo_clean = "/branding/logo.png"
                safe_app_logo = html_lib.escape(logo_clean, quote=True)
                html = raw_html.replace('{{APP_NAME}}', safe_app_name)
                html = html.replace('{{APP_LOGO}}', safe_app_logo)
                html = re.sub(
                    r'href="/static/style\.css(?:\?v=[^"]*)?"',
                    f'href="/static/style.css?v={APP_VERSION}"',
                    html,
                )
                html = re.sub(
                    r'src="/static/app\.js(?:\?v=[^"]*)?"',
                    f'src="/static/app.js?v={APP_VERSION}"',
                    html,
                )
                version_script = f"<script>window.POLYPRESS_VERSION = {json.dumps(APP_VERSION)};</script>"
                if "</head>" in html:
                    html = html.replace("</head>", f"    {version_script}\n</head>", 1)

                with _index_cache_lock:
                    _cached_index_html = html
                    _cached_index_mtime = current_mtime

            return HTMLResponse(
                content=html,
                headers={
                    "Cache-Control": "no-cache, no-store, must-revalidate",
                    "Pragma": "no-cache",
                    "Expires": "0"
                }
            )
        except Exception:
            logger.exception("Error loading static index.html")
            return HTMLResponse(content="<h3>PolyPress could not load index.html. Check the server logs for details.</h3>", status_code=500)
    return HTMLResponse(content="<h3>PolyPress static index.html not found</h3>", status_code=404)

@app.get("/")
def serve_home():
    return get_index_html_response()

@app.get("/{fallback_path:path}")
def serve_fallback(fallback_path: str):
    if fallback_path.startswith("api/") or fallback_path.startswith("branding/"):
        raise HTTPException(status_code=404)
    return get_index_html_response()

