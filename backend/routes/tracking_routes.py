import html as html_lib
import re
import urllib.parse
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.responses import Response, RedirectResponse
from sqlalchemy.orm import Session
import auth
import proxy_utils
import database as db_mod
from database import get_db, Campaign, TrackingLog, Subscriber, utcnow
from analytics_service import real_tracking_filter

router = APIRouter(prefix="/api/track", tags=["tracking"])

# 1x1 transparent GIF binary representation
GIF_1X1 = b'GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;'


def _is_url_in_campaign_html(campaign: Campaign, target_url: str) -> bool:
    """Fallback check allowing legacy unsigned tracking links that exist in campaign content."""
    if not campaign or not target_url:
        return False
    html_sources = [campaign.body_html or "", campaign.custom_html or ""]
    if isinstance(campaign.ab_variants, list):
        for v in campaign.ab_variants:
            if isinstance(v, dict):
                html_sources.append(v.get("body_html") or "")
                html_sources.append(v.get("custom_html") or "")
    candidate_urls = set()
    for src in html_sources:
        if not src:
            continue
        for match in re.finditer(r'href\s*=\s*["\']([^"\']+)["\']', src, flags=re.IGNORECASE):
            raw_href = match.group(1).strip()
            candidate_urls.add(raw_href)
            candidate_urls.add(html_lib.unescape(raw_href))
    return target_url in candidate_urls or html_lib.unescape(target_url) in candidate_urls


@router.get("/open/{campaign_id}/{subscriber_id}.gif")
def track_open(campaign_id: int, subscriber_id: int, request: Request, db: Session = Depends(get_db)):
    try:
        # Resolve campaign and enforce same-tenant subscriber isolation
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
        subscriber = None
        if campaign and campaign.tenant_id is not None:
            subscriber = db.query(Subscriber).filter(
                Subscriber.id == subscriber_id,
                Subscriber.tenant_id == campaign.tenant_id,
            ).first()
        
        if campaign and subscriber:
            # Check for existing REAL (non-bot) open so image proxy pre-fetches don't suppress human opens
            existing_open = db.query(TrackingLog).filter(
                TrackingLog.campaign_id == campaign_id,
                TrackingLog.subscriber_id == subscriber_id,
                TrackingLog.event_type == "open",
                real_tracking_filter(),
            ).first()
            
            from database import QueueItem
            queue_item = db.query(QueueItem).filter(
                QueueItem.campaign_id == campaign_id,
                QueueItem.subscriber_id == subscriber_id,
                QueueItem.tenant_id == campaign.tenant_id,
            ).first()
            ab_variant = queue_item.ab_variant if queue_item else None

            from location_helper import is_bot_or_proxy, log_subscriber_activity
            user_agent = request.headers.get("user-agent", "")
            is_bot = is_bot_or_proxy(user_agent)
            client_ip_val = proxy_utils.client_ip(request)
            ip_addr = None if client_ip_val == "unknown" else client_ip_val

            # Log open event
            log = TrackingLog(
                tenant_id=campaign.tenant_id,
                campaign_id=campaign_id,
                subscriber_id=subscriber_id,
                event_type="open",
                ip_address=ip_addr,
                user_agent=user_agent,
                ab_variant=ab_variant,
                is_bot=is_bot
            )
            db.add(log)
            
            if not is_bot:
                if not existing_open:
                    from sqlalchemy import func
                    db.query(Campaign).filter(Campaign.id == campaign_id).update(
                        {Campaign.open_count: func.coalesce(Campaign.open_count, 0) + 1}
                    )
                    
                subscriber.last_open_at = utcnow()
                subscriber.opens_count = (subscriber.opens_count or 0) + 1
            
            db.commit()

            log_subscriber_activity(
                db=db,
                tenant_id=campaign.tenant_id,
                subscriber_id=subscriber_id,
                ip_address=ip_addr,
                user_agent=user_agent
            )
            
            from webhook_dispatcher import trigger_webhook
            trigger_webhook(campaign.tenant_id, "email.open", {
                "campaign_id": campaign_id,
                "subscriber_id": subscriber_id,
                "email": subscriber.email
            })
            
            if not is_bot:
                from engagement_service import trigger_engagement_recalc
                trigger_engagement_recalc(subscriber_id)
    except Exception as e:
        # Fail silently to avoid showing broken pixel image in email clients
        try:
            db.rollback()
        except Exception:
            pass
        print(f"Tracking open error: {e}")
        
    return Response(
        content=GIF_1X1,
        media_type="image/gif",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Pragma": "no-cache",
            "Expires": "0"
        }
    )


@router.get("/click/{campaign_id}/{subscriber_id}")
def track_click(
    campaign_id: int,
    subscriber_id: int,
    url: str,
    request: Request,
    sig: Optional[str] = None,
    db: Session = Depends(get_db),
):
    # Validate redirect scheme and prevent arbitrary Open Redirect / control-char injection
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise HTTPException(status_code=400, detail="Invalid redirect URL")
    parsed_target = urllib.parse.urlparse(url)
    if parsed_target.scheme.lower() not in ("http", "https") or not parsed_target.netloc or not parsed_target.hostname:
        raise HTTPException(status_code=400, detail="Invalid redirect URL")

    campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    sig_valid = bool(campaign and sig is not None and auth.verify_url_token(f"click:{campaign_id}:{subscriber_id}:{url}", sig))
    if not campaign or (not sig_valid and not _is_url_in_campaign_html(campaign, url)):
        raise HTTPException(status_code=403, detail="Untrusted or invalid tracking redirect URL")

    try:
        subscriber = None
        if campaign and campaign.tenant_id is not None:
            subscriber = db.query(Subscriber).filter(
                Subscriber.id == subscriber_id,
                Subscriber.tenant_id == campaign.tenant_id,
            ).first()
        
        if campaign and subscriber:
            from database import QueueItem
            queue_item = db.query(QueueItem).filter(
                QueueItem.campaign_id == campaign_id,
                QueueItem.subscriber_id == subscriber_id,
                QueueItem.tenant_id == campaign.tenant_id,
            ).first()
            ab_variant = queue_item.ab_variant if queue_item else None

            from location_helper import is_bot_or_proxy, log_subscriber_activity
            user_agent = request.headers.get("user-agent", "")
            is_bot = is_bot_or_proxy(user_agent)
            client_ip_val = proxy_utils.client_ip(request)
            ip_addr = None if client_ip_val == "unknown" else client_ip_val

            # Log click event
            log = TrackingLog(
                tenant_id=campaign.tenant_id,
                campaign_id=campaign_id,
                subscriber_id=subscriber_id,
                event_type="click",
                link_url=url,
                ip_address=ip_addr,
                user_agent=user_agent,
                ab_variant=ab_variant,
                is_bot=is_bot
            )
            db.add(log)
            
            if not is_bot:
                from sqlalchemy import func
                db.query(Campaign).filter(Campaign.id == campaign_id).update(
                    {Campaign.click_count: func.coalesce(Campaign.click_count, 0) + 1}
                )
            db.commit()

            log_subscriber_activity(
                db=db,
                tenant_id=campaign.tenant_id,
                subscriber_id=subscriber_id,
                ip_address=ip_addr,
                user_agent=user_agent
            )
            
            from webhook_dispatcher import trigger_webhook
            trigger_webhook(campaign.tenant_id, "email.click", {
                "campaign_id": campaign_id,
                "subscriber_id": subscriber_id,
                "email": subscriber.email,
                "url": url
            })
            
            if not is_bot:
                from engagement_service import trigger_engagement_recalc
                trigger_engagement_recalc(subscriber_id)
    except Exception as e:
        try:
            db.rollback()
        except Exception:
            pass
        print(f"Tracking click error: {e}")
        
    return RedirectResponse(url=url)
