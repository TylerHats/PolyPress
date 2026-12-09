from fastapi import APIRouter, Depends, HTTPException, status, Request, Query, Body
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session
from sqlalchemy import func, or_
from datetime import datetime, timedelta
import zoneinfo
import re
import random
import html as html_lib
import urllib.parse
import database as db_mod
from database import get_db, Campaign, SubscriberList, Subscriber, QueueItem, User, TrackingLog, GlobalSettings, Tenant, utcnow
import auth
from analytics_service import (
    real_tracking_filter,
    normalize_tracking_url,
    get_campaign_real_opens,
    get_campaign_real_clicks,
    get_campaign_ab_metrics,
    get_bulk_campaign_metrics,
    reconcile_campaign_counts_bulk,
)
from suppression_service import get_suppressed_email_set, normalize_email
from security_utils import PREVIEW_PAGE_CSP_HEADER
from deliverability_linter import lint_campaign_content

VALID_SEND_ORDERS = {"default", "random", "alphabetical", "alphabetical_desc", "domain_interleaved"}


def order_subscribers_for_queue(subscribers: list, send_order: str = "default") -> list:
    """Order recipients before inserting QueueItems according to the selected dispatch strategy."""
    if not subscribers:
        return []
    order = (send_order or "default").strip().lower()
    if order == "random":
        shuffled = list(subscribers)
        random.SystemRandom().shuffle(shuffled)
        return shuffled
    if order == "alphabetical":
        return sorted(subscribers, key=lambda s: ((s.email or "").lower(), s.id or 0))
    if order == "alphabetical_desc":
        return sorted(subscribers, key=lambda s: ((s.email or "").lower(), s.id or 0), reverse=True)
    if order == "domain_interleaved":
        buckets = {}
        for s in sorted(subscribers, key=lambda sub: ((sub.email or "").lower(), sub.id or 0)):
            em = (s.email or "").strip().lower()
            dom = em.split("@")[-1] if "@" in em else ""
            buckets.setdefault(dom, []).append(s)
        ordered_domains = sorted(buckets.keys(), key=lambda d: len(buckets[d]), reverse=True)
        res = []
        max_len = max((len(buckets[d]) for d in ordered_domains), default=0)
        for idx in range(max_len):
            for d in ordered_domains:
                if idx < len(buckets[d]):
                    res.append(buckets[d][idx])
        return res
    return list(subscribers)

router = APIRouter(prefix="/api/campaigns", tags=["campaigns"])

def get_tracking_domain(request: Request, db: Session) -> str:
    settings = db.query(GlobalSettings).first()
    if settings and settings.public_url and settings.public_url.strip():
        return settings.public_url.strip().rstrip("/")
        
    import os
    BASE_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))
    cert_path = os.path.join(BASE_DIR, "certs", "fullchain.pem")
    
    forwarded_proto = (request.headers.get("x-forwarded-proto") or "").lower()
    forwarded_ssl = (request.headers.get("x-forwarded-ssl") or "").lower()
    
    if forwarded_proto == "https" or forwarded_ssl == "on" or request.base_url.scheme == "https" or os.path.exists(cert_path):
        scheme = "https"
    else:
        scheme = request.base_url.scheme
        
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.base_url.netloc
    return f"{scheme}://{host}".rstrip("/")

def apply_targeting_rules_to_query(query, rules: dict):
    if not rules:
        return query
        
    target_tag = rules.get("tag")
    if target_tag:
        tags_list = [t.strip() for t in target_tag.split(",") if t.strip()]
        if tags_list:
            tag_filters = [Subscriber.tags.like(f'%"{t}"%') for t in tags_list]
            query = query.filter(or_(*tag_filters))
        
    target_engagements = rules.get("engagement")
    if target_engagements:
        if isinstance(target_engagements, list):
            scores = [int(e) for e in target_engagements if str(e).isdigit()]
            if scores:
                query = query.filter(Subscriber.engagement_score.in_(scores))
        elif str(target_engagements).isdigit():
            query = query.filter(Subscriber.engagement_score == int(target_engagements))
        
    signup_after = rules.get("signup_after")
    if signup_after and str(signup_after).strip():
        try:
            dt = datetime.fromisoformat(str(signup_after).replace("Z", ""))
            query = query.filter(Subscriber.created_at >= dt)
        except Exception:
            pass
            
    signup_before = rules.get("signup_before")
    if signup_before and str(signup_before).strip():
        try:
            dt = datetime.fromisoformat(str(signup_before).replace("Z", ""))
            query = query.filter(Subscriber.created_at <= dt)
        except Exception:
            pass

    # New targeting criteria
    last_opened_days_under = rules.get("last_opened_days_under")
    if last_opened_days_under and str(last_opened_days_under).isdigit():
        limit_dt = utcnow() - timedelta(days=int(last_opened_days_under))
        query = query.filter(Subscriber.last_open_at >= limit_dt)

    last_opened_days_over = rules.get("last_opened_days_over")
    if last_opened_days_over and str(last_opened_days_over).isdigit():
        limit_dt = utcnow() - timedelta(days=int(last_opened_days_over))
        query = query.filter(or_(Subscriber.last_open_at == None, Subscriber.last_open_at < limit_dt))

    opens_count_over = rules.get("opens_count_over")
    if opens_count_over and str(opens_count_over).isdigit():
        query = query.filter(Subscriber.opens_count >= int(opens_count_over))

    opens_count_under = rules.get("opens_count_under")
    if opens_count_under and str(opens_count_under).isdigit():
        query = query.filter(Subscriber.opens_count < int(opens_count_under))

    location_country = rules.get("location_country")
    if location_country and str(location_country).strip():
        query = query.filter(Subscriber.ip_location.ilike(f"%{str(location_country).strip()}%"))

    return query

def get_effective_ab_variants(campaign: Campaign) -> list[dict]:
    """Return all A/B variant configs including Variant A from main campaign fields when omitted."""
    variants = [dict(v) for v in (campaign.ab_variants or []) if isinstance(v, dict)]
    if not any(v.get("id") == "A" for v in variants):
        variants.insert(0, {
            "id": "A",
            "subject": campaign.subject,
            "preheader": campaign.preheader or "",
            "is_custom_html": bool(campaign.is_custom_html),
            "body_html": campaign.body_html or "",
            "custom_html": campaign.custom_html or "",
        })
    return variants


def render_email_template(body_html: str, subscriber: Subscriber, tracking_domain: str, campaign_id: int, subscriber_id: int, preheader: str = "") -> str:
    rendered = body_html or ""
    
    # Prepend hidden preheader text if present (HTML-escaped to prevent injection)
    if preheader:
        preheader_text = html_lib.escape(str(preheader).strip())
        preheader_html = f'<div style="display:none;max-height:0px;max-width:0px;opacity:0;overflow:hidden;font-size:1px;color:#fff;line-height:1px;">{preheader_text}</div>'
        body_open_match = re.search(r'<body\b[^>]*>', rendered, flags=re.IGNORECASE)
        if body_open_match:
            ins_at = body_open_match.end()
            rendered = rendered[:ins_at] + preheader_html + rendered[ins_at:]
        else:
            rendered = preheader_html + rendered

    # For preview and test sends (subscriber_id is 0), bypass conditions of blocks marked visible in preview
    if subscriber_id == 0:
        rendered = re.sub(
            r'(<!--\s*start_conditional\s+.*?preview_visible="true".*?-->\s*){%\s*if\s+(.*?)\s*%}',
            r'\1{% if show_in_preview %}',
            rendered,
            flags=re.IGNORECASE
        )

    # Evaluate conditional logic blocks BEFORE substituting subscriber merge tags
    def evaluate_inline_condition(match):
        cond_expr = match.group(1).strip()
        inner_content = match.group(2)
        
        if cond_expr.lower() in ("true", "show_in_preview"):
            return inner_content
        
        if isinstance(subscriber.tags, list):
            sub_tags = [str(t).strip().lower() for t in subscriber.tags if t]
        else:
            sub_tags = [t.strip().lower() for t in (subscriber.tags or "").split(",") if t.strip()]
        
        tag_match = re.match(r'^tag\s+contains\s+["\']([^"\']+)["\']$', cond_expr, re.IGNORECASE)
        tag_not_match = re.match(r'^tag\s+not\s+contains\s+["\']([^"\']+)["\']$', cond_expr, re.IGNORECASE)
        
        if tag_match:
            val = tag_match.group(1).strip().lower()
            return inner_content if val in sub_tags else ""
        elif tag_not_match:
            val = tag_not_match.group(1).strip().lower()
            return inner_content if val not in sub_tags else ""
            
        field_match = re.match(r'^([a-zA-Z0-9_-]+)\s*==\s*["\']([^"\']*)["\']$', cond_expr)
        field_ne_match = re.match(r'^([a-zA-Z0-9_-]+)\s*!=\s*["\']([^"\']*)["\']$', cond_expr)
        
        if field_match:
            field = field_match.group(1).strip()
            target_val = field_match.group(2).strip().lower()
            sub_val = ""
            if field == "email":
                sub_val = subscriber.email
            elif field == "name":
                sub_val = subscriber.name
            elif subscriber.custom_data and field in subscriber.custom_data:
                sub_val = subscriber.custom_data[field]
            return inner_content if str(sub_val or "").strip().lower() == target_val else ""
            
        if field_ne_match:
            field = field_ne_match.group(1).strip()
            target_val = field_ne_match.group(2).strip().lower()
            sub_val = ""
            if field == "email":
                sub_val = subscriber.email
            elif field == "name":
                sub_val = subscriber.name
            elif subscriber.custom_data and field in subscriber.custom_data:
                sub_val = subscriber.custom_data[field]
            return inner_content if str(sub_val or "").strip().lower() != target_val else ""
            
        loc_match = re.match(r'^location\s+contains\s+["\']([^"\']+)["\']$', cond_expr, re.IGNORECASE)
        if loc_match:
            val = loc_match.group(1).strip().lower()
            sub_loc = str(subscriber.ip_location or "").strip().lower()
            return inner_content if val in sub_loc else ""
            
        if cond_expr:
            sub_val = ""
            if cond_expr == "email":
                sub_val = subscriber.email
            elif cond_expr == "name":
                sub_val = subscriber.name
            elif subscriber.custom_data and cond_expr in subscriber.custom_data:
                sub_val = subscriber.custom_data[cond_expr]
            return inner_content if bool(sub_val) else ""
            
        return ""
        
    # Resolve nested conditional blocks innermost-first up to 10 nesting levels
    innermost_if_re = re.compile(
        r'\{%\s*if\s+(.*?)\s*%\}((?:(?!\{%\s*if\b).)*?)\{%\s*endif\s*%\}',
        flags=re.DOTALL | re.IGNORECASE,
    )
    for _ in range(10):
        rendered, sub_count = innermost_if_re.subn(evaluate_inline_condition, rendered)
        if sub_count == 0:
            break
    # Strip any unresolved conditional tags
    rendered = re.sub(r'\{%.*?%\}', '', rendered)

    # Lookup map for subscriber merge fields
    merge_values: dict[str, str] = {
        "email": str(subscriber.email or ""),
        "name": str(subscriber.name or ""),
    }
    if subscriber.custom_data and isinstance(subscriber.custom_data, dict):
        for k, v in subscriber.custom_data.items():
            merge_values[str(k)] = str(v or "")

    # Inject signed unsubscribe URL (prevents cross-subscriber preference center IDOR)
    tracking_domain = (tracking_domain or "").strip().rstrip("/")
    has_valid_domain = tracking_domain.startswith("http://") or tracking_domain.startswith("https://")
    sub_id = subscriber_id if subscriber_id != 0 else (subscriber.id if (subscriber and subscriber.id) else 0)
    unsub_sig = auth.sign_url_token(f"unsub:{sub_id}:{campaign_id}")
    if has_valid_domain:
        unsubscribe_url = f"{tracking_domain}/api/embed/unsubscribe/{sub_id}/{campaign_id}?sig={unsub_sig}"
    else:
        unsubscribe_url = "#"
    rendered = rendered.replace("{{unsubscribe_url}}", unsubscribe_url)

    # Rewrite static/fixed-host <a href=...> links BEFORE substituting untrusted subscriber merge tags
    # so subscriber values can never mint HMAC-signed open redirects or rewrite <link>/data-href.
    if has_valid_domain:
        def click_rewriter(match):
            prefix = match.group(1)
            quote_ch = match.group(2)
            raw_url = html_lib.unescape(match.group(3)).strip()
            lower_url = raw_url.lower()
            if (
                "api/embed/unsubscribe" in lower_url
                or raw_url.startswith("#")
                or lower_url.startswith(("mailto:", "tel:", "javascript:", "vbscript:", "data:"))
                or "{{unsubscribe_url}}" in raw_url
            ):
                return match.group(0)

            parsed_tmpl = urllib.parse.urlparse(raw_url)
            if parsed_tmpl.scheme.lower() not in ("http", "https") or not parsed_tmpl.netloc:
                return match.group(0)

            if "{{" in raw_url or "}}" in raw_url:
                if "{{" in parsed_tmpl.scheme or "}}" in parsed_tmpl.scheme or "{{" in parsed_tmpl.netloc or "}}" in parsed_tmpl.netloc:
                    return match.group(0)
                resolved_url = re.sub(
                    r'\{\{([a-zA-Z0-9_-]+)\}\}',
                    lambda m: urllib.parse.quote(merge_values.get(m.group(1), ""), safe=""),
                    raw_url,
                )
                parsed_resolved = urllib.parse.urlparse(resolved_url)
                if (parsed_resolved.scheme.lower(), parsed_resolved.netloc.lower()) != (parsed_tmpl.scheme.lower(), parsed_tmpl.netloc.lower()):
                    return match.group(0)
                target_url = resolved_url
            else:
                target_url = raw_url

            encoded_url = urllib.parse.quote(target_url, safe='')
            click_sig = auth.sign_url_token(f"click:{campaign_id}:{subscriber_id}:{target_url}")
            redirect_url = f"{tracking_domain}/api/track/click/{campaign_id}/{subscriber_id}?url={encoded_url}&sig={click_sig}"
            return f"{prefix}{quote_ch}{redirect_url}{quote_ch}"

        rendered = re.sub(
            r'(<a\b[^>]*?\bhref\s*=\s*)(["\'])([^"\']+)\2',
            click_rewriter,
            rendered,
            flags=re.IGNORECASE | re.DOTALL,
        )

    # Substitute remaining subscriber merge tags with strict HTML attribute/body escaping in a single pass
    rendered = re.sub(
        r'\{\{([a-zA-Z0-9_-]+)\}\}',
        lambda m: html_lib.escape(merge_values.get(m.group(1), ""), quote=True),
        rendered,
    )

    # Inject open tracking pixel with explicit empty alt="" and border="0" for accessibility/deliverability
    if has_valid_domain:
        open_pixel = f'<img src="{tracking_domain}/api/track/open/{campaign_id}/{subscriber_id}.gif" alt="" width="1" height="1" border="0" style="display:none;" />'
        if "</body>" in rendered:
            rendered = rendered.replace("</body>", f"{open_pixel}</body>")
        else:
            rendered += open_pixel

    return rendered


def _serialize_campaign_summary(c: Campaign, metrics: dict) -> dict:
    return {
        "id": c.id,
        "tenant_id": c.tenant_id,
        "list_id": c.list_id,
        "list_ids": c.list_ids or ([c.list_id] if c.list_id else []),
        "name": c.name,
        "description": c.description,
        "subject": c.subject,
        "preheader": c.preheader,
        "is_custom_html": bool(c.is_custom_html),
        "ab_testing_enabled": bool(c.ab_testing_enabled),
        "ab_test_ratio": c.ab_test_ratio,
        "ab_test_hours": c.ab_test_hours,
        "ab_winner_criteria": c.ab_winner_criteria,
        "ab_winning_variant": c.ab_winning_variant,
        "ab_variants_count": len(c.ab_variants or []),
        "status": c.status,
        "send_order": getattr(c, "send_order", None) or "inherit",
        "target_rules": c.target_rules or {},
        "total_recipients": c.total_recipients or 0,
        "sent_count": max(metrics.get("sent", 0), c.sent_count or 0),
        "failed_count": max(metrics.get("failed", 0), c.failed_count or 0),
        "bounce_count": c.bounce_count or 0,
        "open_count": metrics.get("opens", c.open_count or 0),
        "click_count": metrics.get("clicks", c.click_count or 0),
        "unique_clicks": metrics.get("unique_clicks", 0),
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "sent_at": c.sent_at.isoformat() if c.sent_at else None,
        "scheduled_send_at": c.scheduled_send_at.isoformat() if c.scheduled_send_at else None,
    }


def _serialize_campaign_detail(c: Campaign, metrics: dict) -> dict:
    data = _serialize_campaign_summary(c, metrics)
    data.update({
        "body_blocks": c.body_blocks or [],
        "body_html": c.body_html or "",
        "custom_html": c.custom_html or "",
        "ab_variants": c.ab_variants or [],
    })
    return data


def reconcile_campaign_counts_inline(campaigns, db: Session):
    return reconcile_campaign_counts_bulk(db, campaigns)


@router.get("")
def list_campaigns(db: Session = Depends(get_db), current_user: User = Depends(auth.get_current_user)):
    # Scoped to current tenant
    if not current_user.tenant_id:
        if current_user.role == "super_admin":
            campaigns = db.query(Campaign).order_by(Campaign.created_at.desc()).all()
        else:
            raise HTTPException(status_code=400, detail="User is not associated with a tenant")
    else:
        campaigns = db.query(Campaign).filter(Campaign.tenant_id == current_user.tenant_id).order_by(Campaign.created_at.desc()).all()
    
    metrics_map = reconcile_campaign_counts_bulk(db, campaigns)
    return [_serialize_campaign_summary(c, metrics_map.get(c.id, {})) for c in campaigns]


@router.get("/{campaign_id}")
def get_campaign(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.get_current_user)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    
    metrics_map = reconcile_campaign_counts_bulk(db, [campaign])
    return _serialize_campaign_detail(campaign, metrics_map.get(campaign.id, {}))


def _validate_ab_and_list_params(ab_ratio, ab_hours, raw_list_ids) -> tuple[float, int, list[int]]:
    try:
        ratio = float(ab_ratio if ab_ratio is not None else 0.2)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="ab_test_ratio must be a valid number")
    if not (0.05 <= ratio <= 0.95):
        raise HTTPException(status_code=400, detail="ab_test_ratio must be between 0.05 and 0.95")

    try:
        hours = int(ab_hours if ab_hours is not None else 24)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="ab_test_hours must be an integer")
    if not (0 <= hours <= 720):
        raise HTTPException(status_code=400, detail="ab_test_hours must be between 0 and 720")

    clean_list_ids: list[int] = []
    if isinstance(raw_list_ids, list):
        seen: set[int] = set()
        for raw_lid in raw_list_ids:
            try:
                lid = int(raw_lid)
            except (TypeError, ValueError):
                raise HTTPException(status_code=400, detail="Invalid subscriber list ID")
            if lid <= 0:
                raise HTTPException(status_code=400, detail="Invalid subscriber list ID")
            if lid not in seen:
                seen.add(lid)
                clean_list_ids.append(lid)
    return ratio, hours, clean_list_ids


@router.post("")
def create_campaign(payload: dict, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    raw_list_ids = payload.get("list_ids") or ([] if not payload.get("list_id") else [payload.get("list_id")])
    ab_ratio, ab_hours, list_ids = _validate_ab_and_list_params(
        payload.get("ab_test_ratio", 0.2),
        payload.get("ab_test_hours", 24),
        raw_list_ids,
    )
        
    if not list_ids:
        raise HTTPException(status_code=400, detail="Subscriber list ID(s) required")
        
    if current_user.role == "super_admin":
        sub_list = db.query(SubscriberList).filter(SubscriberList.id == list_ids[0]).first()
        if not sub_list:
            raise HTTPException(status_code=404, detail=f"Subscriber list ID {list_ids[0]} not found")
        campaign_tenant_id = sub_list.tenant_id
        for lid in list_ids[1:]:
            other_list = db.query(SubscriberList).filter(
                SubscriberList.id == lid,
                SubscriberList.tenant_id == campaign_tenant_id,
            ).first()
            if not other_list:
                raise HTTPException(status_code=403, detail=f"Subscriber list ID {lid} does not belong to the target tenant")
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        for lid in list_ids:
            sub_list = db.query(SubscriberList).filter(SubscriberList.id == lid, SubscriberList.tenant_id == current_user.tenant_id).first()
            if not sub_list:
                raise HTTPException(status_code=404, detail=f"Subscriber list ID {lid} not found")
        campaign_tenant_id = current_user.tenant_id

    raw_order = (payload.get("send_order") or "inherit").strip().lower()
    if raw_order not in VALID_SEND_ORDERS and raw_order != "inherit":
        raw_order = "inherit"
        
    campaign = Campaign(
        tenant_id=campaign_tenant_id,
        list_id=list_ids[0] if list_ids else None,
        list_ids=list_ids,
        name=payload.get("name", "Untitled Campaign"),
        description=payload.get("description", ""),
        subject=payload.get("subject", "No Subject"),
        preheader=payload.get("preheader", ""),
        body_blocks=payload.get("body_blocks", []),
        body_html=payload.get("body_html", ""),
        is_custom_html=payload.get("is_custom_html", False),
        custom_html=payload.get("custom_html", ""),
        ab_testing_enabled=payload.get("ab_testing_enabled", False),
        ab_test_ratio=ab_ratio,
        ab_test_hours=ab_hours,
        ab_winner_criteria=payload.get("ab_winner_criteria", "open_rate"),
        ab_variants=payload.get("ab_variants", []),
        ab_winning_variant=None,
        send_order=raw_order,
        target_rules=payload.get("target_rules", {}),
        status="draft"
    )
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return campaign


@router.put("/{campaign_id}")
def update_campaign(campaign_id: int, payload: dict, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    if campaign.status != "draft":
        raise HTTPException(status_code=400, detail="Cannot edit a campaign that has already been locked or sent")
        
    new_status = payload.get("status")
    if new_status in ["draft", "automation"]:
        campaign.status = new_status

    campaign.name = payload.get("name", campaign.name)
    campaign.description = payload.get("description", campaign.description)
    campaign.subject = payload.get("subject", campaign.subject)
    campaign.preheader = payload.get("preheader", campaign.preheader)
    campaign.body_blocks = payload.get("body_blocks", campaign.body_blocks)
    campaign.body_html = payload.get("body_html", campaign.body_html)
    campaign.is_custom_html = payload.get("is_custom_html", campaign.is_custom_html)
    campaign.custom_html = payload.get("custom_html", campaign.custom_html)
    if "ab_test_ratio" in payload or "ab_test_hours" in payload:
        ratio_v, hours_v, _ = _validate_ab_and_list_params(
            payload.get("ab_test_ratio", campaign.ab_test_ratio),
            payload.get("ab_test_hours", campaign.ab_test_hours),
            [],
        )
        campaign.ab_test_ratio = ratio_v
        campaign.ab_test_hours = hours_v
    campaign.ab_testing_enabled = payload.get("ab_testing_enabled", campaign.ab_testing_enabled)
    campaign.ab_winner_criteria = payload.get("ab_winner_criteria", campaign.ab_winner_criteria)
    campaign.ab_variants = payload.get("ab_variants", campaign.ab_variants)
    campaign.ab_winning_variant = payload.get("ab_winning_variant", campaign.ab_winning_variant)
    campaign.target_rules = payload.get("target_rules", campaign.target_rules)

    if "send_order" in payload:
        raw_order = (payload.get("send_order") or "inherit").strip().lower()
        if raw_order in VALID_SEND_ORDERS or raw_order == "inherit":
            campaign.send_order = raw_order
    
    if "list_ids" in payload:
        _, _, list_ids = _validate_ab_and_list_params(None, None, payload["list_ids"])
        if not list_ids:
            raise HTTPException(status_code=400, detail="At least one subscriber list required")
        for lid in list_ids:
            sub_list = db.query(SubscriberList).filter(SubscriberList.id == lid, SubscriberList.tenant_id == campaign.tenant_id).first()
            if not sub_list:
                raise HTTPException(status_code=404, detail=f"Subscriber list ID {lid} not found")
        campaign.list_ids = list_ids
        campaign.list_id = list_ids[0]
    elif "list_id" in payload:
        try:
            list_id = int(payload["list_id"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Invalid list_id")
        sub_list = db.query(SubscriberList).filter(SubscriberList.id == list_id, SubscriberList.tenant_id == campaign.tenant_id).first()
        if not sub_list:
            raise HTTPException(status_code=404, detail="Subscriber list not found")
        campaign.list_id = list_id
        campaign.list_ids = [list_id]
        
    db.commit()
    db.refresh(campaign)
    return campaign


def _delete_campaign_and_children(db: Session, campaign: Campaign) -> None:
    db.query(QueueItem).filter(QueueItem.campaign_id == campaign.id).delete(synchronize_session=False)
    db.query(TrackingLog).filter(TrackingLog.campaign_id == campaign.id).delete(synchronize_session=False)
    db.delete(campaign)


@router.delete("/{campaign_id}")
def delete_campaign(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    _delete_campaign_and_children(db, campaign)
    db.commit()
    return {"detail": "Campaign deleted"}

@router.post("/{campaign_id}/duplicate")
def duplicate_campaign(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    new_campaign = Campaign(
        tenant_id=campaign.tenant_id,
        list_id=campaign.list_id,
        list_ids=campaign.list_ids,
        name=f"Copy of {campaign.name}",
        description=campaign.description,
        subject=campaign.subject,
        preheader=campaign.preheader,
        body_blocks=campaign.body_blocks,
        body_html=campaign.body_html,
        is_custom_html=campaign.is_custom_html,
        custom_html=campaign.custom_html,
        ab_testing_enabled=campaign.ab_testing_enabled,
        ab_test_ratio=campaign.ab_test_ratio,
        ab_test_hours=campaign.ab_test_hours,
        ab_winner_criteria=campaign.ab_winner_criteria,
        ab_variants=campaign.ab_variants,
        send_order=getattr(campaign, "send_order", None) or "inherit",
        target_rules=campaign.target_rules or {},
        status="draft"
    )
    db.add(new_campaign)
    db.commit()
    db.refresh(new_campaign)
    return new_campaign


@router.post("/{campaign_id}/launch")
def launch_campaign(campaign_id: int, request: Request, payload: dict = None, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    if campaign.status not in ["draft", "scheduled"]:
        raise HTTPException(status_code=400, detail="Campaign is already sending or sent")
        
    # Check if scheduling is specified in payload
    scheduled_time = None
    if payload and payload.get("scheduled_send_at"):
        try:
            raw_iso = str(payload["scheduled_send_at"]).strip()
            if raw_iso.endswith("Z"):
                raw_iso = raw_iso[:-1] + "+00:00"
            raw_time = datetime.fromisoformat(raw_iso)
            tz_name = payload.get("timezone", "UTC")
            if raw_time.tzinfo is None:
                local_tz = zoneinfo.ZoneInfo(tz_name)
                raw_time = raw_time.replace(tzinfo=local_tz)
            scheduled_time = raw_time.astimezone(zoneinfo.ZoneInfo("UTC")).replace(tzinfo=None)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Invalid scheduled date format: {e}")

    # Resolve queue dispatch order (campaign override or tenant default)
    requested_order = ((payload or {}).get("send_order") or getattr(campaign, "send_order", None) or "inherit").strip().lower()
    if payload and "send_order" in payload and requested_order in (VALID_SEND_ORDERS | {"inherit"}):
        campaign.send_order = requested_order
    if requested_order in VALID_SEND_ORDERS:
        effective_send_order = requested_order
    else:
        tenant_obj = db.query(Tenant).filter(Tenant.id == campaign.tenant_id).first()
        t_order = (getattr(tenant_obj, "queue_send_order", None) or "default").strip().lower()
        effective_send_order = t_order if t_order in VALID_SEND_ORDERS else "default"
            
    # Get subscribers matching list constraints and targeting rules
    target_lists = campaign.list_ids or [campaign.list_id] if (campaign.list_ids or campaign.list_id) else []
    query = db.query(Subscriber).filter(
        Subscriber.list_id.in_(target_lists),
        Subscriber.tenant_id == campaign.tenant_id,
        Subscriber.status.in_(["active", "deferred"])
    )
    
    query = apply_targeting_rules_to_query(query, campaign.target_rules)
    subscribers = query.all()
    suppressed_emails = get_suppressed_email_set(db, campaign.tenant_id)
    # De-duplicate by email address and skip globally suppressed contacts
    unique_subs = {}
    for sub in subscribers:
        em = normalize_email(sub.email)
        if not em or em in suppressed_emails:
            continue
        if em not in unique_subs:
            unique_subs[em] = sub
    subscribers = order_subscribers_for_queue(list(unique_subs.values()), effective_send_order)
    
    if not subscribers:
        raise HTTPException(status_code=400, detail="Cannot send campaign to an empty list")
        
    tracking_domain = get_tracking_domain(request, db)
    campaign.tracking_domain = tracking_domain

    # Atomically claim launch transition before inserting QueueItems to prevent duplicate staging on concurrent POST /launch
    claimed = (
        db.query(Campaign)
        .filter(Campaign.id == campaign.id, Campaign.status.in_(["draft", "scheduled"]))
        .update({Campaign.status: "launching"}, synchronize_session=False)
    )
    if not claimed:
        db.rollback()
        raise HTTPException(status_code=409, detail="Campaign launch already in progress or already sent")
    
    # Clear any previous queue items if re-scheduling/updating
    db.query(QueueItem).filter(QueueItem.campaign_id == campaign.id).delete()
    
    # Stage lazy QueueItems (HTML is personalized in the worker at delivery time)
    queue_items = []
    now_utc = utcnow()
    next_attempt_dt = scheduled_time if scheduled_time else now_utc

    if campaign.ab_testing_enabled and campaign.ab_variants:
        campaign.ab_winning_variant = None
        effective_variants = get_effective_ab_variants(campaign)
        num_variants = len(effective_variants)
        test_group_size = int(len(subscribers) * (campaign.ab_test_ratio or 0.2))
        if test_group_size < num_variants:
            test_group_size = min(len(subscribers), num_variants)
            
        test_subs = random.SystemRandom().sample(subscribers, test_group_size)
        test_subs = order_subscribers_for_queue(test_subs, effective_send_order)
        
        for idx, sub in enumerate(test_subs):
            variant = effective_variants[idx % num_variants]
            item = QueueItem(
                tenant_id=campaign.tenant_id,
                campaign_id=campaign.id,
                subscriber_id=sub.id,
                email=sub.email,
                subject=variant.get("subject") or campaign.subject or "No Subject",
                body_html=None,
                status="pending",
                next_attempt=next_attempt_dt,
                ab_variant=variant.get("id", "A")
            )
            queue_items.append(item)
    else:
        for sub in subscribers:
            item = QueueItem(
                tenant_id=campaign.tenant_id,
                campaign_id=campaign.id,
                subscriber_id=sub.id,
                email=sub.email,
                subject=campaign.subject,
                body_html=None,
                status="pending",
                next_attempt=next_attempt_dt
            )
            queue_items.append(item)

    for offset in range(0, len(queue_items), 1000):
        db.bulk_save_objects(queue_items[offset : offset + 1000])
        
    if scheduled_time:
        campaign.status = "scheduled"
        campaign.scheduled_send_at = scheduled_time
        campaign.total_recipients = len(queue_items)
        campaign.sent_at = None
        db.commit()
        return {"detail": f"Campaign scheduled successfully for {scheduled_time} UTC. {len(queue_items)} emails staged."}
    else:
        campaign.status = "sending"
        campaign.total_recipients = len(queue_items)
        campaign.sent_at = utcnow()
        campaign.scheduled_send_at = None
        db.commit()
        return {"detail": f"Campaign launched successfully. {len(queue_items)} emails queued."}


@router.post("/{campaign_id}/preview-target-subscribers")
def preview_target_subscribers(
    campaign_id: int,
    payload: dict = Body(...),
    search: str = "",
    status: str = "",
    page: int = 1,
    limit: int = 50,
    db: Session = Depends(get_db),
    current_user: User = Depends(auth.get_current_user)
):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    target_lists = payload.get("list_ids", [])
    if not target_lists:
        target_lists = campaign.list_ids or ([campaign.list_id] if campaign.list_id else [])
            
    if not target_lists:
        return {"total": 0, "page": page, "limit": limit, "subscribers": []}

    valid_list_ids = [
        r[0] for r in db.query(SubscriberList.id).filter(
            SubscriberList.tenant_id == campaign.tenant_id,
            SubscriberList.id.in_(target_lists)
        ).all()
    ]
    if len(valid_list_ids) != len(set(target_lists)):
        raise HTTPException(status_code=403, detail="One or more target subscriber lists do not belong to this tenant")
        
    query = db.query(Subscriber).filter(
        Subscriber.list_id.in_(valid_list_ids),
        Subscriber.tenant_id == campaign.tenant_id,
        Subscriber.status.in_(["active", "deferred"])
    )
    
    query = apply_targeting_rules_to_query(query, payload.get("target_rules", {}))
                
    if search:
        query = query.filter(
            (Subscriber.email.ilike(f"%{search}%")) | (Subscriber.name.ilike(f"%{search}%"))
        )
    if status:
        query = query.filter(Subscriber.status == status)
        
    all_subs = query.order_by(Subscriber.created_at.desc()).all()
    suppressed_emails = get_suppressed_email_set(db, campaign.tenant_id)
    
    unique_subs = {}
    for sub in all_subs:
        em = normalize_email(sub.email)
        if not em or em in suppressed_emails:
            continue
        if em not in unique_subs:
            unique_subs[em] = sub
            
    deduped_subs = list(unique_subs.values())
    total = len(deduped_subs)
    
    offset = (page - 1) * limit
    paginated_subs = deduped_subs[offset : offset + limit]
    
    return {
        "total": total,
        "page": page,
        "limit": limit,
        "subscribers": [
            {
                "id": s.id,
                "email": s.email,
                "name": s.name,
                "status": s.status,
                "tags": s.tags,
                "engagement_score": s.engagement_score,
                "created_at": s.created_at.isoformat() if s.created_at else None
            }
            for s in paginated_subs
        ]
    }


@router.get("/{campaign_id}/stats")
def get_campaign_stats(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.get_current_user)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    metrics_map = reconcile_campaign_counts_bulk(db, [campaign])
    metrics = metrics_map.get(campaign_id, {})
    unique_opens, total_opens = get_campaign_real_opens(db, campaign_id)
    total_clicks, unique_clicks, click_stats = get_campaign_real_clicks(db, campaign_id)

    ab_summary = None
    if campaign.ab_testing_enabled:
        variants_list = [v.get("id") for v in get_effective_ab_variants(campaign) if v.get("id")]
        ab_summary = get_campaign_ab_metrics(db, campaign_id, variants_list)

    return {
        "id": campaign.id,
        "name": campaign.name,
        "subject": campaign.subject,
        "total_recipients": campaign.total_recipients,
        "sent": metrics.get("sent", campaign.sent_count or 0),
        "failed": metrics.get("failed", campaign.failed_count or 0),
        "deferred": metrics.get("deferred", 0),
        "bounces": campaign.bounce_count or 0,
        "opens": unique_opens,
        "total_opens": total_opens,
        "clicks": total_clicks,
        "unique_clicks": unique_clicks,
        "click_stats": click_stats,
        "ab_testing_enabled": campaign.ab_testing_enabled,
        "ab_winning_variant": campaign.ab_winning_variant,
        "ab_summary": ab_summary
    }


@router.post("/{campaign_id}/lint")
def lint_campaign(
    campaign_id: int,
    payload: dict = Body(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(auth.get_current_user),
):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(
            Campaign.id == campaign_id,
            Campaign.tenant_id == current_user.tenant_id,
        ).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")

    tenant = db.query(Tenant).filter(Tenant.id == campaign.tenant_id).first()
    global_settings = db.query(GlobalSettings).first()
    check_links = bool((payload or {}).get("check_links", False))
    return lint_campaign_content(
        campaign=campaign,
        tenant=tenant,
        global_settings=global_settings,
        db=db,
        override_payload=payload,
        check_links=check_links,
    )


@router.get("/{campaign_id}/preview", response_class=HTMLResponse)
def preview_campaign(
    campaign_id: int, 
    request: Request,
    mock_name: str = "John Doe", 
    mock_email: str = "john@example.com", 
    token: str = Query(None),
    variant: str = Query(None),
    db: Session = Depends(get_db)
):
    auth_header = request.headers.get("authorization") or ""
    raw_token = None
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
    elif token:
        raw_token = token
    else:
        raw_token = request.cookies.get(auth.SESSION_COOKIE_NAME)

    user = None
    if raw_token:
        try:
            import jwt
            from auth import SECRET_KEY, ALGORITHM
            payload = jwt.decode(raw_token, SECRET_KEY, algorithms=[ALGORITHM])
            email = payload.get("sub")
            if payload.get("purpose") == "access" and email:
                user = db.query(User).filter(User.email == email, User.is_active == True).first()
        except Exception:
            pass
            
    if not user:
        raise HTTPException(status_code=401, detail="Authentication token required")
    if user.role == "pending":
        raise HTTPException(status_code=403, detail="Account is pending administrator approval")
        
    campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    # Enforce tenant scoping check unless user is a super_admin
    if user.role != "super_admin":
        allowed = set(user.allowed_tenants or [])
        if campaign.tenant_id != user.tenant_id and campaign.tenant_id not in allowed:
            raise HTTPException(status_code=403, detail="Permission denied")
        
    # Create mock subscriber
    mock_sub = Subscriber(
        email=mock_email,
        name=mock_name,
        custom_data={"city": "Metropolis", "company": "Daily Planet"}
    )
    
    tracking_domain = get_tracking_domain(request, db)
    body_html = campaign.custom_html if (campaign.is_custom_html and campaign.custom_html) else (campaign.body_html or "")
    preheader = campaign.preheader or ""
    if variant and variant != "A":
        variants = campaign.ab_variants or []
        for v in variants:
            if v.get("id") == variant:
                body_html = v.get("custom_html") if v.get("is_custom_html") else v.get("body_html", "")
                preheader = v.get("preheader", "")
                break

    rendered = render_email_template(
        body_html=body_html,
        subscriber=mock_sub,
        tracking_domain=tracking_domain,
        campaign_id=campaign.id,
        subscriber_id=0,
        preheader=preheader
    )
    
    # Inject upgrade-insecure-requests CSP meta tag to prevent mixed content warnings in iframe
    meta_tag = '<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">'
    if "<head>" in rendered:
        rendered = rendered.replace("<head>", f"<head>{meta_tag}")
    elif "<html>" in rendered:
        rendered = rendered.replace("<html>", f"<html><head>{meta_tag}</head>")
    else:
        rendered = f"<html><head>{meta_tag}</head><body>{rendered}</body></html>"
        
    return HTMLResponse(
        content=rendered,
        headers={
            "Content-Security-Policy": PREVIEW_PAGE_CSP_HEADER,
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{campaign_id}/pause")
def pause_campaign(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    if campaign.status not in ["sending", "flushing"]:
        raise HTTPException(status_code=400, detail="Only active sending campaigns can be paused")
        
    campaign.status = "paused"
    db.commit()
    return {"detail": "Campaign paused successfully."}


@router.post("/{campaign_id}/resume")
def resume_campaign(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    if campaign.status != "paused":
        raise HTTPException(status_code=400, detail="Only paused campaigns can be resumed")
        
    campaign.status = "sending"
    db.commit()
    return {"detail": "Campaign resumed successfully."}


@router.post("/{campaign_id}/cancel")
def cancel_campaign(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.require_tenant_write_access)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    if campaign.status not in ["sending", "flushing", "paused", "queued", "scheduled"]:
        raise HTTPException(status_code=400, detail="Only queued, scheduled, paused, or sending campaigns can be cancelled")
        
    # Delete pending and deferred outbox items for this campaign
    db.query(QueueItem).filter(
        QueueItem.campaign_id == campaign.id,
        QueueItem.status.in_(["pending", "deferred"])
    ).delete()
    
    campaign.status = "cancelled"
    db.commit()
    return {"detail": "Campaign broadcast cancelled successfully."}


@router.get("/{campaign_id}/click-map")
def get_campaign_click_map(campaign_id: int, db: Session = Depends(get_db), current_user: User = Depends(auth.get_current_user)):
    if current_user.role == "super_admin":
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
    else:
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
        
    total_clicks, unique_clicks, click_breakdown = get_campaign_real_clicks(db, campaign_id)
    denom = total_clicks or 1
    formatted_map = [
        {
            "url": item["link"],
            "clicks": item["clicks"],
            "unique_clicks": item["unique_clicks"],
            "percentage": round((item["clicks"] / denom) * 100, 1),
        }
        for item in click_breakdown
    ]
        
    return {
        "campaign_id": campaign_id,
        "total_clicks": total_clicks,
        "unique_clicks": unique_clicks,
        "click_map": formatted_map,
        "body_html": campaign.custom_html if (campaign.is_custom_html and campaign.custom_html) else (campaign.body_html or "")
    }


@router.post("/{campaign_id}/send-test")
def send_test_email(
    campaign_id: int,
    request: Request,
    payload: dict = Body(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(auth.require_tenant_write_access)
):
    try:
        if current_user.role == "super_admin":
            campaign = db.query(Campaign).filter(Campaign.id == campaign_id).first()
        else:
            if not current_user.tenant_id:
                raise HTTPException(status_code=400, detail="User not associated with a tenant")
            campaign = db.query(Campaign).filter(Campaign.id == campaign_id, Campaign.tenant_id == current_user.tenant_id).first()
            
        if not campaign:
            raise HTTPException(status_code=404, detail="Campaign not found")
            
        to_email = payload.get("email")
        if not to_email or "@" not in to_email:
            raise HTTPException(status_code=400, detail="Valid test email address is required")
            
        tenant = db.query(Tenant).filter(Tenant.id == campaign.tenant_id).first()
        if not tenant:
            raise HTTPException(status_code=404, detail="Tenant not found")
            
        # Render campaign using a mock subscriber
        dummy_subscriber = Subscriber(
            email=to_email,
            name="Test Recipient",
            status="active",
            custom_data={}
        )
        
        tracking_domain = get_tracking_domain(request, db)
        raw_body = campaign.custom_html if (campaign.is_custom_html and campaign.custom_html) else (campaign.body_html or "")
            
        try:
            body_html = render_email_template(
                body_html=raw_body,
                subscriber=dummy_subscriber,
                tracking_domain=tracking_domain,
                campaign_id=campaign.id,
                subscriber_id=0,
                preheader=campaign.preheader or ""
            )
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"Failed to render campaign template: {e}")
            
        from sending_worker import send_transactional_email
        success, err_msg = send_transactional_email(
            to_email=to_email,
            subject=f"[TEST] {campaign.subject or 'Draft Campaign'}",
            body_html=body_html,
            tenant=tenant
        )
        
        if not success:
            raise HTTPException(status_code=400, detail=f"Failed to dispatch test email: {err_msg}")
            
        return {"detail": "Test email sent successfully"}
    except HTTPException:
        raise
    except Exception:
        import traceback
        import logging
        logging.getLogger("polypress").error(f"Test send 500 error: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail="Internal server error while sending test email")


@router.post("/bulk-action")
def bulk_action_campaigns(
    payload: dict = Body(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(auth.require_tenant_write_access)
):
    action = payload.get("action") # delete, cancel
    if not action:
        raise HTTPException(status_code=400, detail="Action is required")
        
    select_all_matching = bool(payload.get("select_all_matching", False))
    campaign_ids = payload.get("campaign_ids", [])
    
    query = db.query(Campaign)
    if current_user.role != "super_admin":
        if not current_user.tenant_id:
            raise HTTPException(status_code=400, detail="User not associated with a tenant")
        query = query.filter(Campaign.tenant_id == current_user.tenant_id)
        
    if not select_all_matching:
        if not campaign_ids:
            return {"detail": "No campaigns specified."}
        query = query.filter(Campaign.id.in_(campaign_ids))
        
    campaigns = query.all()
    count = len(campaigns)
    
    if count == 0:
        return {"detail": "No matching campaigns found."}
        
    if action == "delete":
        deleted = 0
        for c in campaigns:
            if c.status in ["sending", "flushing", "queued", "launching"]:
                continue
            _delete_campaign_and_children(db, c)
            deleted += 1
        db.commit()
        return {"detail": f"Successfully deleted {deleted} campaigns."}
        
    elif action == "cancel":
        cancelled = 0
        for c in campaigns:
            if c.status in ["sending", "flushing", "paused", "queued", "scheduled"]:
                c.status = "cancelled"
                db.query(QueueItem).filter(
                    QueueItem.campaign_id == c.id,
                    QueueItem.status.in_(["pending", "deferred"])
                ).delete()
                cancelled += 1
        db.commit()
        return {"detail": f"Successfully cancelled broadcast for {cancelled} campaigns."}
        
    else:
        raise HTTPException(status_code=400, detail="Unsupported campaign bulk action")

