import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
from typing import Optional

import requests
from sqlalchemy.orm import Session

from database import Campaign, GlobalSettings, Subscriber, SubscriberList, Tenant
from security_utils import is_safe_outbound_url, safe_http_request

GMAIL_CLIP_LIMIT_BYTES = 102 * 1024  # 104,448 bytes
GMAIL_CLIP_WARN_BYTES = 90 * 1024    # 92,160 bytes

_PLACEHOLDER_HOSTS = {"example.com", "www.example.com", "localhost", "127.0.0.1", "yourdomain.com", "www.yourdomain.com"}
_BUILTIN_MERGE_TAGS = {"email", "name", "unsubscribe_url"}


class _ContentInspector(HTMLParser):
    """Extract href/src links, img metadata, unsafe tags, and visible text from email HTML."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.images: list[dict] = []
        self.unsafe_tags: set[str] = set()
        self.text_parts: list[str] = []
        self._skip_text_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]):
        tl = (tag or "").lower()
        attr_map = {(k or "").lower(): (v or "") for k, v in attrs if k}
        if tl in ("script", "iframe", "form", "object", "embed"):
            self.unsafe_tags.add(tl)
        if tl in ("script", "style", "head"):
            self._skip_text_depth += 1
        if tl == "a" and "href" in attr_map:
            self.links.append(attr_map["href"].strip())
        elif tl == "img":
            self.images.append({
                "src": attr_map.get("src", "").strip(),
                "alt": attr_map.get("alt"),
                "width": attr_map.get("width", ""),
                "height": attr_map.get("height", ""),
            })

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, Optional[str]]]):
        self.handle_starttag(tag, attrs)
        tl = (tag or "").lower()
        if tl in ("script", "style", "head") and self._skip_text_depth > 0:
            self._skip_text_depth -= 1

    def handle_endtag(self, tag: str):
        tl = (tag or "").lower()
        if tl in ("script", "style", "head") and self._skip_text_depth > 0:
            self._skip_text_depth -= 1

    def handle_data(self, data: str):
        if self._skip_text_depth == 0 and data:
            self.text_parts.append(data)


def _check_single_url_reachability(url: str) -> tuple[str, bool, str]:
    headers = {"User-Agent": "PolyPress-Deliverability-Linter/1.0"}
    try:
        res = safe_http_request(
            requests.head,
            url,
            headers=headers,
            timeout=4.0,
            allow_redirects=True,
            max_redirects=5,
            stream=True,
        )
        if res.status_code in (405, 501):
            res.close()
            res = safe_http_request(
                requests.get,
                url,
                headers=headers,
                timeout=4.0,
                allow_redirects=True,
                max_redirects=5,
                stream=True,
            )
        status_code = res.status_code
        res.close()
        if status_code >= 400:
            return url, False, f"HTTP {status_code}"
        return url, True, f"HTTP {status_code}"
    except ValueError as ssrf_exc:
        return url, False, str(ssrf_exc)[:120]
    except Exception as exc:
        return url, False, str(exc)[:120]


def lint_campaign_content(
    campaign: Campaign,
    tenant: Optional[Tenant],
    global_settings: Optional[GlobalSettings],
    db: Session,
    override_payload: Optional[dict] = None,
    check_links: bool = False,
) -> dict:
    """
    Run pre-flight deliverability checks across all active variants of a campaign:
    Gmail 102 KB clip size, unsubscribe presence, link syntax & optional live reachability,
    subject line heuristics, preheader, unsafe HTML tags, image alt/text balance,
    template syntax/merge-tags, and transport/DKIM/HTTPS readiness.
    """
    from routes.campaign_routes import render_email_template

    ov = override_payload if isinstance(override_payload, dict) else {}

    def _opt_str(key: str, default_val: Optional[str]) -> str:
        val = ov.get(key, default_val)
        return val if isinstance(val, str) else (str(val) if val is not None else "")

    subject_main = _opt_str("subject", campaign.subject)
    preheader_main = _opt_str("preheader", campaign.preheader)
    is_custom_main = bool(ov.get("is_custom_html", campaign.is_custom_html))
    body_html_main = _opt_str("body_html", campaign.body_html)
    custom_html_main = _opt_str("custom_html", campaign.custom_html)
    ab_enabled = bool(ov.get("ab_testing_enabled", campaign.ab_testing_enabled))
    raw_variants = ov.get("ab_variants", campaign.ab_variants)

    variants_to_check: list[dict] = [{
        "id": "A",
        "subject": subject_main,
        "preheader": preheader_main,
        "raw_html": (custom_html_main if (is_custom_main and custom_html_main) else (body_html_main or custom_html_main)),
    }]
    if ab_enabled and isinstance(raw_variants, list):
        for v in raw_variants:
            if not isinstance(v, dict):
                continue
            vid = str(v.get("id") or "B")
            v_subj = v.get("subject") if isinstance(v.get("subject"), str) and v.get("subject") else subject_main
            v_pre = v.get("preheader") if isinstance(v.get("preheader"), str) else preheader_main
            v_body = v.get("body_html") if isinstance(v.get("body_html"), str) else ""
            v_custom = v.get("custom_html") if isinstance(v.get("custom_html"), str) else ""
            v_html = (v_custom if v.get("is_custom_html") else v_body) or v_body or v_custom or ""
            entry = {
                "id": vid,
                "subject": v_subj,
                "preheader": v_pre,
                "raw_html": v_html,
            }
            if vid == "A":
                variants_to_check[0] = entry
            else:
                variants_to_check.append(entry)

    # Allowed merge fields from target lists (safely parse override list_ids)
    raw_list_ids = ov.get("list_ids")
    if isinstance(raw_list_ids, list):
        list_ids = []
        for lid in raw_list_ids:
            try:
                list_ids.append(int(lid))
            except (TypeError, ValueError):
                continue
    else:
        list_ids = campaign.list_ids or ([campaign.list_id] if campaign.list_id else [])
    allowed_fields = set(_BUILTIN_MERGE_TAGS)
    if list_ids:
        target_lists = db.query(SubscriberList).filter(
            SubscriberList.id.in_(list_ids),
            SubscriberList.tenant_id == campaign.tenant_id,
        ).all()
        for sl in target_lists:
            for cf in (sl.custom_fields or []):
                if isinstance(cf, dict) and cf.get("key"):
                    allowed_fields.add(str(cf["key"]).strip())

    tracking_domain = (global_settings.public_url or "").strip().rstrip("/") if (global_settings and global_settings.public_url) else "https://example.invalid"
    mock_sub = Subscriber(id=0, email="preview@example.com", name="Preview User", custom_data={}, tags=[])

    checks: list[dict] = []
    max_bytes = 0
    all_http_urls: list[str] = []
    seen_http: set[str] = set()

    # Check 1-8 across variants
    size_issues: list[tuple[str, str, int]] = []
    missing_unsub_variants: list[str] = []
    bad_links: list[str] = []
    placeholder_links: list[str] = []
    insecure_img_srcs: list[str] = []
    subject_issues: list[tuple[str, str]] = []
    missing_preheader_variants: list[str] = []
    unsafe_tag_hits: list[str] = []
    missing_alt_count = 0
    low_text_variants: list[str] = []
    syntax_errors: list[str] = []
    unknown_merge_tags: set[str] = set()

    for var in variants_to_check:
        vid = var["id"]
        raw_html = var["raw_html"] or ""
        subj = (var["subject"] or "").strip()
        pre = (var["preheader"] or "").strip()

        # Subject checks
        if not subj or subj == "No Subject":
            subject_issues.append(("error", f"Variant {vid}: Subject line is empty or 'No Subject'."))
        else:
            if len(subj) > 78:
                subject_issues.append(("warning", f"Variant {vid}: Subject exceeds 78 characters ({len(subj)} chars) and may truncate in inboxes."))
            alpha_chars = [c for c in subj if c.isalpha()]
            if len(alpha_chars) >= 8 and all(c.isupper() for c in alpha_chars):
                subject_issues.append(("warning", f"Variant {vid}: All-caps subject line can trigger spam filters."))
            if "!!!" in subj:
                subject_issues.append(("warning", f"Variant {vid}: Excessive exclamation marks ('!!!') in subject."))

        if not pre:
            missing_preheader_variants.append(vid)

        # Template syntax & merge tags (before rendering strips them)
        if_count = len(re.findall(r"\{%\s*if\b", raw_html, flags=re.IGNORECASE))
        endif_count = len(re.findall(r"\{%\s*endif\s*%\}", raw_html, flags=re.IGNORECASE))
        if if_count != endif_count:
            syntax_errors.append(f"Variant {vid}: Unbalanced conditional tags ({if_count} 'if' vs {endif_count} 'endif').")
        # Detect unclosed '{{' (strip <style>/<script> first so CSS `}}` does not trigger false positives)
        syntax_source = re.sub(r"<(style|script)\b[^>]*>.*?</\1>", "", raw_html, flags=re.IGNORECASE | re.DOTALL)
        stripped_valid_tags = re.sub(r"\{\{[a-zA-Z0-9_-]+\}\}", "", syntax_source)
        if "{{" in stripped_valid_tags or "}}" in stripped_valid_tags:
            syntax_errors.append(f"Variant {vid}: Malformed or unclosed '{{{{...}}}}' merge tag delimiter.")
        for m in re.finditer(r"\{\{([a-zA-Z0-9_-]+)\}\}", raw_html):
            tag_name = m.group(1)
            if tag_name not in allowed_fields:
                unknown_merge_tags.add(tag_name)

        # Unsubscribe check
        if "{{unsubscribe_url}}" not in raw_html and "/api/embed/unsubscribe/" not in raw_html:
            missing_unsub_variants.append(vid)

        # Render full HTML to inspect exact payload size and final links
        rendered_html = render_email_template(
            body_html=raw_html,
            subscriber=mock_sub,
            tracking_domain=tracking_domain,
            campaign_id=campaign.id or 0,
            subscriber_id=0,
            preheader=pre,
        )
        byte_len = len(rendered_html.encode("utf-8"))
        if byte_len > max_bytes:
            max_bytes = byte_len
        if byte_len > GMAIL_CLIP_LIMIT_BYTES:
            size_issues.append(("error", vid, byte_len))
        elif byte_len >= GMAIL_CLIP_WARN_BYTES:
            size_issues.append(("warning", vid, byte_len))

        inspector = _ContentInspector()
        inspector.feed(raw_html)
        inspector.close()

        for utag in inspector.unsafe_tags:
            unsafe_tag_hits.append(f"Variant {vid}: <{utag}>")

        for href in inspector.links:
            low = href.lower()
            if not href or href == "#":
                placeholder_links.append(f"Variant {vid}: empty/placeholder link '{href or '(empty)'}'")
                continue
            if href.startswith("#") and len(href) > 1:
                continue
            if "{{unsubscribe_url}}" in href:
                continue
            if low.startswith(("mailto:", "tel:")):
                continue
            if low.startswith(("javascript:", "vbscript:", "file:", "data:")):
                bad_links.append(f"Variant {vid}: unsafe link scheme '{href[:60]}'")
                continue
            parsed = urllib.parse.urlparse(href)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                bad_links.append(f"Variant {vid}: malformed link URL '{href[:60]}'")
                continue
            host_l = (parsed.hostname or "").lower()
            if host_l in _PLACEHOLDER_HOSTS:
                placeholder_links.append(f"Variant {vid}: placeholder domain in '{href[:60]}'")
            if href not in seen_http:
                seen_http.add(href)
                all_http_urls.append(href)

        visible_imgs = []
        for img in inspector.images:
            src = img["src"]
            if "/api/track/open/" in src or (img["width"] == "1" and img["height"] == "1"):
                continue
            visible_imgs.append(img)
            if src.lower().startswith("http://"):
                insecure_img_srcs.append(f"Variant {vid}: {src[:60]}")
            if img["alt"] is None or not str(img["alt"]).strip():
                missing_alt_count += 1

        word_count = len(re.findall(r"\b\w+\b", " ".join(inspector.text_parts)))
        if visible_imgs and word_count < 20:
            low_text_variants.append(f"Variant {vid} ({word_count} words, {len(visible_imgs)} image(s))")

    # 1. Gmail 102 KB Clip Check
    size_kb = round(max_bytes / 1024.0, 2)
    if any(sev == "error" for sev, _, _ in size_issues):
        checks.append({
            "id": "gmail_clip_size",
            "title": "Gmail 102 KB Clip Limit",
            "severity": "error",
            "message": f"Rendered HTML is {size_kb} KB ({max_bytes:,} bytes), exceeding Gmail's 102 KB clip threshold; message body and unsubscribe footer risk truncation.",
        })
    elif size_issues:
        checks.append({
            "id": "gmail_clip_size",
            "title": "Gmail 102 KB Clip Limit",
            "severity": "warning",
            "message": f"Rendered HTML is {size_kb} KB ({max_bytes:,} bytes), approaching Gmail's 102 KB clip limit.",
        })
    else:
        checks.append({
            "id": "gmail_clip_size",
            "title": "Gmail 102 KB Clip Limit",
            "severity": "pass",
            "message": f"Rendered HTML size is {size_kb} KB ({max_bytes:,} bytes), well under the 102 KB clip limit.",
        })

    # 2. Unsubscribe Link Check
    if missing_unsub_variants:
        checks.append({
            "id": "unsubscribe_link",
            "title": "Unsubscribe Link",
            "severity": "error",
            "message": f"Missing {{{{unsubscribe_url}}}} or unsubscribe link in variant(s): {', '.join(missing_unsub_variants)}.",
        })
    else:
        checks.append({
            "id": "unsubscribe_link",
            "title": "Unsubscribe Link",
            "severity": "pass",
            "message": "Unsubscribe link is present in all variants.",
        })

    # 3. Link Integrity & Optional Live Check
    broken_live_links: list[str] = []
    if check_links and all_http_urls:
        targets = all_http_urls[:25]
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_check_single_url_reachability, u) for u in targets]
            for fut in as_completed(futs):
                url_checked, ok, detail = fut.result()
                if not ok:
                    broken_live_links.append(f"{url_checked} ({detail})")

    if bad_links or broken_live_links:
        msgs = bad_links + [f"Unreachable link: {b}" for b in broken_live_links]
        checks.append({
            "id": "link_integrity",
            "title": "Links & URL Integrity",
            "severity": "error",
            "message": "; ".join(msgs[:5]),
        })
    elif placeholder_links or insecure_img_srcs:
        msgs = placeholder_links + [f"Insecure HTTP image: {i}" for i in insecure_img_srcs]
        checks.append({
            "id": "link_integrity",
            "title": "Links & URL Integrity",
            "severity": "warning",
            "message": "; ".join(msgs[:5]),
        })
    else:
        suffix = f" ({min(len(all_http_urls), 25)} live link(s) verified)" if (check_links and all_http_urls) else ""
        checks.append({
            "id": "link_integrity",
            "title": "Links & URL Integrity",
            "severity": "pass",
            "message": f"All links and image sources are valid.{suffix}",
        })

    # 4. Subject Line
    if any(sev == "error" for sev, _ in subject_issues):
        checks.append({
            "id": "subject_line",
            "title": "Subject Line",
            "severity": "error",
            "message": "; ".join(m for _, m in subject_issues),
        })
    elif subject_issues:
        checks.append({
            "id": "subject_line",
            "title": "Subject Line",
            "severity": "warning",
            "message": "; ".join(m for _, m in subject_issues),
        })
    else:
        checks.append({
            "id": "subject_line",
            "title": "Subject Line",
            "severity": "pass",
            "message": "Subject line length and formatting look healthy.",
        })

    # 5. Preheader
    if missing_preheader_variants:
        checks.append({
            "id": "preheader",
            "title": "Preheader Text",
            "severity": "info",
            "message": f"Preheader is empty for variant(s): {', '.join(missing_preheader_variants)}. Adding preheader text improves inbox preview engagement.",
        })
    else:
        checks.append({
            "id": "preheader",
            "title": "Preheader Text",
            "severity": "pass",
            "message": "Preheader text is configured.",
        })

    # 6. Unsafe HTML Tags
    if unsafe_tag_hits:
        checks.append({
            "id": "unsafe_html_tags",
            "title": "Email-Safe HTML Tags",
            "severity": "error",
            "message": f"Email clients strip/penalize active HTML tags: {', '.join(unsafe_tag_hits[:5])}.",
        })
    else:
        checks.append({
            "id": "unsafe_html_tags",
            "title": "Email-Safe HTML Tags",
            "severity": "pass",
            "message": "No blocked <script>, <iframe>, <form>, or embed tags detected.",
        })

    # 7. Image Alt Text & Image-to-Text Balance
    if low_text_variants or missing_alt_count > 0:
        parts = []
        if missing_alt_count > 0:
            parts.append(f"{missing_alt_count} image(s) missing descriptive alt text")
        if low_text_variants:
            parts.append(f"Low text-to-image ratio in {', '.join(low_text_variants)}")
        checks.append({
            "id": "image_alt_and_ratio",
            "title": "Images & Text Balance",
            "severity": "warning",
            "message": "; ".join(parts) + ".",
        })
    else:
        checks.append({
            "id": "image_alt_and_ratio",
            "title": "Images & Text Balance",
            "severity": "pass",
            "message": "Images include alt text and healthy text balance.",
        })

    # 8. Template Syntax & Merge Tags
    if syntax_errors:
        checks.append({
            "id": "template_syntax",
            "title": "Template Syntax & Merge Tags",
            "severity": "error",
            "message": "; ".join(syntax_errors),
        })
    elif unknown_merge_tags:
        checks.append({
            "id": "template_syntax",
            "title": "Template Syntax & Merge Tags",
            "severity": "warning",
            "message": f"Merge tag(s) not found in target list schema: {', '.join(sorted(unknown_merge_tags))}.",
        })
    else:
        checks.append({
            "id": "template_syntax",
            "title": "Template Syntax & Merge Tags",
            "severity": "pass",
            "message": "All template conditionals and merge tags are valid.",
        })

    # 9. Transport & Authentication Readiness
    has_direct = bool(tenant and tenant.direct_send)
    has_smtp = bool((tenant and tenant.smtp_host) or (global_settings and global_settings.smtp_host))
    pub_url = (global_settings.public_url or "").strip() if global_settings else ""
    if not has_direct and not has_smtp:
        checks.append({
            "id": "transport_readiness",
            "title": "Outbound Transport & Domain Auth",
            "severity": "error",
            "message": "No outbound SMTP relay or Direct Send MTA is configured for this tenant.",
        })
    else:
        warn_msgs = []
        if has_direct and (not tenant.dkim_domain or not tenant.dkim_private_key):
            warn_msgs.append("Direct Send is enabled without a DKIM domain/private key")
        if not pub_url:
            warn_msgs.append("Global Public URL is not set (tracking & unsubscribe links may use fallback)")
        elif not pub_url.lower().startswith("https://"):
            warn_msgs.append("Global Public URL is not HTTPS")
        if warn_msgs:
            checks.append({
                "id": "transport_readiness",
                "title": "Outbound Transport & Domain Auth",
                "severity": "warning",
                "message": "; ".join(warn_msgs) + ".",
            })
        else:
            checks.append({
                "id": "transport_readiness",
                "title": "Outbound Transport & Domain Auth",
                "severity": "pass",
                "message": "Outbound mail transport and HTTPS public URL are configured.",
            })

    summary = {"errors": 0, "warnings": 0, "info": 0, "passed": 0}
    score = 100
    for c in checks:
        sev = c["severity"]
        if sev == "error":
            summary["errors"] += 1
            score -= 25
        elif sev == "warning":
            summary["warnings"] += 1
            score -= 8
        elif sev == "info":
            summary["info"] += 1
            score -= 2
        else:
            summary["passed"] += 1
    score = max(0, min(100, score))
    status = "fail" if summary["errors"] > 0 else ("warn" if summary["warnings"] > 0 else "pass")

    return {
        "score": score,
        "status": status,
        "html_size_bytes": max_bytes,
        "html_size_kb": size_kb,
        "gmail_clip_limit_kb": 102,
        "summary": summary,
        "checks": checks,
    }
