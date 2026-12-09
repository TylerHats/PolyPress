from contextlib import contextmanager
import html as html_lib
import ipaddress
import os
import re
import socket
import stat
import threading
import time
import urllib.parse
import zipfile
from collections import defaultdict, deque
from html.parser import HTMLParser
from pathlib import PurePosixPath
from typing import Optional

import urllib3.util.connection

_ZERO_NET_V4 = ipaddress.IPv4Network("0.0.0.0/8")
_ALIBABA_IMDS_IP = ipaddress.ip_address("100.100.100.200")

_PINNED_DNS_TLS = threading.local()
_ORIG_URLLIB3_CREATE_CONNECTION = urllib3.util.connection.create_connection


def _pinned_urllib3_create_connection(address, *args, **kwargs):
    pins = getattr(_PINNED_DNS_TLS, "pins", None)
    host, port = address
    if pins:
        clean = str(host or "").strip("[]").lower()
        pinned_ips = pins.get(clean)
        if pinned_ips:
            last_err = None
            for ip_str in pinned_ips:
                try:
                    return _ORIG_URLLIB3_CREATE_CONNECTION((ip_str, port), *args, **kwargs)
                except OSError as exc:
                    last_err = exc
            if last_err is not None:
                raise last_err
    return _ORIG_URLLIB3_CREATE_CONNECTION(address, *args, **kwargs)


if urllib3.util.connection.create_connection is not _pinned_urllib3_create_connection:
    urllib3.util.connection.create_connection = _pinned_urllib3_create_connection


@contextmanager
def pinned_outbound_dns(host: str, safe_ips: list[str]):
    """Pin outbound urllib3 TCP connections on the current thread to pre-validated IPs (prevents DNS rebinding)."""
    if not host or not safe_ips:
        yield
        return
    clean = host.strip().strip("[]").lower()
    prev = getattr(_PINNED_DNS_TLS, "pins", None)
    new_pins = dict(prev or {})
    new_pins[clean] = list(safe_ips)
    _PINNED_DNS_TLS.pins = new_pins
    try:
        yield
    finally:
        _PINNED_DNS_TLS.pins = prev


def _resolve_host_ips(hostname: str) -> list:
    clean_host = hostname.split("%", 1)[0].strip("[]")
    try:
        return [ipaddress.ip_address(clean_host)]
    except ValueError:
        pass

    infos = socket.getaddrinfo(clean_host, None, type=socket.SOCK_STREAM)
    ips = []
    seen = set()
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            addr = sockaddr[0].split("%", 1)[0]
            ip_obj = ipaddress.ip_address(addr)
            if ip_obj not in seen:
                seen.add(ip_obj)
                ips.append(ip_obj)
    return ips


def _check_ip_safety(
    ip_obj,
    allow_private: bool,
    allow_loopback: bool,
    loopback_hint: str = "",
) -> tuple[bool, str]:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        elif ip_obj.sixtofour is not None:
            ok6to4, reason6to4 = _check_ip_safety(
                ip_obj.sixtofour,
                allow_private=allow_private,
                allow_loopback=allow_loopback,
                loopback_hint=loopback_hint,
            )
            if not ok6to4:
                return False, f"Blocked 6to4 embedded address ({reason6to4})"

    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _ZERO_NET_V4:
        return False, f"Blocked unspecified/zero-network address: {ip_obj}"
    if ip_obj == _ALIBABA_IMDS_IP:
        return False, f"Blocked metadata service address: {ip_obj}"
    if ip_obj.is_link_local:
        return False, f"Blocked link-local address: {ip_obj}"
    if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved:
        return False, f"Blocked reserved or multicast address: {ip_obj}"
    if ip_obj.is_loopback and not allow_loopback:
        hint = f" ({loopback_hint})" if loopback_hint else ""
        return False, f"Blocked loopback address: {ip_obj}{hint}"
    if not allow_private:
        if ip_obj.is_private:
            return False, f"Blocked private network address: {ip_obj} (set POLYPRESS_ALLOW_PRIVATE_WEBHOOKS=true to allow private LAN URLs)"
        if not ip_obj.is_global:
            return False, f"Blocked non-global network address (CGNAT/special-use): {ip_obj}"
    return True, ""


def resolve_safe_url_ips(url: str, allow_private: bool = False) -> tuple[bool, str, list[str]]:
    """
    Validate an HTTP(S) URL against SSRF targets and return (is_safe, reason, resolved_ip_strings).
    """
    if not url or not isinstance(url, str):
        return False, "URL is required", []

    trimmed = url.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in trimmed):
        return False, "URL contains whitespace or control characters", []

    parsed = urllib.parse.urlparse(trimmed)
    if parsed.scheme.lower() not in ("http", "https"):
        return False, "Only http and https URLs are supported", []

    hostname = parsed.hostname
    if not hostname:
        return False, "URL is missing a valid hostname", []

    env_allow_private = os.getenv("POLYPRESS_ALLOW_PRIVATE_WEBHOOKS", "").lower() == "true"
    effective_allow_private = allow_private or env_allow_private

    try:
        ips = _resolve_host_ips(hostname)
    except Exception:
        return False, f"Could not resolve hostname: {hostname}", []

    if not ips:
        return False, f"Could not resolve hostname: {hostname}", []

    safe_ips: list[str] = []
    for ip_obj in ips:
        ok, reason = _check_ip_safety(
            ip_obj,
            allow_private=effective_allow_private,
            allow_loopback=effective_allow_private,
            loopback_hint="set POLYPRESS_ALLOW_PRIVATE_WEBHOOKS=true to allow private LAN/loopback URLs",
        )
        if not ok:
            return False, reason, []
        safe_ips.append(str(ip_obj))

    return True, "", safe_ips


def is_safe_outbound_url(url: str, allow_private: bool = False) -> tuple[bool, str]:
    """
    Validate outbound HTTP(S) webhook/backup/OIDC URLs against SSRF targets.
    Always blocks link-local (169.254.0.0/16), 0.0.0.0/8, CGNAT/non-global (unless private allowed),
    multicast, reserved, and unspecified IPs.
    """
    ok, reason, _ = resolve_safe_url_ips(url, allow_private=allow_private)
    return ok, reason


def is_safe_mail_host(host: str) -> tuple[bool, str]:
    """
    Validate SMTP/IMAP hostnames against metadata/loopback SSRF while permitting
    standard private/LAN mail relays.
    """
    if not host or not isinstance(host, str):
        return False, "Mail server host is required"

    cleaned = host.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return False, "Invalid mail server hostname"
    if cleaned.startswith("-"):
        return False, "Invalid mail server hostname"

    allow_local = os.getenv("POLYPRESS_ALLOW_LOCAL_MAIL", "").lower() == "true"

    try:
        ips = _resolve_host_ips(cleaned)
    except Exception:
        return False, f"Could not resolve mail host: {cleaned}"

    if not ips:
        return False, f"Could not resolve mail host: {cleaned}"

    for ip_obj in ips:
        ok, reason = _check_ip_safety(
            ip_obj,
            allow_private=True,
            allow_loopback=allow_local,
            loopback_hint="set POLYPRESS_ALLOW_LOCAL_MAIL=true to allow local mail relays",
        )
        if not ok:
            return False, reason

    return True, ""


def resolve_safe_mx_ips(host: str) -> tuple[bool, str, list[str]]:
    """
    Resolve an MX/direct-MTA target host and verify EVERY resolved IP is globally routable.
    Blocks loopback, RFC1918 private, link-local/IMDS (169.254.0.0/16), CGNAT, multicast,
    unspecified, and reserved addresses unless POLYPRESS_ALLOW_PRIVATE_MX=true.
    Returns (is_safe, reason, list_of_ip_strings).
    """
    if not host or not isinstance(host, str):
        return False, "MX host is required", []

    cleaned = host.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 32 for ch in cleaned) or cleaned.startswith("-"):
        return False, "Invalid MX hostname", []

    allow_private_mx = os.getenv("POLYPRESS_ALLOW_PRIVATE_MX", "").lower() == "true"

    try:
        ips = _resolve_host_ips(cleaned)
    except Exception:
        return False, f"Could not resolve MX host: {cleaned}", []

    if not ips:
        return False, f"Could not resolve MX host: {cleaned}", []

    safe_ips: list[str] = []
    for ip_obj in ips:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped

        if not allow_private_mx:
            ok, reason = _check_ip_safety(
                ip_obj,
                allow_private=False,
                allow_loopback=False,
                loopback_hint="private/loopback MX targets are blocked",
            )
            if not ok:
                return False, reason, []
            if not ip_obj.is_global:
                return False, f"Blocked non-global MX address: {ip_obj}", []

        safe_ips.append(str(ip_obj))

    return True, "", safe_ips


def safe_http_request(
    requester,
    url: str,
    headers: Optional[dict] = None,
    data=None,
    files=None,
    timeout: float = 10.0,
    allow_redirects: bool = False,
    max_redirects: int = 5,
    stream: bool = True,
    allow_private: bool = False,
):
    """
    Execute an SSRF-safe HTTP request with optional manual redirect validation and thread-local IP pinning.
    """
    current_url = url
    visited_hops = 0
    while True:
        is_safe, reason, safe_ips = resolve_safe_url_ips(current_url, allow_private=allow_private)
        if not is_safe:
            raise ValueError(f"Blocked unsafe URL ({reason})")

        parsed = urllib.parse.urlparse(current_url.strip())
        host = parsed.hostname or ""
        req_kwargs = {
            "headers": headers,
            "timeout": timeout,
            "allow_redirects": False,
        }
        if data is not None:
            req_kwargs["data"] = data
        if files is not None:
            req_kwargs["files"] = files
        if stream:
            req_kwargs["stream"] = True

        with pinned_outbound_dns(host, safe_ips):
            res = requester(current_url, **req_kwargs)

        status_code = getattr(res, "status_code", None)
        if allow_redirects and status_code in (301, 302, 303, 307, 308):
            location = (getattr(res, "headers", None) or {}).get("Location") or (getattr(res, "headers", None) or {}).get("location")
            if callable(getattr(res, "close", None)):
                res.close()
            if not location:
                return res
            visited_hops += 1
            if visited_hops > max_redirects:
                raise ValueError(f"Too many redirects (> {max_redirects})")
            current_url = urllib.parse.urljoin(current_url, str(location).strip())
            continue
        return res


CUSTOM_PAGE_CSP_HEADER = (
    "sandbox; default-src 'none'; img-src https: http: data:; "
    "style-src 'unsafe-inline'; font-src https: data:; "
    "script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';"
)

PREVIEW_PAGE_CSP_HEADER = (
    "sandbox; default-src 'none'; img-src https: http: data:; "
    "style-src 'unsafe-inline' https: http:; font-src https: http: data:; "
    "script-src 'none'; object-src 'none'; base-uri 'none';"
)

_ALLOWED_CUSTOM_TAGS = {
    "html", "head", "title", "body", "style", "div", "span", "p", "br", "hr",
    "h1", "h2", "h3", "h4", "h5", "h6", "strong", "b", "em", "i", "u", "s",
    "small", "sub", "sup", "ul", "ol", "li", "a", "img", "table", "thead",
    "tbody", "tr", "td", "th", "blockquote", "pre", "code", "center",
    "section", "main", "header", "footer", "article", "meta",
}
_VOID_TAGS = {"br", "hr", "img", "meta"}
_DROP_WITH_CONTENT_TAGS = {
    "script", "iframe", "object", "embed", "applet", "svg", "math",
    "noscript", "template", "form", "textarea", "select", "button", "option", "input",
}
_GLOBAL_SAFE_ATTRS = {
    "class", "id", "title", "dir", "lang", "align", "valign", "width",
    "height", "cellpadding", "cellspacing", "border", "bgcolor", "colspan", "rowspan",
}
_SAFE_IMG_DATA_RE = re.compile(r"^data:image/(?:png|jpe?g|gif|webp);base64,[a-zA-Z0-9+/=\s]+$", re.IGNORECASE)


def _sanitize_css_text(css: str) -> str:
    if not css:
        return ""
    cleaned = css
    while re.search(r"<\s*/?\s*style\b", cleaned, flags=re.IGNORECASE):
        cleaned = re.sub(r"<\s*/?\s*style\b[^>]*>", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"@import\b[^;]*;?", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"expression\s*\([^)]*\)", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"(?:javascript|vbscript)\s*:", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"(?:behavior|-moz-binding)\s*:[^;]*;?", "", cleaned, flags=re.IGNORECASE)

    def _safe_url_fn(m):
        inner = m.group(1).strip().strip("\"'")
        if inner.lower().startswith("https://") and not re.search(r"[\s'\"()<>\\]", inner):
            return f"url('{inner}')"
        return "none"

    cleaned = re.sub(r"url\s*\(([^)]*)\)", _safe_url_fn, cleaned, flags=re.IGNORECASE)
    return cleaned


def _sanitize_inline_style(style_val: str) -> str:
    cleaned = _sanitize_css_text(style_val or "")
    return cleaned.replace("<", "").replace(">", "").strip()


def _is_safe_custom_href(val: str) -> bool:
    v = (val or "").strip()
    if not v:
        return False
    low = v.lower()
    if low.startswith(("http://", "https://", "mailto:", "tel:", "#")):
        return True
    if v.startswith("/") and not v.startswith("//"):
        return True
    return False


def _is_safe_custom_img_src(val: str) -> bool:
    v = (val or "").strip()
    if not v:
        return False
    low = v.lower()
    if low.startswith(("http://", "https://", "/branding/")):
        return True
    return bool(_SAFE_IMG_DATA_RE.match(v))


class _CustomHtmlSanitizer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.parts: list[str] = []
        self._drop_stack: list[str] = []
        self._in_style = False
        self._style_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]):
        t = (tag or "").lower()
        if t in _DROP_WITH_CONTENT_TAGS:
            self._drop_stack.append(t)
            return
        if self._drop_stack or t not in _ALLOWED_CUSTOM_TAGS:
            return
        if t == "meta":
            attr_map = {(k or "").lower(): (v or "") for k, v in attrs}
            if "charset" in attr_map:
                self.parts.append(f'<meta charset="{html_lib.escape(attr_map["charset"], quote=True)}">')
            elif attr_map.get("name", "").lower() == "viewport":
                self.parts.append(f'<meta name="viewport" content="{html_lib.escape(attr_map.get("content", ""), quote=True)}">')
            return
        if t == "style":
            self._in_style = True
            self._style_buf = []
            self.parts.append("<style>")
            return

        safe_attrs: list[str] = []
        for k, v in attrs:
            if not k:
                continue
            kl = k.lower()
            if kl.startswith("on") or kl in ("srcdoc", "formaction", "xlink:href"):
                continue
            val = "" if v is None else str(v)
            if kl == "style":
                s_clean = _sanitize_inline_style(val)
                if s_clean:
                    safe_attrs.append(f'style="{html_lib.escape(s_clean, quote=True)}"')
            elif kl in _GLOBAL_SAFE_ATTRS:
                safe_attrs.append(f'{kl}="{html_lib.escape(val, quote=True)}"')
            elif t == "a" and kl == "href" and _is_safe_custom_href(val):
                safe_attrs.append(f'href="{html_lib.escape(val.strip(), quote=True)}"')
            elif t == "a" and kl == "target" and val in ("_blank", "_self"):
                safe_attrs.append(f'target="{val}"')
                safe_attrs.append('rel="noopener noreferrer"')
            elif t == "img" and kl == "src" and _is_safe_custom_img_src(val):
                safe_attrs.append(f'src="{html_lib.escape(val.strip(), quote=True)}"')
            elif t == "img" and kl == "alt":
                safe_attrs.append(f'alt="{html_lib.escape(val, quote=True)}"')

        attr_str = (" " + " ".join(safe_attrs)) if safe_attrs else ""
        self.parts.append(f"<{t}{attr_str}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]):
        t = (tag or "").lower()
        if t in _DROP_WITH_CONTENT_TAGS:
            return
        if self._drop_stack or t not in _ALLOWED_CUSTOM_TAGS:
            return
        self.handle_starttag(tag, attrs)
        if not self._drop_stack and t not in _VOID_TAGS and t != "style":
            self.parts.append(f"</{t}>")

    def handle_endtag(self, tag: str):
        t = (tag or "").lower()
        if self._drop_stack:
            if t in _DROP_WITH_CONTENT_TAGS:
                for i in range(len(self._drop_stack) - 1, -1, -1):
                    if self._drop_stack[i] == t:
                        del self._drop_stack[i:]
                        break
            return
        if t == "style" and self._in_style:
            self.parts.append(_sanitize_css_text("".join(self._style_buf)))
            self._style_buf = []
            self._in_style = False
            self.parts.append("</style>")
            return
        if t in _ALLOWED_CUSTOM_TAGS and t not in _VOID_TAGS:
            self.parts.append(f"</{t}>")

    def handle_data(self, data: str):
        if self._drop_stack:
            return
        if self._in_style:
            self._style_buf.append(data)
        else:
            self.parts.append(html_lib.escape(data, quote=False))

    def handle_entityref(self, name: str):
        if not self._drop_stack and not self._in_style:
            self.parts.append(f"&{name};")

    def handle_charref(self, name: str):
        if not self._drop_stack and not self._in_style:
            self.parts.append(f"&#{name};")


def sanitize_custom_page_html(raw_html: str) -> str:
    """Sanitize tenant-supplied confirmation/unsubscribe HTML pages against stored XSS."""
    if not raw_html or not isinstance(raw_html, str):
        return ""
    parser = _CustomHtmlSanitizer()
    parser.feed(raw_html)
    parser.close()
    if parser._in_style:
        parser.parts.append(_sanitize_css_text("".join(parser._style_buf)))
        parser.parts.append("</style>")
    return "".join(parser.parts)


def is_path_within(child_path: str, parent_dir: str) -> bool:
    """Safely verify that child_path resolves inside parent_dir."""
    try:
        real_parent = os.path.realpath(parent_dir)
        real_child = os.path.realpath(child_path)
        return os.path.commonpath([real_child, real_parent]) == real_parent
    except Exception:
        return False


def safe_extract_zip(
    zip_path: str,
    dest_dir: str,
    max_files: int = 500,
    max_total_bytes: int = 2 * 1024 * 1024 * 1024,
) -> None:
    """
    Safely extract a ZIP archive into dest_dir, preventing Zip Slip path traversal,
    symlink extraction, and decompression zip-bombs.
    """
    real_dest = os.path.realpath(dest_dir)
    os.makedirs(real_dest, exist_ok=True)

    with zipfile.ZipFile(zip_path, "r") as zipf:
        infos = zipf.infolist()
        if len(infos) > max_files:
            raise ValueError(f"Archive contains too many entries ({len(infos)} > {max_files})")

        total_bytes = 0
        for info in infos:
            raw_name = info.filename
            if not raw_name:
                continue

            # Reject symlinks
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"Symlink entries are not allowed in backup archive: {raw_name}")

            # Normalize separators and reject absolute paths, drive letters, or parent traversal
            normalized = raw_name.replace("\\", "/")
            if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
                raise ValueError(f"Absolute path entry is not allowed in backup archive: {raw_name}")

            parts = [p for p in PurePosixPath(normalized).parts if p not in ("", ".")]
            if not parts:
                if info.is_dir():
                    continue
                raise ValueError(f"Invalid archive entry path: {raw_name}")
            if ".." in parts:
                raise ValueError(f"Path traversal entry is not allowed in backup archive: {raw_name}")

            target_path = os.path.realpath(os.path.join(real_dest, *parts))
            if not is_path_within(target_path, real_dest) or target_path == real_dest:
                raise ValueError(f"Archive entry escapes destination directory: {raw_name}")

            if info.is_dir():
                os.makedirs(target_path, exist_ok=True)
                continue

            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            with zipf.open(info, "r") as src, open(target_path, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > max_total_bytes:
                        raise ValueError("Backup archive exceeds maximum uncompressed size limit")
                    dst.write(chunk)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding window rate limiter with bounded memory pruning."""

    def __init__(self):
        self._lock = threading.Lock()
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._last_prune = time.monotonic()

    def check_and_record(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        expires_at = now + max(1, int(window_seconds))
        with self._lock:
            q = self._events[key]
            while q and q[0] <= now:
                q.popleft()
            if len(q) >= max_requests:
                return False
            q.append(expires_at)

            if now - self._last_prune > 300:
                self._last_prune = now
                for k in list(self._events.keys()):
                    dq = self._events[k]
                    while dq and dq[0] <= now:
                        dq.popleft()
                    if not dq:
                        del self._events[k]

            return True


login_rate_limiter = SlidingWindowRateLimiter()
totp_rate_limiter = SlidingWindowRateLimiter()
password_reset_rate_limiter = SlidingWindowRateLimiter()
embed_rate_limiter = SlidingWindowRateLimiter()
schema_bypass_rate_limiter = SlidingWindowRateLimiter()
backup_export_rate_limiter = SlidingWindowRateLimiter()

_totp_step_lock = threading.Lock()
_last_totp_steps: dict[int, int] = {}


def check_and_record_totp_step(user_id: int, time_step: int) -> bool:
    """Prevent TOTP replay attacks by rejecting already-consumed or older time steps."""
    with _totp_step_lock:
        last_step = _last_totp_steps.get(user_id)
        if last_step is not None and time_step <= last_step:
            return False
        _last_totp_steps[user_id] = time_step
        return True
