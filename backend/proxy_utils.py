"""Client-IP, HTTPS detection, and reverse-proxy validation helpers for PolyPress."""

from __future__ import annotations

import ipaddress
import os
from typing import Any, Optional
from urllib.parse import urlparse

from fastapi import Request

DEFAULT_TRUSTED_PROXIES = "127.0.0.1,::1"
TRUST_PRESETS: dict[str, str] = {
    "loopback": "127.0.0.1,::1",
    "uniquelocal": "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7",
    "linklocal": "169.254.0.0/16,fe80::/10",
}
_RUNTIME_TRUSTED_PROXIES: Optional[str] = None
_SPOOF_CANARY_IP = "198.51.100.77"


def set_runtime_trusted_proxies(val: Optional[str]) -> None:
    """Store DB-configured trusted proxy list used when env vars are unset."""
    global _RUNTIME_TRUSTED_PROXIES
    cleaned = (val or "").strip()
    _RUNTIME_TRUSTED_PROXIES = cleaned or None


def is_trust_env_locked() -> bool:
    return (
        os.environ.get("POLYPRESS_TRUSTED_PROXIES") is not None
        or os.environ.get("FORWARDED_ALLOW_IPS") is not None
    )


def trusted_proxies_setting() -> str:
    for env_key in ("POLYPRESS_TRUSTED_PROXIES", "FORWARDED_ALLOW_IPS"):
        raw = os.environ.get(env_key)
        if raw is not None:
            return raw.strip()
    if _RUNTIME_TRUSTED_PROXIES is not None:
        return _RUNTIME_TRUSTED_PROXIES
    return DEFAULT_TRUSTED_PROXIES


def expand_trusted_entries(trusted_csv: str) -> list[str]:
    tokens = [t.strip() for t in (trusted_csv or "").replace(" ", ",").split(",") if t.strip()]
    expanded: list[str] = []
    for tok in tokens:
        preset = TRUST_PRESETS.get(tok.lower())
        if preset:
            expanded.extend(p.strip() for p in preset.split(",") if p.strip())
        else:
            expanded.append(tok)
    return expanded


def _parse_trusted_proxies(raw: Optional[str]) -> tuple[str, str]:
    """Validate trusted proxy IPs, CIDRs, *, or presets without raising."""
    if raw is None:
        return DEFAULT_TRUSTED_PROXIES, ""
    tokens = [t.strip() for t in str(raw).replace("\n", ",").replace(" ", ",").split(",") if t.strip()]
    if not tokens:
        return DEFAULT_TRUSTED_PROXIES, ""
    normalized: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low in TRUST_PRESETS:
            normalized.append(low)
            continue
        if tok == "*":
            normalized.append("*")
            continue
        if tok.isdigit():
            return "", (
                f"Hop count '{tok}' is not permitted. Enter proxy IPs/CIDRs (e.g. 127.0.0.1,172.16.0.0/12) or preset 'uniquelocal'."
            )
        try:
            ipaddress.ip_network(tok, strict=False)
        except ValueError:
            return "", f"Invalid trusted proxy IP/CIDR or preset: '{tok}'"
        normalized.append(tok)
    return ",".join(normalized), ""


def validate_trusted_proxies(raw: Optional[str]) -> str:
    """Validate trusted proxy IPs, CIDRs, *, or presets (loopback/uniquelocal/linklocal)."""
    normalized, error = _parse_trusted_proxies(raw)
    if error:
        raise ValueError(error)
    return normalized


def is_trusted_proxy_ip(client_host: Optional[str], trusted_csv: str) -> bool:
    if not client_host:
        return False
    entries = expand_trusted_entries(trusted_csv)
    if "*" in entries:
        return True
    if client_host == "testclient":
        return ("testclient" in entries) or ("127.0.0.1" in entries)
    try:
        addr = ipaddress.ip_address(client_host)
    except ValueError:
        return client_host in entries
    for entry in entries:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            if client_host == entry:
                return True
    return False


def peer_host(request: Request) -> str:
    return request.client.host if request.client else ""


def peer_is_trusted_proxy(request: Request, trusted_override: Optional[str] = None) -> bool:
    trusted = trusted_override if trusted_override is not None else trusted_proxies_setting()
    return is_trusted_proxy_ip(peer_host(request), trusted)


def forwarded_header(request: Request, name: str, trusted_override: Optional[str] = None) -> str:
    if not peer_is_trusted_proxy(request, trusted_override=trusted_override):
        return ""
    return request.headers.get(name, "")


def client_ip(request: Request, trusted_override: Optional[str] = None) -> str:
    peer = peer_host(request)
    if not peer:
        return "unknown"
    trusted = trusted_override if trusted_override is not None else trusted_proxies_setting()
    if not is_trusted_proxy_ip(peer, trusted):
        return peer
    xff = request.headers.get("x-forwarded-for", "")
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        if not is_trusted_proxy_ip(hop, trusted):
            return hop
    return hops[0] if hops else peer


def is_https_request(request: Request, public_url: str = "") -> bool:
    if request.url.scheme == "https":
        return True
    if forwarded_header(request, "x-forwarded-proto").split(",")[0].strip().lower() == "https":
        return True
    pub = (public_url or os.environ.get("POLYPRESS_PUBLIC_URL") or "").strip()
    if pub.lower().startswith("https://"):
        peer = peer_host(request)
        req_host = (request.headers.get("host") or "").split(":")[0].lower()
        pub_host = (urlparse(pub).hostname or "").lower()
        if peer != "testclient" or (pub_host and req_host == pub_host):
            return True
    return False


def suggest_subnet_for_peer(peer_ip: str) -> str:
    if not peer_ip or peer_ip == "testclient":
        return DEFAULT_TRUSTED_PROXIES
    try:
        addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip
    if addr.is_loopback:
        return DEFAULT_TRUSTED_PROXIES
    if addr.version == 4:
        octets = peer_ip.split(".")
        if len(octets) == 4 and octets[0] == "172" and 16 <= int(octets[1]) <= 31:
            return str(ipaddress.ip_network(f"{peer_ip}/16", strict=False))
        return str(ipaddress.ip_network(f"{peer_ip}/24", strict=False))
    return str(ipaddress.ip_network(f"{peer_ip}/64", strict=False))


def inspect_proxy_request(
    request: Request,
    candidate_trust: Optional[str] = None,
    spoof_probe: bool = False,
) -> dict[str, Any]:
    peer = peer_host(request)
    active_trust = trusted_proxies_setting()
    candidate_valid = True
    candidate_error = ""
    eval_trust = active_trust
    if candidate_trust is not None and candidate_trust.strip():
        parsed_trust, parse_error = _parse_trusted_proxies(candidate_trust)
        if parse_error:
            candidate_valid = False
            candidate_error = parse_error
            eval_trust = DEFAULT_TRUSTED_PROXIES
        else:
            eval_trust = parsed_trust

    peer_private = False
    if peer and peer != "testclient":
        try:
            addr = ipaddress.ip_address(peer)
            peer_private = bool(addr.is_private or addr.is_loopback or addr.is_link_local)
        except ValueError:
            peer_private = False
    suggested = suggest_subnet_for_peer(peer)

    raw_xff = request.headers.get("x-forwarded-for", "")
    raw_xfp = request.headers.get("x-forwarded-proto", "")
    raw_xfh = request.headers.get("x-forwarded-host", "")
    raw_fwd = request.headers.get("forwarded", "")
    proxy_headers_seen = bool(raw_xff or raw_xfp or raw_xfh or raw_fwd)

    peer_trusted = candidate_valid and is_trusted_proxy_ip(peer, eval_trust)
    resolved_ip = client_ip(request, trusted_override=eval_trust) if candidate_valid else (peer or "unknown")
    trusted_xfp = forwarded_header(request, "x-forwarded-proto", trusted_override=eval_trust).split(",")[0].strip().lower() if candidate_valid else ""
    trusted_xfh = forwarded_header(request, "x-forwarded-host", trusted_override=eval_trust).split(",")[0].strip() if candidate_valid else ""
    eff_scheme = "https" if (request.url.scheme == "https" or trusted_xfp == "https") else request.url.scheme
    eff_host = trusted_xfh or request.headers.get("host", "")

    checks: list[dict[str, str]] = []
    verdict = "pass"

    if not candidate_valid:
        verdict = "fail"
        checks.append({
            "id": "trust_syntax",
            "status": "fail",
            "label": "Trusted proxy syntax",
            "detail": candidate_error,
        })
    elif eval_trust.strip() == "*":
        verdict = "warn"
        checks.append({
            "id": "trust_wildcard",
            "status": "warn",
            "label": "Wildcard proxy trust (*)",
            "detail": "Trusting any peer IP is unsafe if port 8000 is directly reachable. Prefer loopback, uniquelocal, or your proxy CIDR.",
        })

    if proxy_headers_seen and not peer_trusted:
        verdict = "fail" if candidate_valid else verdict
        checks.append({
            "id": "peer_trust",
            "status": "fail",
            "label": "Reverse proxy peer trust",
            "detail": f"Forwarded headers arrived from '{peer or 'unknown'}', which is NOT in Trusted Proxies ('{eval_trust}'). Add '{suggested}' or 'uniquelocal'.",
        })
    elif proxy_headers_seen and peer_trusted:
        checks.append({
            "id": "peer_trust",
            "status": "pass",
            "label": "Reverse proxy peer trust",
            "detail": f"Proxy peer '{peer}' is trusted. Resolved client IP: {resolved_ip}.",
        })
    else:
        checks.append({
            "id": "peer_trust",
            "status": "pass",
            "label": "Connection mode",
            "detail": f"Direct connection from '{peer or 'unknown'}' (no forwarded headers present).",
        })

    if proxy_headers_seen:
        if raw_xfp.lower().startswith("https") and not peer_trusted:
            if verdict == "pass":
                verdict = "warn"
            checks.append({
                "id": "forwarded_proto",
                "status": "fail",
                "label": "Forwarded HTTPS awareness",
                "detail": "X-Forwarded-Proto: https is ignored until the proxy peer is trusted (Secure cookies will break).",
            })
        else:
            checks.append({
                "id": "forwarded_proto",
                "status": "pass",
                "label": "Effective scheme & host",
                "detail": f"{eff_scheme}://{eff_host}" if eff_host else eff_scheme,
            })

    spoof_passed: Optional[bool] = None
    if spoof_probe:
        if not candidate_valid:
            spoof_passed = False
            verdict = "fail"
            checks.append({
                "id": "spoof_probe",
                "status": "fail",
                "label": "Spoofed X-Forwarded-For defense",
                "detail": "Rejected because the Trusted Proxies configuration is invalid.",
            })
        elif resolved_ip == _SPOOF_CANARY_IP:
            spoof_passed = False
            verdict = "fail"
            checks.append({
                "id": "spoof_probe",
                "status": "fail",
                "label": "Spoofed X-Forwarded-For defense",
                "detail": f"Canary IP {_SPOOF_CANARY_IP} was accepted as the real client IP! Restrict Trusted Proxies instead of '*'.",
            })
        else:
            spoof_passed = True
            checks.append({
                "id": "spoof_probe",
                "status": "pass",
                "label": "Spoofed X-Forwarded-For defense",
                "detail": f"Canary X-Forwarded-For ({_SPOOF_CANARY_IP}) was ignored or stripped; resolved client IP stayed '{resolved_ip}'.",
            })

    return {
        "peerIp": peer,
        "peerIsPrivate": peer_private,
        "peerTrusted": peer_trusted,
        "suggestedSubnet": suggested,
        "activeTrust": active_trust,
        "evaluatedTrust": eval_trust,
        "envLocked": is_trust_env_locked(),
        "candidateValid": candidate_valid,
        "candidateError": candidate_error,
        "resolvedClientIp": resolved_ip,
        "effectiveScheme": eff_scheme,
        "effectiveHost": eff_host,
        "proxyHeadersSeen": proxy_headers_seen,
        "headers": {
            "x_forwarded_for": raw_xff,
            "x_forwarded_proto": raw_xfp,
            "x_forwarded_host": raw_xfh,
            "forwarded": raw_fwd,
        },
        "spoofProbe": spoof_probe,
        "spoofProbePassed": spoof_passed,
        "verdict": verdict,
        "checks": checks,
    }
