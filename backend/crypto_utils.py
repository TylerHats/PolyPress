import base64
import hashlib
import logging
import os
import secrets
import threading
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

logger = logging.getLogger("polypress.crypto")

ENC_PREFIX = "enc:v1:"

_cache_lock = threading.Lock()
_cached_key_spec: Optional[tuple] = None
_cached_fernet: Optional[MultiFernet] = None


def reset_crypto_cache() -> None:
    """Clear the cached MultiFernet instance (intended for testing and key rotation)."""
    global _cached_key_spec, _cached_fernet
    with _cache_lock:
        _cached_key_spec = None
        _cached_fernet = None


def _normalize_fernet_key(raw: str) -> bytes:
    """Convert an arbitrary string or 44-char URL-safe base64 string into a valid Fernet key."""
    candidate = raw.strip()
    if len(candidate) == 44:
        try:
            decoded = base64.urlsafe_b64decode(candidate.encode("ascii"))
            if len(decoded) == 32:
                return candidate.encode("ascii")
        except Exception:
            pass
    digest = hashlib.sha256(candidate.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _resolve_master_key_file() -> str:
    db_url = os.getenv("DATABASE_URL", "")
    if db_url.startswith("sqlite:///") and ":memory:" not in db_url:
        db_dir = os.path.dirname(os.path.realpath(db_url.replace("sqlite:///", "", 1)))
    else:
        db_dir = os.path.dirname(os.path.realpath(__file__))
    if not db_dir:
        db_dir = os.path.dirname(os.path.realpath(__file__))
    return os.path.join(db_dir, ".polypress_master.key")


def _load_or_create_file_key(key_file: str) -> bytes:
    if os.path.exists(key_file):
        with open(key_file, "r", encoding="utf-8") as f:
            stored = f.read().strip()
        if not stored:
            raise RuntimeError(f"Master key file '{key_file}' exists but is empty.")
        return _normalize_fernet_key(stored)

    parent_dir = os.path.dirname(key_file)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    new_key = Fernet.generate_key().decode("ascii")
    try:
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(key_file, "r", encoding="utf-8") as f:
            stored = f.read().strip()
        if not stored:
            raise RuntimeError(f"Master key file '{key_file}' exists but is empty.")
        return _normalize_fernet_key(stored)

    try:
        f = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        try:
            os.close(fd)
        except Exception:
            pass
        raise
    with f:
        f.write(new_key)
    return new_key.encode("ascii")


def _get_multi_fernet() -> MultiFernet:
    global _cached_key_spec, _cached_fernet
    env_val = os.getenv("POLYPRESS_MASTER_KEY", "").strip()
    key_file = _resolve_master_key_file()
    file_exists = os.path.exists(key_file)
    spec = (env_val, key_file, file_exists)

    with _cache_lock:
        if _cached_fernet is not None and _cached_key_spec == spec:
            return _cached_fernet

        fernets: list[Fernet] = []
        seen_keys: set[bytes] = set()
        if env_val:
            for part in env_val.split(","):
                part = part.strip()
                if part:
                    norm_k = _normalize_fernet_key(part)
                    if norm_k not in seen_keys:
                        seen_keys.add(norm_k)
                        fernets.append(Fernet(norm_k))
            # Keep existing file key as a trailing fallback so migrating to POLYPRESS_MASTER_KEY never locks out secrets
            if file_exists:
                try:
                    with open(key_file, "r", encoding="utf-8") as f:
                        stored = f.read().strip()
                    if stored:
                        file_key = _normalize_fernet_key(stored)
                        if file_key not in seen_keys:
                            seen_keys.add(file_key)
                            fernets.append(Fernet(file_key))
                except Exception as exc:
                    logger.warning(f"Could not load fallback master key file '{key_file}': {exc}")

        if not fernets:
            try:
                file_key = _load_or_create_file_key(key_file)
                fernets.append(Fernet(file_key))
            except Exception as exc:
                logger.critical(f"CRITICAL: Cannot load or create master encryption key at '{key_file}': {exc}")
                raise RuntimeError(f"Failed to load or create master encryption key at '{key_file}': {exc}") from exc

        _cached_fernet = MultiFernet(fernets)
        _cached_key_spec = spec
        return _cached_fernet


def is_encrypted(value: Optional[str]) -> bool:
    """Return True if value already carries the encrypted envelope prefix."""
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


def encrypt_secret(value: Optional[str]) -> Optional[str]:
    """Encrypt a plaintext secret with Fernet and prefix with enc:v1:. Idempotent for empty/encrypted values."""
    if value is None or value == "":
        return value
    if not isinstance(value, str):
        value = str(value)
    if value.startswith(ENC_PREFIX):
        return value
    mf = _get_multi_fernet()
    token = mf.encrypt(value.encode("utf-8")).decode("ascii")
    return f"{ENC_PREFIX}{token}"


def decrypt_secret(value: Optional[str]) -> Optional[str]:
    """Decrypt an enc:v1: secret, returning legacy plaintext values unchanged for backward compatibility."""
    if value is None or value == "":
        return value
    if not isinstance(value, str):
        return value
    if not value.startswith(ENC_PREFIX):
        return value
    token = value[len(ENC_PREFIX):].encode("ascii")
    mf = _get_multi_fernet()
    try:
        return mf.decrypt(token).decode("utf-8")
    except InvalidToken:
        logger.error("Failed to decrypt secret: invalid master key or corrupted ciphertext.")
        return None
    except Exception as exc:
        logger.error(f"Unexpected error decrypting secret: {exc}")
        return None
