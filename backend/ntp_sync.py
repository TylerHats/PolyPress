import logging
import socket
import struct
import threading
import time
from datetime import datetime, timedelta

from database import utcnow

logger = logging.getLogger("polypress.ntp")

# Global variables to store computed drift offset and last check monotonic timestamp
NTP_DRIFT_OFFSET = 0.0  # seconds
LAST_NTP_CHECK = None
_NTP_LOCK = threading.Lock()

MAX_NTP_DRIFT_SECONDS = 30 * 86400  # Reject implausible (>30 day) clock jumps

NTP_SERVERS = [
    "pool.ntp.org",
    "time.google.com",
    "time.cloudflare.com",
    "time.windows.com",
]


def query_ntp_server(host: str):
    # NTP client request headers: LI=0, VN=3, Mode=3 (0x1B)
    msg = bytes([0x1B] + [0] * 47)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1.5)
            client.sendto(msg, (host, 123))
            data, _address = client.recvfrom(1024)
            if data and len(data) >= 48:
                unpacked = struct.unpack("!12I", data[:48])
                header = unpacked[0]
                li = (header >> 30) & 0x3
                vn = (header >> 27) & 0x7
                mode = (header >> 24) & 0x7
                stratum = (header >> 16) & 0xFF
                # Validate NTP server response header: not unsynchronized alarm (LI=3),
                # NTP v1-v4, server mode (4), valid stratum (1..15).
                if li == 3 or not (1 <= vn <= 4) or mode != 4 or stratum == 0 or stratum >= 16:
                    logger.debug(f"Ignoring invalid NTP header from {host}: li={li} vn={vn} mode={mode} stratum={stratum}")
                    return None
                # Transmit timestamp starts at byte 40 (index 10 integers, index 11 fraction)
                seconds = unpacked[10]
                fraction = unpacked[11]
                TIME1970 = 2208988800
                if seconds <= TIME1970:
                    return None
                return float(seconds - TIME1970) + (float(fraction) / (2 ** 32))
    except Exception as e:
        logger.debug(f"NTP query to {host} failed: {e}")
    return None


def update_ntp_offset():
    global NTP_DRIFT_OFFSET, LAST_NTP_CHECK
    if not _NTP_LOCK.acquire(blocking=False):
        return
    try:
        for server in NTP_SERVERS:
            ntp_time = query_ntp_server(server)
            if ntp_time is not None:
                local_time = time.time()
                drift = ntp_time - local_time
                if abs(drift) > MAX_NTP_DRIFT_SECONDS:
                    logger.warning(f"NTP Sync: Rejecting extreme drift {drift:+.1f}s from {server}")
                    continue
                NTP_DRIFT_OFFSET = drift
                LAST_NTP_CHECK = time.monotonic()

                if abs(drift) > 1.0:
                    logger.info(f"NTP Sync: System clock drift is {drift:+.3f}s from true network time (using {server})")
                if abs(drift) > 10.0:
                    logger.warning(f"NTP Sync WARNING: Large clock drift detected ({drift:+.3f}s). Campaign scheduling will adjust by this offset.")
                return

        LAST_NTP_CHECK = time.monotonic()
        logger.warning("NTP Sync failed: All public NTP servers were unreachable. Defaulting to local host system time.")
    finally:
        _NTP_LOCK.release()


def needs_ntp_refresh() -> bool:
    return LAST_NTP_CHECK is None or (time.monotonic() - LAST_NTP_CHECK > 3600)


def refresh_ntp_offset_if_needed():
    if needs_ntp_refresh():
        update_ntp_offset()


def get_time_offset() -> float:
    refresh_ntp_offset_if_needed()
    return NTP_DRIFT_OFFSET


def get_cached_corrected_time() -> datetime:
    """Return UTC time adjusted by cached NTP drift without blocking the caller."""
    return utcnow() + timedelta(seconds=NTP_DRIFT_OFFSET)


def get_corrected_time() -> datetime:
    offset = get_time_offset()
    return utcnow() + timedelta(seconds=offset)
