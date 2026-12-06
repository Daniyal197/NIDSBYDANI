import ipaddress
from functools import lru_cache
from pathlib import Path

import geoip2.database
import geoip2.errors

DB_PATH = "data/GeoLite2-Country.mmdb"

_reader = None
_reader_checked = False


def _get_reader():
    global _reader, _reader_checked
    if not _reader_checked:
        _reader_checked = True
        path = Path(DB_PATH)
        if path.exists():
            try:
                _reader = geoip2.database.Reader(str(path))
            except Exception:
                _reader = None
    return _reader


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


@lru_cache(maxsize=4096)
def lookup_country(ip: str) -> str:
    if is_private_ip(ip):
        return "Local Network"

    reader = _get_reader()
    if reader is None:
        return "Unknown"

    try:
        response = reader.country(ip)
    except geoip2.errors.AddressNotFoundError:
        return "Unknown"
    except Exception:
        return "Unknown"

    return response.country.name or "Unknown"