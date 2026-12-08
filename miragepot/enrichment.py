"""Attacker IP enrichment: GeoIP lookup and reputation feed matching.

Runs at session end (before the session log is persisted) so enrichment
data lands inside ``session_log["enrichment"]`` and flows through to
dashboard views, SIEM exports, and notifications.

Design constraints:

- **Opt-in**: disabled unless ``MIRAGEPOT_ENRICHMENT_ENABLED=true`` —
  enrichment makes outbound HTTP requests, which must never happen in
  air-gapped deployments by accident.
- **Never blocks teardown**: all lookups have short timeouts, results are
  disk-cached (``data/enrichment_cache.json``), and every failure path
  returns ``{}``.
- **No hard dependencies**: uses ``urllib`` for the free ip-api.com JSON
  API (same source as the dashboard's GeoIP view). If
  ``MIRAGEPOT_GEOIP_DB`` points to a MaxMind GeoLite2 ``.mmdb`` file and
  ``geoip2`` is installed, the local DB is preferred (no outbound call).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
import urllib.request
from typing import Any, cast

from .config import get_config

LOGGER = logging.getLogger("miragepot.enrichment")

_CACHE_PATH = get_config().data_dir / "enrichment_cache.json"
_CACHE_LOCK = threading.Lock()
_FEED_CACHE: dict[str, list[str]] = {}
_FEED_CACHE_TIME: float = 0.0
_FEED_TTL_SECONDS = 24 * 3600

# ip-api.com free endpoint (45 req/min; batch used for dashboards, single
# lookups here are fine given per-IP disk caching).
_GEOIP_API = "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,lat,lon,isp,org,as,query"


def _is_private_or_reserved(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return True


def _load_disk_cache() -> dict[str, Any]:
    try:
        if _CACHE_PATH.exists():
            return cast(
                dict[str, Any], json.loads(_CACHE_PATH.read_text(encoding="utf-8"))
            )
    except (json.JSONDecodeError, OSError) as exc:
        LOGGER.debug("enrichment cache unreadable: %s", exc)
    return {}


def _save_disk_cache(cache: dict[str, Any]) -> None:
    try:
        _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _CACHE_PATH.write_text(json.dumps(cache), encoding="utf-8")
    except OSError as exc:
        LOGGER.debug("enrichment cache write failed: %s", exc)


def _cache_get(ip: str) -> dict[str, Any] | None:
    cfg = get_config().enrichment
    ttl = cfg.cache_ttl_days * 86400
    with _CACHE_LOCK:
        entry = _load_disk_cache().get(ip)
    if not entry:
        return None
    if time.time() - entry.get("fetched_at", 0) > ttl:
        return None
    data = entry.get("data")
    return data if isinstance(data, dict) else None


def _cache_put(ip: str, data: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        cache = _load_disk_cache()
        cache[ip] = {"fetched_at": time.time(), "data": data}
        _save_disk_cache(cache)


def _lookup_mmdb(ip: str) -> dict[str, Any] | None:
    """Look up IP in a local MaxMind GeoLite2 DB if configured."""
    cfg = get_config().enrichment
    if not cfg.geoip_db_path or not cfg.geoip_db_path.exists():
        return None
    try:
        import geoip2.database  # type: ignore
    except ImportError:
        LOGGER.debug("geoip2 not installed; cannot use MIRAGEPOT_GEOIP_DB")
        return None
    try:
        with geoip2.database.Reader(str(cfg.geoip_db_path)) as reader:
            resp = reader.city(ip)
        return {
            "country": resp.country.iso_code or "",
            "city": resp.city.name or "",
            "latitude": resp.location.latitude,
            "longitude": resp.location.longitude,
            "isp": "",
            "org": "",
            "asn": "",
        }
    except Exception as exc:  # noqa: BLE001
        LOGGER.debug("GeoIP mmdb lookup failed for %s: %s", ip, exc)
        return None


def _lookup_geoip_api(ip: str, timeout: float) -> dict[str, Any]:
    url = _GEOIP_API.format(ip=ip)
    req = urllib.request.Request(url, headers={"User-Agent": "MiragePot/0.2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if data.get("status") != "success":
        return {}
    return {
        "country": data.get("country", ""),
        "region": data.get("regionName", ""),
        "city": data.get("city", ""),
        "latitude": data.get("lat"),
        "longitude": data.get("lon"),
        "isp": data.get("isp", ""),
        "org": data.get("org", ""),
        "asn": data.get("as", ""),
    }


def _load_reputation_feeds() -> set[str]:
    """Fetch configured reputation feed URLs and return the union of IPs.

    Feeds are expected to be JSON lists of IP strings or objects with an
    ``ip`` field (compatible with abuse.ch ipblocklist-style exports).
    """
    global _FEED_CACHE, _FEED_CACHE_TIME
    cfg = get_config().enrichment
    urls = [u.strip() for u in cfg.reputation_feeds.split(",") if u.strip()]
    if not urls:
        return set()
    if time.time() - _FEED_CACHE_TIME < _FEED_TTL_SECONDS and _FEED_CACHE:
        return set().union(*_FEED_CACHE.values())

    result: dict[str, list[str]] = {}
    timeout = cfg.geoip_timeout
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "MiragePot/0.2"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            ips: list[str] = []
            items = payload if isinstance(payload, list) else payload.get("ips", [])
            for item in items:
                if isinstance(item, str):
                    ips.append(item)
                elif isinstance(item, dict) and item.get("ip"):
                    ips.append(str(item["ip"]))
            result[url] = ips
        except Exception as exc:  # noqa: BLE001
            LOGGER.debug("reputation feed %s failed: %s", url, exc)
    _FEED_CACHE = result
    _FEED_CACHE_TIME = time.time()
    return set().union(*result.values()) if result else set()


def enrich_ip(ip: str) -> dict[str, Any]:
    """Return enrichment data for an attacker IP, or ``{}`` on any failure.

    Result shape::

        {
            "ip": "1.2.3.4",
            "private": false,
            "country": "US", "city": "Ashburn", "region": "Virginia",
            "latitude": 39.0, "longitude": -77.4,
            "isp": "...", "org": "...", "asn": "AS...",
            "reputation": ["feed-name-or-url-match"],
            "fetched_at": 1234567890.0,
        }
    """
    cfg = get_config().enrichment
    if not cfg.enabled or not ip:
        return {}
    if _is_private_or_reserved(ip):
        return {"ip": ip, "private": True}

    cached = _cache_get(ip)
    if cached is not None:
        return cached

    data: dict[str, Any] = {"ip": ip, "private": False, "fetched_at": time.time()}

    if cfg.geoip_enabled:
        geo = _lookup_mmdb(ip)
        if geo is None:
            try:
                geo = _lookup_geoip_api(ip, cfg.geoip_timeout)
            except Exception as exc:  # noqa: BLE001
                LOGGER.debug("GeoIP API lookup failed for %s: %s", ip, exc)
                geo = {}
        data.update(geo or {})

    try:
        feed_ips = _load_reputation_feeds()
        if ip in feed_ips:
            data["reputation"] = ["blocklist"]
    except Exception as exc:  # noqa: BLE001
        LOGGER.debug("reputation check failed for %s: %s", ip, exc)

    _cache_put(ip, data)
    return data
