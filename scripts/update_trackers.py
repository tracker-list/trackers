#!/usr/bin/env python3
"""Fetch, clean, verify and write the merged BitTorrent tracker lists.

Pipeline:
    fetch -> normalize -> blacklist -> checks (DNS, TCP, TLS cert, HTTP announce
    reply, UDP BEP-15 connect probe, /scrape) -> duplicate collapse -> latency
    ordering -> split by protocol -> write lists + blacklist + README

Only the Python standard library is used, so it runs both on GitHub Actions
(ubuntu-latest) and locally on macOS/Linux.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

# --------------------------------------------------------------------------- #
# Sources
# --------------------------------------------------------------------------- #

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/69.0.3497.100 Safari/537.36"
)

# Trackers that should land in all.txt (candidates for every protocol list).
SOURCES_ALL = [
    # ngosang/trackerslist (trackerslist/)
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_http.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_https.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_udp.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_ws.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_i2p.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_yggdrasil.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_yggdrasil_ip.txt",
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_ip.txt",
    # xiu2/TrackersListCollection (TrackersListCollection/)
    "https://raw.githubusercontent.com/xiu2/TrackersListCollection/master/all.txt",
    "https://raw.githubusercontent.com/xiu2/TrackersListCollection/master/http.txt",
    "https://raw.githubusercontent.com/xiu2/TrackersListCollection/master/nohttp.txt",
    "https://raw.githubusercontent.com/xiu2/TrackersListCollection/master/other.txt",
    # extra candidates (same as the TrackersListCollection workflow)
    "https://newtrackon.com/api/live",
    "https://newtrackon.com/api/all",
    "https://raw.githubusercontent.com/DeSireFire/animeTrackerList/master/AT_all.txt",
    "https://raw.githubusercontent.com/DeSireFire/animeTrackerList/master/AT_best.txt",
    # other public aggregators
    "https://raw.githubusercontent.com/adysec/tracker/main/trackers_all.txt",
    "https://raw.githubusercontent.com/Tunglies/TrackersList/main/all.txt",
    "https://raw.githubusercontent.com/hezhijie0327/Trackerslist/main/dist/combine.txt",
    "https://raw.githubusercontent.com/kris3713/UltimateBTTrackersList/master/ultimate_trackers.txt",
]

# Trackers that should land in best.txt (must also survive the ALL pipeline).
SOURCES_BEST = [
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_best.txt",
    "https://raw.githubusercontent.com/xiu2/TrackersListCollection/master/best.txt",
    "https://newtrackon.com/api/stable",
    "https://raw.githubusercontent.com/DeSireFire/animeTrackerList/master/AT_best.txt",
    # other public aggregators (their "best"/verified subsets)
    "https://raw.githubusercontent.com/adysec/tracker/main/trackers_best.txt",
    "https://raw.githubusercontent.com/hezhijie0327/Trackerslist/main/dist/tracker.txt",
    "https://raw.githubusercontent.com/kris3713/UltimateBTTrackersList/master/ultimate_trackers.txt",
]

# Kept for reference: trackers that are known-dead / flagged live in blacklist.txt
# and are never regenerated.

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

HOSTPORT_RE = re.compile(r"^(?P<host>\[[^\]]+\]|[^/:]+)(?::(?P<port>\d+))?")
SCHEME_RE = re.compile(r"^(?P<scheme>[a-z][a-z0-9+.-]*)://(?P<rest>.+)$", re.I)
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def fetch(url: str, ua: str, timeout: float = 15.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001 - a dead source must not kill the run
        print(f"[warn] fetch failed: {url} ({exc})", file=sys.stderr)
        return ""


def parse_entries(text: str) -> list[str]:
    """Split newline/comma separated files, strip comments and blanks."""
    entries: list[str] = []
    for raw in re.split(r"[\n,]+", text):
        line = raw.split("#", 1)[0].strip()
        if line:
            entries.append(line)
    return entries


def split_host_port(url: str):
    """Return (scheme, host, port|None) for an announce URL."""
    m = SCHEME_RE.match(url)
    if not m:
        return None, None, None
    scheme = m.group("scheme").lower()
    rest = m.group("rest")
    authority = rest.split("/", 1)[0]
    hp = HOSTPORT_RE.match(authority)
    if not hp:
        return scheme, None, None
    host = hp.group("host")
    port = hp.group("port")
    return scheme, host.lower(), int(port) if port else None


def is_ip_literal(host: str) -> bool:
    if host.startswith("[") and host.endswith("]"):
        return True
    return bool(IPV4_RE.match(host))


def is_i2p(host: str) -> bool:
    return host.endswith(".i2p")


def is_yggdrasil_host(host: str) -> bool:
    if is_ip_literal(host):
        return False
    return (
        host.startswith("ygg")
        or ".ygg." in host
        or host.endswith(".ygg")
        or ".yggdrasil" in host
    )


def is_yggdrasil_ip(host: str) -> bool:
    """True for IPv6 literals inside 200::/7 (the Yggdrasil address range)."""
    if not (host.startswith("[") and host.endswith("]")):
        return False
    try:
        addr = ipaddress.IPv6Address(host[1:-1])
    except ValueError:
        return False
    return 0x0200 <= int(addr) >> 112 <= 0x03FF


def normalize(url: str):
    """Clean and validate a tracker URL. Returns the URL or None."""
    url = url.strip()
    scheme, host, port = split_host_port(url)
    if scheme not in ("http", "https", "udp", "ws", "wss") or not host:
        return None

    path = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else ""

    # Only announce endpoints (I2P trackers also use /a, WebSocket ones often
    # have no path at all).
    if scheme in ("ws", "wss"):
        if path not in ("", "/announce"):
            return None
    elif path not in ("/announce", "/a"):
        return None

    # Cloudflare CDN ranges are useless as tracker hosts (same rule as upstream).
    if host.startswith(("104.", "172.")):
        return None

    # IP-literal hosts must be globally routable (10.x/192.168.x/127.x and
    # friends can never be reached from the outside).
    if is_ip_literal(host) and not is_yggdrasil_ip(host):
        try:
            addr = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return None
        if not addr.is_global:
            return None

    if port is None:
        if scheme in ("http", "ws"):
            port = 80
        elif scheme in ("https", "wss"):
            port = 443
        else:  # udp always needs an explicit port
            return None
        tail = path.lstrip("/")
        url = f"{scheme}://{host}:{port}" + (f"/{tail}" if tail else "")

    return url


def classify(url: str) -> list[str]:
    """Return the output groups a tracker belongs to (may be more than one).

    ``ip.txt`` is an overlay view: every tracker whose host is an IP literal is
    listed there as well as in its own protocol file (same idea as ngosang's
    ``*_ip`` lists).
    """
    scheme, host, _ = split_host_port(url)
    if host is None:
        return []
    if is_i2p(host):
        return ["i2p"]
    if is_yggdrasil_ip(host):
        return ["yggdrasil_ip"]
    if is_yggdrasil_host(host):
        return ["yggdrasil"]
    if scheme in ("ws", "wss"):
        groups = ["ws"]
    elif scheme == "http":
        groups = ["http"]
    elif scheme == "https":
        groups = ["https"]
    elif scheme == "udp":
        groups = ["udp"]
    else:
        return []
    if is_ip_literal(host):
        groups.append("ip")
    return groups


# --------------------------------------------------------------------------- #
# Blacklist
# --------------------------------------------------------------------------- #

# Section order in blacklist.txt. The section is the *problem*; every tracker
# with that problem is listed under it.
SECTION_ORDER = [
    "detected by antivirus software",
    "suspicious",
    "error",
    "malfunction",
    "duplicate",
    "fake seeds",
    "registered torrents",
    "deprecated by owner",
    "blocked by IDNA ban",
    "requested by sysadmin",
    "unreachable",
    "failed verification: dns",
    "failed verification: tcp",
    "failed verification: tls",
    "failed verification: http",
    "failed verification: udp",
    "other",
]

# Sections written by the CI from its own checks (rewritten every run, never
# copied): a tracker that fails verification lands here and is re-checked on the
# next run, so it comes back automatically if the tracker recovers.
FAILED_PREFIX = "failed verification: "
FAILED_REASONS = tuple(r for r in SECTION_ORDER if r.startswith(FAILED_PREFIX))

# Data files holding the two blacklist kinds.
BLACKLIST_FILE = "blacklist.txt"   # curated sections only
FAILED_FILE = "failed.txt"         # CI check failures, rewritten every run
INDEX_FILE = "index.json"          # machine-readable counts (see README)

# Sections whose entries are re-probed every run: pass -> removed and
# republished, fail -> stay (with the fresh failure reason). Upstream
# ``duplicate`` entries are re-probed too: alive -> back into the pool (they may
# be silently collapsed again), dead -> failed verification.
RECHECK_REASONS = set(FAILED_REASONS) | {"unreachable", "duplicate"}

# Reasons that mean "this host is hostile": those ban the whole host. Every other
# reason only blacklists the exact announce URL, so healthy trackers running on
# the same host survive.
HOST_BAN_REASONS = {"detected by antivirus software", "suspicious"}

# Upstream blacklists merged into blacklist.txt on every run ("url|default reason").
BLACKLIST_SOURCES = [
    ("https://raw.githubusercontent.com/ngosang/trackerslist/master/blacklist.txt", "other"),
    ("https://raw.githubusercontent.com/xiu2/TrackersListCollection/master/blacklist.txt", "other"),
    ("https://raw.githubusercontent.com/hezhijie0327/Trackerslist/main/dist/exclude.txt", "unreachable"),
]


def canonical_reason(reason: str) -> str:
    """Map the many upstream phrasings onto one of the SECTION_ORDER sections."""
    r = (reason or "").strip().lower()
    if not r:
        return "other"
    if r in SECTION_ORDER:
        return r
    if "antivirus" in r:
        return "detected by antivirus software"
    if "suspicious" in r:
        return "suspicious"
    if "error" in r or "错误" in r or "故障" in r:
        return "error"
    if "malfunction" in r or "redirect" in r:
        return "malfunction"
    if "duplicate" in r or "repeat" in r or "重复" in r or "副本" in r:
        return "duplicate"
    if "fake seeds" in r:
        return "fake seeds"
    if "registered torrents" in r:
        return "registered torrents"
    if "deprecated" in r:
        return "deprecated by owner"
    if "idna" in r:
        return "blocked by IDNA ban"
    if "sysadmin" in r:
        return "requested by sysadmin"
    if r.startswith("failed verification"):
        for kind in ("dns", "tcp", "tls", "http", "udp"):
            if kind in r:
                return f"failed verification: {kind}"
    return "other"


def parse_blacklist_entries(text: str, default_reason: str = "other") -> list[tuple[str, str]]:
    """Parse a blacklist in either layout, returning (canonical reason, url) pairs.

    * sectioned: ``# <problem>`` header followed by URLs (our own format, xiu2)
    * inline:    ``url # <problem>`` (ngosang)
    * plain:     URL only, uses ``default_reason`` (hezhijie exclude.txt)
    """
    pairs: list[tuple[str, str]] = []
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            section = line.lstrip("#").strip()
            continue
        if "#" in line:
            url, _, reason = line.partition("#")
            url, reason = url.strip(), reason.strip()
        else:
            url, reason = line, section or default_reason
        if not url:
            continue
        pairs.append((canonical_reason(reason), url))
    return pairs


def merge_blacklist_sources(texts: list[tuple[str, str]], existing: list[tuple[str, str]]) -> dict[str, str]:
    """url -> reason, keeping the highest-priority reason when duplicates appear."""
    rank = {reason: i for i, reason in enumerate(SECTION_ORDER)}
    best: dict[str, str] = {}
    for reason, url in existing:
        cur = best.get(url)
        if cur is None or rank[reason] < rank[cur]:
            best[url] = reason
    for text, default_reason in texts:
        for reason, url in parse_blacklist_entries(text, default_reason):
            # Local entries keep their reason unless the upstream one is more severe.
            cur = best.get(url)
            if cur is None or rank[reason] < rank[cur]:
                best[url] = reason
    return best


def write_blacklist(path: Path, entries: dict[str, str]) -> None:
    """Write the blacklist grouped in sections: ``# problem`` + URLs under it."""
    rank = {reason: i for i, reason in enumerate(SECTION_ORDER)}
    grouped: dict[str, list[str]] = {}
    for url, reason in entries.items():
        grouped.setdefault(reason, []).append(url)

    lines: list[str] = []
    for reason in sorted(grouped, key=lambda r: rank.get(r, len(rank))):
        urls = sorted(grouped[reason])
        if not urls:
            continue
        lines.append(f"# {reason}")
        lines.extend(urls)
    path.write_text("\n\n".join(lines) + ("\n\n" if lines else ""), encoding="utf-8")


def load_blacklist(path: Path) -> dict[str, str]:
    """Read a sectioned blacklist file (blacklist.txt / failed.txt) -> {url: reason}."""
    if not path.exists():
        return {}
    entries: dict[str, str] = {}
    for reason, url in parse_blacklist_entries(path.read_text(encoding="utf-8", errors="replace")):
        entries.setdefault(url, reason)
    return entries


def blacklist_bans(entries: dict[str, str]):
    """(all blacklisted urls, hosts banned entirely because they are hostile)."""
    urls = set(entries)
    hosts = set()
    for url, reason in entries.items():
        if reason in HOST_BAN_REASONS:
            _, host, _ = split_host_port(url)
            if host:
                hosts.add(host)
    return urls, hosts


def blacklisted(url: str, urls: set[str], hosts: set[str]) -> bool:
    if url in urls:
        return True
    _, host, _ = split_host_port(url)
    return bool(host) and host in hosts


def split_blacklist(entries: dict[str, str]):
    """(curated entries, CI-generated failed-verification entries)."""
    curated = {u: r for u, r in entries.items() if not r.startswith(FAILED_PREFIX)}
    failed = {u: r for u, r in entries.items() if r.startswith(FAILED_PREFIX)}
    return curated, failed


def blacklist_fetch_config() -> list[tuple[str, str]]:
    env = os.environ.get("BLACKLIST_SOURCES", "").strip()
    if not env:
        return list(BLACKLIST_SOURCES)
    configured = []
    for line in env.splitlines():
        line = line.strip()
        if not line:
            continue
        url, _, reason = line.partition("|")
        configured.append((url.strip(), reason.strip() or "other"))
    return configured


def refresh_blacklist_curated(
    existing_curated: dict[str, str], ua: str, fetch_sources: bool = True
) -> dict[str, str]:
    """Merge the upstream blacklists into the curated (non-CI-generated) entries."""
    existing = [(reason, url) for url, reason in existing_curated.items()]
    sources: list[tuple[str, str]] = []
    if fetch_sources:
        for url, default_reason in blacklist_fetch_config():
            text = fetch(url, ua)
            if text.strip():
                sources.append((text, default_reason))
    return merge_blacklist_sources(sources, existing)


def blacklist_summary(entries: dict[str, str]) -> str:
    per_section: dict[str, int] = {}
    for reason in entries.values():
        per_section[reason] = per_section.get(reason, 0) + 1
    return ", ".join(f"{k}={per_section[k]}" for k in SECTION_ORDER if k in per_section)


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #


def _public_address(host: str) -> str | None:
    """First globally routable address a host resolves to, or None."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return None
    for info in infos:
        try:
            addr = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if addr.is_loopback or addr.is_unspecified:
            continue
        if addr.is_private and not is_yggdrasil_ip(f"[{addr}]"):
            continue
        if addr.is_link_local or addr.is_multicast:
            continue
        return str(addr)
    return None


# Per-run DNS cache (host -> resolved address, or None when it does not
# resolve), shared by the DNS check and the duplicate collapse so every hostname
# is looked up once per run.
_DNS_CACHE: dict[str, str | None] = {}
_DNS_LOCK = threading.Lock()


def host_resolves(host: str) -> bool:
    if is_ip_literal(host) or is_i2p(host) or is_yggdrasil_host(host):
        return True  # literals and overlay networks are not DNS-checked
    return resolve_ip(host) is not None


def resolve_ip(host: str) -> str | None:
    """Resolved address of a host, cached for the whole run (thread-safe)."""
    if is_ip_literal(host):
        return host.strip("[]")
    with _DNS_LOCK:
        if host in _DNS_CACHE:
            return _DNS_CACHE[host]
    addr = _public_address(host.strip("[]"))
    with _DNS_LOCK:
        _DNS_CACHE[host] = addr
    return addr


def tcp_connect_rtt(host: str, port: int, timeout: float = 1.5, attempts: int = 2) -> float | None:
    """TCP connect test -> RTT in ms, or None when the port is unreachable."""
    for _ in range(attempts):
        start = time.monotonic()
        try:
            with socket.create_connection((host.strip("[]"), port), timeout=timeout):
                return (time.monotonic() - start) * 1000
        except OSError:
            continue
    return None


def tls_probe(host: str, port: int, timeout: float = 4.0):
    """TLS handshake with the system trust store. Returns (rtt_ms, ok, reason)."""
    h = host.strip("[]")
    start = time.monotonic()
    try:
        sock = socket.create_connection((h, port), timeout=timeout)
    except OSError:
        return None, False, "tcp"
    rtt = (time.monotonic() - start) * 1000
    ctx = ssl.create_default_context()
    try:
        with sock, ctx.wrap_socket(sock, server_hostname=h):
            return rtt, True, ""
    except (ssl.SSLError, OSError):
        return None, False, "tls"


UDP_PROTOCOL_ID = 0x41727101980  # BEP-15 magic constant


def udp_tracker_alive(host: str, port: int, timeout: float = 2.0, attempts: int = 2):
    """BEP-15 connect probe: a live UDP tracker answers action=0 + our tid.

    Returns (alive, rtt_ms).
    """
    try:
        infos = socket.getaddrinfo(host.strip("[]"), port, type=socket.SOCK_DGRAM)
    except OSError:
        return False, None
    for _ in range(attempts):
        tid = random.randrange(1 << 31)
        packet = struct.pack(">QII", UDP_PROTOCOL_ID, 0, tid)
        for family, socktype, proto, _canon, sockaddr in infos:
            start = time.monotonic()
            try:
                with socket.socket(family, socktype, proto) as sock:
                    sock.settimeout(timeout)
                    sock.sendto(packet, sockaddr)
                    data, _ = sock.recvfrom(2048)
            except OSError:
                continue
            if len(data) >= 16:
                action, reply_tid = struct.unpack(">II", data[:8])
                if action == 0 and reply_tid == tid:
                    return True, (time.monotonic() - start) * 1000
    return False, None


# --------------------------------------------------------------------------- #
# HTTP(S) checks
# --------------------------------------------------------------------------- #

ANNOUNCE_QUERY = urllib.parse.urlencode(
    {
        "info_hash": bytes([0x2B] * 20),  # 20 raw bytes -> percent-encoded
        "peer_id": b"-TY0001-0123456789ab",  # 20 bytes
        "port": "6881",
        "uploaded": "0",
        "downloaded": "0",
        "left": "0",
        "compact": "1",
        "numwant": "0",
        # "stopped" so the probe never registers a phantom peer at the runner's
        # IP; a bencoded dict is still the liveness signal.
        "event": "stopped",
    }
)


def url_path(url: str) -> str:
    parts = url.split("/", 3)
    return "/" + parts[3] if len(parts) > 3 and parts[3] else ""


def _http_get(scheme: str, host: str, port: int, target: str, timeout: float):
    """GET returning (body, rtt_ms). Raises ssl.SSLError / OSError / HTTPException."""
    if scheme == "https":
        conn = http.client.HTTPSConnection(
            host.strip("[]"), port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        conn = http.client.HTTPConnection(host.strip("[]"), port, timeout=timeout)
    try:
        start = time.monotonic()
        conn.request(
            "GET", target, headers={"User-Agent": DEFAULT_UA, "Accept": "*/*", "Connection": "close"}
        )
        body = conn.getresponse().read(2048)
        return body, (time.monotonic() - start) * 1000
    finally:
        conn.close()


def http_announce_probe(scheme: str, host: str, port: int, path: str, timeout: float = 5.0):
    """Real announce request; a bencoded dict means we are talking to a tracker.

    A ``d14:failure reason...`` reply still counts as alive (the tracker answered
    correctly, it just does not know that info hash).
    """
    target = f"{path or '/'}?{ANNOUNCE_QUERY}"
    try:
        body, rtt = _http_get(scheme, host, port, target, timeout)
    except ssl.SSLError:
        return False, "tls", None
    except (OSError, http.client.HTTPException):
        return False, "http", None
    if body[:1] == b"d":
        return True, "", rtt
    return False, "http", None


def scrape_supported(url: str, timeout: float = 5.0) -> bool:
    """Does the tracker answer /scrape with a bencoded dict?"""
    scheme, host, port = split_host_port(url)
    if scheme not in ("http", "https") or port is None:
        return False
    query = urllib.parse.urlencode({"info_hash": bytes([0x2B] * 20)})
    try:
        body, _ = _http_get(scheme, host, port, f"/scrape?{query}", timeout)
    except (OSError, ssl.SSLError, http.client.HTTPException):
        return False
    return body[:1] == b"d"


def check_entry(url: str):
    """Return (url, ok, reason, rtt_ms). Overlay / plain-ws entries are not probed."""
    scheme, host, port = split_host_port(url)
    if is_i2p(host) or is_yggdrasil_host(host) or is_yggdrasil_ip(host):
        return url, True, "", None
    if scheme == "ws":
        return url, True, "", None
    if scheme == "wss":
        if port is None:
            return url, False, "tcp", None
        rtt, ok, reason = tls_probe(host, port)
        return url, ok, reason, rtt
    if scheme == "udp":
        if port is None:
            return url, False, "udp", None
        ok, rtt = udp_tracker_alive(host, port)
        return (url, True, "", rtt) if ok else (url, False, "udp", None)

    # http / https
    if not host_resolves(host):
        return url, False, "dns", None
    if port is None:
        return url, False, "tcp", None
    tcp_rtt = tcp_connect_rtt(host, port)
    if tcp_rtt is None:
        return url, False, "tcp", None
    ok, reason, http_rtt = http_announce_probe(scheme, host, port, url_path(url))
    if not ok:
        return url, False, reason, None
    return url, True, "", http_rtt if http_rtt is not None else tcp_rtt


def verify(urls: list[str], workers: int = 32):
    """Run the network checks. Returns (ok urls, {failed url: reason}, {url: rtt_ms}).

    UDP entries are probed in a separate pass: mixing hundreds of TCP connects
    with UDP probes makes the probes time out (NAT/conntrack pressure), which
    drops perfectly alive trackers.
    """
    ok: list[str] = []
    failed: dict[str, str] = {}
    rtts: dict[str, float] = {}

    udp_urls = [u for u in urls if split_host_port(u)[0] == "udp"]
    other_urls = [u for u in urls if split_host_port(u)[0] != "udp"]

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for url, good, reason, rtt in pool.map(check_entry, other_urls):
            if good:
                ok.append(url)
                if rtt is not None:
                    rtts[url] = rtt
            elif reason:
                failed[url] = reason

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for url, good, reason, rtt in pool.map(check_entry, udp_urls):
            if good:
                ok.append(url)
                if rtt is not None:
                    rtts[url] = rtt
            elif reason:
                failed[url] = reason

    return ok, failed, rtts


def count_reasons(failed: dict[str, str]) -> dict[str, int]:
    counts = {"dns": 0, "tcp": 0, "tls": 0, "http": 0, "udp": 0}
    for reason in failed.values():
        if reason in counts:
            counts[reason] += 1
    return counts


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

OUTPUT_FILES = {
    "all": "all.txt",
    "best": "best.txt",
    "http": "http.txt",
    "https": "https.txt",
    "udp": "udp.txt",
    "ip": "ip.txt",
    "ws": "ws.txt",
    "i2p": "i2p.txt",
    "yggdrasil": "yggdrasil.txt",
    "yggdrasil_ip": "yggdrasil_ip.txt",
}


def write_lines(path: Path, urls: list[str]) -> None:
    """Write one tracker URL per line, with a blank line after each entry.

    Same layout as the upstream lists (ngosang/trackerslist and
    TrackersListCollection), so existing consumers/parsers keep working.
    """
    path.write_text("\n\n".join(urls) + ("\n\n" if urls else ""), encoding="utf-8")


def write_aria2(path: Path, urls: list[str]) -> None:
    path.write_text(",".join(urls) + "\n", encoding="utf-8")


def write_index(path: Path, updated: str, curated: int, failed: int, counts: dict[str, int]) -> None:
    """Machine-readable index of the counts: 2-space JSON, keys in README order."""
    payload = {
        "updated": updated,
        "blacklist": {"curated": curated, "failed": failed},
        "counts": {key: counts.get(key, 0) for key in OUTPUT_FILES},
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def build_set(texts: list[str], bl_urls: set[str], bl_hosts: set[str]):
    candidates = []
    seen = set()
    for text in texts:
        for raw in parse_entries(text):
            url = normalize(raw)
            if not url or url in seen:
                continue
            if blacklisted(url, bl_urls, bl_hosts):
                continue
            seen.add(url)
            candidates.append(url)
    return candidates


UPDATED_RE = re.compile(r"^Updated: (\d{4}-\d{2}-\d{2})\s*$", re.M)
# Any line that starts like the date line (well-formed or not) is overwritten
# rather than duplicated; a README without one gets a fresh line under the H1.
UPDATED_LINE_RE = re.compile(r"^Updated:.*$", re.M)
TITLE_RE = re.compile(r"^# .*$", re.M)


def readme_updated(text: str) -> str:
    """The well-formed ``Updated: YYYY-MM-DD`` date in a README ("" when absent)."""
    m = UPDATED_RE.search(text)
    return m.group(1) if m else ""


def update_readme(readme: Path, counts: dict[str, int], updated: str) -> None:
    if not readme.exists():
        return
    text = readme.read_text(encoding="utf-8", errors="replace")
    if UPDATED_LINE_RE.search(text):
        text = UPDATED_LINE_RE.sub(f"Updated: {updated}", text, count=1)
    else:
        title = TITLE_RE.search(text)
        if title:
            text = f"{text[:title.end()]}\n\nUpdated: {updated}{text[title.end():]}"
        else:
            text = f"Updated: {updated}\n\n{text}"
    labels = {
        "all": "ALL",
        "best": "BEST",
        "http": "HTTP",
        "https": "HTTPS",
        "udp": "UDP",
        "ip": "IP",
        "ws": "WS",
        "i2p": "I2P",
        "yggdrasil": "Yggdrasil",
        "yggdrasil_ip": "Yggdrasil IP",
    }
    for key, label in labels.items():
        n = counts.get(key, 0)
        text = re.sub(
            rf"^(- \*\*{re.escape(label)}\*\*: )\d+( trackers)$",
            rf"\g<1>{n}\g<2>",
            text,
            flags=re.M,
        )
    readme.write_text(text, encoding="utf-8")


# --------------------------------------------------------------------------- #
# Extra passes
# --------------------------------------------------------------------------- #

LATENCY_FILE = "latency.tsv"
SCRAPE_FILE = "scrape.txt"

# Selection rule for best.txt: the candidates are the trackers that appear in
# at least one upstream "best" list (SOURCES_BEST); in the latency order they
# are then filtered by smoothed RTT and capped, so best.txt stays a short list
# of fast trackers. 0 disables the respective rule. Overridable from the
# environment (the workflows set both explicitly).
BEST_MAX = int(os.environ.get("BEST_MAX", "100"))
BEST_MAX_RTT_MS = float(os.environ.get("BEST_MAX_RTT_MS", "300"))

# Files whose content drives the README's ``Updated:`` line: the published
# lists themselves plus both blacklist files (metadata like latency.tsv is
# deliberately not listed; index.json is derived from these + the same date, so
# it never drives the date on its own).
CONTENT_FILES = (
    *OUTPUT_FILES.values(),
    "all_aria2.txt",
    "best_aria2.txt",
    BLACKLIST_FILE,
    FAILED_FILE,
    SCRAPE_FILE,
)


def content_changed(stage: Path, out: Path) -> bool:
    """True when any staged output file differs from the one currently in out/."""
    for name in CONTENT_FILES:
        new, old = stage / name, out / name
        if new.exists() != old.exists():
            return True
        if new.exists() and new.read_bytes() != old.read_bytes():
            return True
    return False


# Sources whose failure means the run is not trustworthy.
CRITICAL_SOURCES = (
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all.txt",
    "https://raw.githubusercontent.com/xiu2/TrackersListCollection/master/all.txt",
)


def fetch_sources(urls: list[str], ua: str):
    """Fetch every source; returns (texts, [(url, entries)]) for health reporting."""
    texts, stats = [], []
    for url in urls:
        text = fetch(url, ua)
        texts.append(text)
        stats.append((url, len(parse_entries(text))))
    return texts, stats


def sources_healthy(stats: list[tuple[str, int]], max_fail_pct: int = 25) -> bool:
    """False when a critical source is dead or too many sources returned nothing."""
    dead = [url for url, n in stats if n == 0]
    for url in CRITICAL_SOURCES:
        if url in dead:
            print(f"[error] critical source returned 0 trackers: {url}", file=sys.stderr)
            return False
    if stats and len(dead) * 100 > len(stats) * max_fail_pct:
        print(f"[error] {len(dead)}/{len(stats)} sources returned nothing:", file=sys.stderr)
        for url in dead:
            print(f"        - {url}", file=sys.stderr)
        return False
    return True


def parent_domain(host: str) -> str | None:
    """Everything after the first label (tracker.a.com -> a.com).

    None for hosts without a parent (a.com, localhost): those are never
    collapsed, so unrelated trackers sharing a host/IP stay separate.
    """
    if host.count(".") < 2:
        return None
    return host.split(".", 1)[1]


def collapse_duplicates(urls: list[str], workers: int = 32):
    """Drop domain-hosted announces that resolve to the same tracker endpoint.

    Grouping key is (resolved ip, scheme, port, path, parent domain); one URL per
    group is kept (alphabetically first), the rest are reported as duplicates.
    The parent domain keeps unrelated trackers that share a host/IP (shared
    hosting, reverse proxy, Cloudflare) apart: tracker.a.com and alt.a.com
    collapse, tracker.a.com and tracker.b.com never do. IP-literal entries and
    overlay hosts are never collapsed — they are the DNS-free variants.
    Returns (kept, duplicates).
    """
    def group_key(url: str):
        scheme, host, port = split_host_port(url)
        if host is None:
            return None
        if is_ip_literal(host) or is_i2p(host) or is_yggdrasil_host(host) or is_yggdrasil_ip(host):
            return None
        parent = parent_domain(host)
        if parent is None:
            return None
        ip = resolve_ip(host)
        if ip is None:
            return None
        return (ip, scheme, port, url_path(url) or "/", parent)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        keys = list(pool.map(group_key, urls))

    first: dict[tuple, str] = {}
    kept: list[str] = []
    duplicates: list[str] = []
    for url, key in sorted(zip(urls, keys)):
        if key is None:
            kept.append(url)
        elif key in first:
            duplicates.append(url)
        else:
            first[key] = url
            kept.append(url)
    return kept, duplicates


def load_latency(path: Path) -> dict[str, float]:
    state: dict[str, float] = {}
    if not path.exists():
        return state
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            try:
                state[parts[0]] = float(parts[1])
            except ValueError:
                continue
    return state


def update_latency(path: Path, fresh: dict[str, float], today: str, alpha: float = 0.3) -> dict[str, float]:
    """Exponentially smoothed RTT per tracker (latency.tsv: url, ms, last seen)."""
    state = load_latency(path)
    seen: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) >= 3:
                seen[parts[0]] = parts[2]
    for url, ms in fresh.items():
        prev = state.get(url)
        state[url] = round(prev * (1 - alpha) + ms * alpha, 1) if prev is not None else round(ms, 1)
        seen[url] = today

    cutoff = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    rows = sorted((u, state[u], seen.get(u, today)) for u in state if seen.get(u, today) >= cutoff)
    path.write_text("".join(f"{u}\t{ms}\t{d}\n" for u, ms, d in rows), encoding="utf-8")
    return {u: ms for u, ms, _ in rows}


def order_by_latency(urls: list[str], latency: dict[str, float]) -> list[str]:
    """Fastest first; trackers without history go last, alphabetically."""
    known = sorted((u for u in urls if u in latency), key=lambda u: (latency[u], u))
    unknown = sorted(u for u in urls if u not in latency)
    return known + unknown


def select_best(urls: list[str], latency: dict[str, float]) -> list[str]:
    """Best-list selection: RTT threshold, then cap, on the latency-ordered candidates.

    ``urls`` is already ordered fastest-first (order_by_latency). Entries with
    no measured RTT (never probed: ws://, I2P and Yggdrasil hosts) do not pass
    a configured threshold. BEST_MAX_RTT_MS / BEST_MAX of 0 disable the rule.
    """
    selected = list(urls)
    if BEST_MAX_RTT_MS > 0:
        selected = [u for u in selected if u in latency and latency[u] <= BEST_MAX_RTT_MS]
    if BEST_MAX > 0:
        selected = selected[:BEST_MAX]
    return selected


def scrape_pass(urls: list[str], workers: int = 32) -> list[str]:
    http_urls = [u for u in urls if split_host_port(u)[0] in ("http", "https")]
    supported: list[str] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for url, ok in zip(http_urls, pool.map(scrape_supported, http_urls)):
            if ok:
                supported.append(url)
    return supported


def count_urls(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip() and not line.startswith("#"))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--out",
        default=str(Path(__file__).resolve().parent.parent),
        help="directory that holds the list files (default: trackers/)",
    )
    ap.add_argument("--no-verify", action="store_true", help="skip the network checks")
    ap.add_argument(
        "--no-blacklist-update",
        action="store_true",
        help=(
            "keep blacklist.txt and failed.txt exactly as-is "
            "(no upstream merge, no check results recorded)"
        ),
    )
    ap.add_argument(
        "--max-drop-pct",
        type=int,
        default=50,
        help="abort without writing when all.txt would shrink by more than this %% (default 50)",
    )
    ap.add_argument("--allow-mass-drop", action="store_true", help="disable the mass-drop guard")
    ap.add_argument("--workers", type=int, default=32)
    args = ap.parse_args()

    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    # Every output is staged first (inside out/, so os.replace() is atomic) and
    # only swapped in after validate.py accepts the staged tree. A failure
    # leaves the files in out/ untouched. The TemporaryDirectory context removes
    # the staging dir on every exit path (a SIGKILL can still leave one).
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=out) as stage_dir:
        return run(args, out, Path(stage_dir))


def run(args: argparse.Namespace, out: Path, stage: Path) -> int:
    # Inputs validate.py checks next to the generated files (and the previous
    # latency.tsv, whose history update_latency() reads). scrape.txt is only
    # regenerated with verification on, otherwise the old one is carried over.
    carried = ["README.md", BLACKLIST_FILE, FAILED_FILE, LATENCY_FILE]
    if args.no_verify:
        carried.append(SCRAPE_FILE)
    for name in carried:
        if (out / name).exists():
            shutil.copyfile(out / name, stage / name)

    ua = os.environ.get("UA", DEFAULT_UA)
    # Sources can be overridden from the workflow through env vars
    # (newline separated), otherwise the built-in defaults are used.
    all_sources = [u.strip() for u in os.environ.get("SOURCES_ALL", "").splitlines() if u.strip()] or SOURCES_ALL
    best_sources = [u.strip() for u in os.environ.get("SOURCES_BEST", "").splitlines() if u.strip()] or SOURCES_BEST

    # ------------------------------------------------------------------ #
    # Blacklist: curated sections come from upstreams (+ manual edits),
    # the "failed verification: *" sections come from our own checks.
    # ------------------------------------------------------------------ #
    # Curated sections live in blacklist.txt, the CI's own check failures in
    # failed.txt (a missing failed.txt simply means "no previous failures").
    # Anything that still sits under a "failed verification: *" header in
    # blacklist.txt (pre-split legacy file) is treated as a previous failure.
    bl_entries = load_blacklist(out / BLACKLIST_FILE)
    existing_curated, stray_failed = split_blacklist(bl_entries)
    existing_failed = load_blacklist(out / FAILED_FILE)
    for url, reason in stray_failed.items():
        existing_failed.setdefault(url, reason)

    updating = not args.no_blacklist_update
    curated = (
        refresh_blacklist_curated(existing_curated, ua, fetch_sources=True)
        if updating
        else dict(existing_curated)
    )
    # A curated entry always wins over an earlier check failure.
    for url in list(existing_failed):
        if url in curated:
            del existing_failed[url]

    _, bl_hosts = blacklist_bans(curated)

    # Everything that failed a check last run, the upstream "unreachable"
    # section and the duplicate entries are re-probed: alive -> back into the
    # lists, dead -> stays banned. The rest of the curated blacklist is
    # permanent.
    rechecking = updating and not args.no_verify
    recheckable = {u for u, r in curated.items() if r in RECHECK_REASONS}
    permanent_curated = {u: r for u, r in curated.items() if r not in RECHECK_REASONS}
    recheck = sorted(recheckable | set(existing_failed)) if rechecking else []
    # Everything that will be probed in the recheck pass stays out of the
    # candidate pool so each URL is verified exactly once; when nothing is
    # re-probed, the re-checkable curated entries and the previous failures
    # simply stay banned.
    ban_for_candidates = set(permanent_curated) | (
        set(recheck) if rechecking else (recheckable | set(existing_failed))
    )

    timer = time.monotonic()
    all_texts, all_stats = fetch_sources(all_sources, ua)
    best_texts, best_stats = fetch_sources(best_sources, ua)
    print(f"Fetch sources: {time.monotonic() - timer:.1f}s")
    for url, n in all_stats + best_stats:
        print(f"  {n:5d}  {url}")
    if not args.no_verify and not sources_healthy(all_stats + best_stats):
        return 1

    all_candidates = build_set(all_texts, ban_for_candidates, bl_hosts)
    best_candidates = build_set(best_texts, ban_for_candidates, bl_hosts)
    print(f"Candidates: all={len(all_candidates)} best={len(best_candidates)}")

    timer = time.monotonic()
    if args.no_verify:
        all_valid = sorted(all_candidates)
        failed_all: dict[str, str] = {}
        recheck_failed: dict[str, str] = existing_failed if updating else {}
        dropped = {"dns": 0, "tcp": 0, "tls": 0, "http": 0, "udp": 0}
        resurrected: list[str] = []
        rtts: dict[str, float] = {}
    else:
        ok_all, failed_all, rtts = verify(all_candidates, workers=args.workers)
        ok_recheck, recheck_failed, recheck_rtts = (
            verify(recheck, workers=args.workers) if recheck else ([], {}, {})
        )
        rtts.update(recheck_rtts)
        all_valid = sorted(set(ok_all) | set(ok_recheck))
        dropped = count_reasons(failed_all)
        resurrected = sorted(ok_recheck)
    print(f"Verify: {time.monotonic() - timer:.1f}s")

    print(f"After verification: all={len(all_valid)} "
          f"(dropped dns={dropped['dns']} tcp={dropped['tcp']} tls={dropped['tls']} "
          f"http={dropped['http']} udp={dropped['udp']})")
    if recheck:
        print(f"Re-checked {len(recheck)} banned trackers: alive again={len(resurrected)} "
              f"still failing={len(recheck_failed)}")

    # ------------------------------------------------------------------ #
    # Duplicates + latency ordering + scrape support
    # ------------------------------------------------------------------ #
    timer = time.monotonic()
    if not args.no_verify:
        all_valid, duplicate_urls = collapse_duplicates(all_valid, workers=args.workers)
        if duplicate_urls:
            print(f"Duplicate endpoints collapsed: {len(duplicate_urls)}")
    else:
        duplicate_urls = []
    print(f"Duplicate collapse: {time.monotonic() - timer:.1f}s")

    timer = time.monotonic()
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    latency = update_latency(stage / LATENCY_FILE, {u: rtts[u] for u in all_valid if u in rtts}, today)
    all_valid = order_by_latency(all_valid, latency)
    print(f"Latency order: {time.monotonic() - timer:.1f}s")

    best_valid = select_best([u for u in all_valid if u in set(best_candidates)], latency)
    print(f"Best selection: {len(best_valid)} trackers "
          f"(cap={BEST_MAX or 'none'}, max rtt={f'{BEST_MAX_RTT_MS:g} ms' if BEST_MAX_RTT_MS else 'none'})")

    scrape_urls: list[str] = []
    timer = time.monotonic()
    if not args.no_verify:
        scrape_urls = order_by_latency(scrape_pass(all_valid, workers=args.workers), latency)
        write_lines(stage / SCRAPE_FILE, scrape_urls)
        print(f"Scrape supported: {len(scrape_urls)}")
    print(f"Scrape pass: {time.monotonic() - timer:.1f}s")

    # ------------------------------------------------------------------ #
    # Mass-drop guard: never publish a list that collapsed because of a bad run
    # ------------------------------------------------------------------ #
    previous = count_urls(out / "all.txt")
    if previous >= 50 and not args.allow_mass_drop:
        floor = previous * (100 - args.max_drop_pct) / 100
        if len(all_valid) < floor:
            print(
                f"[error] mass drop: all.txt {previous} -> {len(all_valid)} "
                f"(below {args.max_drop_pct}% threshold {floor:.0f}); nothing written. "
                f"Use --allow-mass-drop to override.",
                file=sys.stderr,
            )
            return 1

    # ------------------------------------------------------------------ #
    # Blacklist output into the staging dir: permanent curated entries,
    # fresh check results + re-checkable curated entries. Duplicates collapsed
    # in this run are never persisted: they are re-derived from the sources
    # every run (alive ones come back through the recheck).
    # ------------------------------------------------------------------ #
    timer = time.monotonic()
    if rechecking:
        # Re-probed entries: alive ones are back in the lists, dead ones land in
        # failed.txt under their fresh check reason.
        failed_out = {
            url: f"failed verification: {reason}"
            for url, reason in {**failed_all, **recheck_failed}.items()
            # Permanent curated entries outrank a check failure; re-checkable
            # ones that failed recheck land under failed verification.
            if url not in permanent_curated
        }
        curated_out = dict(permanent_curated)
    else:
        # Nothing was re-probed: the previous failures and the curated
        # re-checkable entries stay exactly as they are, each in its own file.
        failed_out = dict(existing_failed)
        curated_out = dict(curated)

    if updating:
        write_blacklist(stage / BLACKLIST_FILE, curated_out)
        write_blacklist(stage / FAILED_FILE, failed_out)
    elif not (stage / FAILED_FILE).exists():
        # --no-blacklist-update: the carried copies are published byte for byte
        # (no re-sort, no canonical headers, no diff); only a missing failed.txt
        # is created empty so validate.py still finds the file.
        write_blacklist(stage / FAILED_FILE, {})
    print(f"Blacklist: {len(curated_out)} curated urls ({blacklist_summary(curated_out)})")
    print(f"Failed: {len(failed_out)} urls ({blacklist_summary(failed_out)})")

    # ------------------------------------------------------------------ #
    # Protocol lists
    # ------------------------------------------------------------------ #
    groups: dict[str, list[str]] = {k: [] for k in OUTPUT_FILES}
    groups["all"] = all_valid
    groups["best"] = best_valid
    for url in all_valid:
        for cat in classify(url):
            groups[cat].append(url)

    for key, filename in OUTPUT_FILES.items():
        write_lines(stage / filename, groups[key])
    write_aria2(stage / "all_aria2.txt", groups["all"])
    write_aria2(stage / "best_aria2.txt", groups["best"])

    # Only bump "Updated:" when the published lists changed, so a run that
    # changes nothing produces no README diff.
    updated = today
    if not content_changed(stage, out) and (stage / "README.md").exists():
        previous_text = (stage / "README.md").read_text(encoding="utf-8", errors="replace")
        updated = readme_updated(previous_text) or today
    update_readme(stage / "README.md", {k: len(v) for k, v in groups.items()}, updated)
    write_index(
        stage / INDEX_FILE,
        updated,
        len(curated_out),
        len(failed_out),
        {k: len(v) for k, v in groups.items()},
    )
    print(f"Write: {time.monotonic() - timer:.1f}s")

    # ------------------------------------------------------------------ #
    # Validate the staged tree (subprocess: validate imports us), then swap
    # the files into out/ atomically. A failure leaves out/ untouched.
    # ------------------------------------------------------------------ #
    validator = Path(__file__).resolve().parent / "validate.py"
    result = subprocess.run(
        [sys.executable, str(validator), "--root", str(stage)],
        capture_output=True,
        text=True,
    )
    if result.stdout.strip():
        print(result.stdout.strip())
    if result.returncode != 0:
        print(result.stderr.strip() or "validation failed", file=sys.stderr)
        print("[error] validation failed: nothing written, out/ left untouched", file=sys.stderr)
        return 1
    # Swap the staged files in, keeping a backup of the ones being replaced so
    # a failure halfway through can be rolled back. The backup lives outside
    # out/ (it is a temporary dir, no repo cruft if the process dies).
    staged = [p for p in sorted(stage.iterdir()) if p.is_file()]
    with tempfile.TemporaryDirectory(prefix="trackers-backup-") as backup_dir:
        backup = Path(backup_dir)
        replaced = {p.name for p in staged if (out / p.name).exists()}
        for name in replaced:
            shutil.copyfile(out / name, backup / name)
        try:
            for path in staged:
                os.replace(path, out / path.name)
        except OSError as exc:
            print(f"[error] publish failed: {exc}; restoring the previous files", file=sys.stderr)
            for path in staged:
                target = out / path.name
                try:
                    if path.name in replaced:
                        shutil.copyfile(backup / path.name, target)
                    else:
                        target.unlink(missing_ok=True)
                except OSError as restore_exc:
                    print(f"[warn] could not restore {target.name}: {restore_exc}", file=sys.stderr)
            return 1
    published = len(staged)
    print(
        f"Published {published} files (blacklist={len(curated_out)} curated, "
        f"failed={len(failed_out)}, updated={updated})"
    )

    for key in OUTPUT_FILES:
        print(f"{key:14s} {len(groups[key]):4d}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
