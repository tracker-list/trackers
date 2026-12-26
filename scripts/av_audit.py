#!/usr/bin/env python3
"""Antivirus / reputation audit of the tracker hosts in the published lists.

Queries VirusTotal (domain / IP report) and Google Safe Browsing for every host
in all.txt, caches the verdicts in av_cache.tsv and writes the result into
blacklist.txt:

  * malicious verdict  -> '# detected by antivirus software'  (host-wide ban)
  * suspicious verdict -> '# suspicious'                      (host-wide ban)
  * clean              -> the host's entries are removed from those two sections
                          again (unless an upstream blacklist also lists them)

The audit is cache-driven, so a weekly run (the workflow fires every Monday)
only re-checks hosts whose verdict is older than AV_TTL_DAYS. VirusTotal's
public API allows 4 requests/minute, so lookups are paced (VT_MIN_INTERVAL,
default 15s) and capped per run (VT_MAX_LOOKUPS, default 30). Google Safe
Browsing answers the whole list in one POST.

Secrets (env):
    VIRUSTOTAL_API_KEY   VirusTotal API key (x-apikey)
    GSB_API_KEY          Google Safe Browsing API key

Without keys the script does nothing and exits 0.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_trackers import (  # noqa: E402
    BLACKLIST_FILE,
    FAILED_FILE,
    blacklist_summary,
    load_blacklist,
    refresh_blacklist_curated,
    split_host_port,
    split_blacklist,
    write_blacklist,
)

ROOT = Path(__file__).resolve().parent.parent
CACHE_FILE = "av_cache.tsv"
CACHE_TTL_DAYS = int(os.environ.get("AV_TTL_DAYS", "7"))
VT_MIN_INTERVAL = float(os.environ.get("VT_MIN_INTERVAL", "15"))
VT_MAX_LOOKUPS = int(os.environ.get("VT_MAX_LOOKUPS", "30"))
VT_MALICIOUS_MIN = int(os.environ.get("VT_MALICIOUS_MIN", "2"))
VT_SUSPICIOUS_MIN = int(os.environ.get("VT_SUSPICIOUS_MIN", "3"))

MALICIOUS = "detected by antivirus software"
SUSPICIOUS = "suspicious"
CLEAN = "clean"
UNKNOWN = "unknown"


# --------------------------------------------------------------------------- #
# Cache: host -> (status, source, checked date)
# --------------------------------------------------------------------------- #


def load_cache(path: Path) -> dict[str, dict[str, str]]:
    cache: dict[str, dict[str, str]] = {}
    if not path.exists():
        return cache
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        host, status, source, checked = parts[0], parts[1], parts[2], parts[3]
        cache[host] = {"status": status, "source": source, "checked": checked}
    return cache


def save_cache(path: Path, cache: dict[str, dict[str, str]]) -> None:
    lines = [
        f"{host}\t{v['status']}\t{v['source']}\t{v['checked']}"
        for host, v in sorted(cache.items())
    ]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


PROGRESS_FILE = "av_progress.txt"


def write_progress(path: Path, host_urls: dict[str, list[str]], cache: dict[str, dict[str, str]], today: str) -> None:
    """Human-readable progress snapshot, committed with the cache after every run."""
    total = len(host_urls)
    checked = sum(1 for h in host_urls if h in cache)
    pending = total - checked
    malicious = sum(1 for h in host_urls if cache.get(h, {}).get("status") == MALICIOUS)
    suspicious = sum(1 for h in host_urls if cache.get(h, {}).get("status") == SUSPICIOUS)
    path.write_text(
        f"updated: {today}\n"
        f"checked: {checked}/{total} hosts\n"
        f"pending: {pending}\n"
        f"flagged malicious: {malicious}\n"
        f"flagged suspicious: {suspicious}\n",
        encoding="utf-8",
    )


def cache_stale(entry: dict[str, str], today: str, ttl_days: int) -> bool:
    checked = entry.get("checked", "")
    if not checked:
        return True
    cutoff = (datetime.strptime(today, "%Y-%m-%d") - timedelta(days=ttl_days)).strftime("%Y-%m-%d")
    return checked < cutoff


# --------------------------------------------------------------------------- #
# Lookups
# --------------------------------------------------------------------------- #


def http_json(url: str, headers: dict[str, str], data: bytes | None = None, timeout: float = 20.0):
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        try:
            return err.code, json.loads(body)
        except ValueError:
            return err.code, {}
    except (OSError, ValueError):
        return 0, {}


def vt_lookup(host: str, api_key: str) -> tuple[str, str]:
    """VirusTotal verdict for a host or IP literal -> (status, source)."""
    if ":" in host:
        path = f"/api/v3/ip_addresses/{urllib.parse.quote(host, safe='')}"
    elif host.replace(".", "").isdigit():
        path = f"/api/v3/ip_addresses/{host}"
    else:
        path = f"/api/v3/domains/{host}"
    code, data = http_json(
        f"https://www.virustotal.com{path}",
        {"x-apikey": api_key, "Accept": "application/json", "User-Agent": "tracker-list/av-audit"},
    )
    if code == 404:
        return CLEAN, "virustotal:notfound"
    if code != 200:
        print(f"[warn] VirusTotal {code} for {host}", file=sys.stderr)
        return UNKNOWN, f"virustotal:http{code}"
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}) or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    source = f"virustotal:{malicious}m/{suspicious}s"
    if malicious >= VT_MALICIOUS_MIN:
        return MALICIOUS, source
    if malicious + suspicious >= VT_SUSPICIOUS_MIN:
        return SUSPICIOUS, source
    return CLEAN, source


def gsb_lookup(hosts: list[str], api_key: str) -> dict[str, str]:
    """Google Safe Browsing verdicts for a batch of hosts -> {host: status}."""
    if not hosts:
        return {}
    entries = [{"url": f"http://{h}/"} for h in hosts[:500]]
    body = json.dumps(
        {
            "client": {"clientId": "tracker-list", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": entries,
            },
        }
    ).encode()
    code, data = http_json(
        f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}",
        {"Content-Type": "application/json", "User-Agent": "tracker-list/av-audit"},
        data=body,
    )
    if code != 200:
        print(f"[warn] Safe Browsing {code}", file=sys.stderr)
        return {}
    found: dict[str, str] = {}
    for match in data.get("matches", []) or []:
        url = match.get("threat", {}).get("url", "")
        host = urllib.parse.urlparse(url).hostname or ""
        if host:
            found[host] = match.get("threatType", "THREAT")
    return found


# --------------------------------------------------------------------------- #
# Blacklist integration
# --------------------------------------------------------------------------- #


def hosts_in_lists(path: Path) -> dict[str, list[str]]:
    """host -> announce URLs currently published in all.txt."""
    mapping: dict[str, list[str]] = {}
    if not path.exists():
        return mapping
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        url = line.strip()
        if not url:
            continue
        _, host, _ = split_host_port(url)
        if host:
            mapping.setdefault(host, []).append(url)
    return mapping


def update_blacklist_for_hosts(cache: dict[str, dict[str, str]], host_urls: dict[str, list[str]],
                               bl_path: Path, ua: str) -> dict[str, str]:
    """Apply the cached verdicts to the curated blacklist.txt (AV + suspicious sections).

    Only the curated sections of blacklist.txt are read and rewritten. Older
    layouts kept ``failed verification: *`` entries in that file too: those are
    migrated into failed.txt instead of being dropped.
    """
    curated, stray_failed = split_blacklist(load_blacklist(bl_path))
    if stray_failed:
        failed_path = bl_path.with_name(FAILED_FILE)
        failed = load_blacklist(failed_path)
        for url, reason in stray_failed.items():
            failed.setdefault(url, reason)
        write_blacklist(failed_path, failed)

    # Entries coming from the upstream blacklists are never removed here. When
    # the merge came back empty the upstream fetch failed: nothing is protected
    # then, so skip the removal pass entirely rather than dropping curated bans.
    upstream = refresh_blacklist_curated({}, ua, fetch_sources=True)
    protected = {u for u, r in upstream.items() if r in (MALICIOUS, SUSPICIOUS)} if upstream else None
    if protected is None:
        print(
            "[warn] upstream blacklist fetch failed: keeping the curated AV/suspicious entries",
            file=sys.stderr,
        )
    else:
        # Remove an audit-managed ban only when the cached verdict is no longer
        # a ban (clean/unknown). While the verdict is still malicious/suspicious
        # the entry stays: hosts that drop out of all.txt are not re-added by
        # the loop below, so deleting them here would republish the host.
        for url, reason in list(curated.items()):
            if reason not in (MALICIOUS, SUSPICIOUS):
                continue
            if url in protected:
                continue
            _, host, _ = split_host_port(url)
            status = cache.get(host, {}).get("status")
            if status is None:
                continue  # not managed by this script (upstream lists, hand edits)
            if status in (MALICIOUS, SUSPICIOUS):
                continue  # still banned: keep the curated entry
            del curated[url]

    flagged = 0
    for host, urls in host_urls.items():
        status = cache.get(host, {}).get("status")
        if status not in (MALICIOUS, SUSPICIOUS):
            continue
        flagged += 1
        for url in urls:
            curated.setdefault(url, status)

    final = dict(curated)
    write_blacklist(bl_path, final)
    print(f"Blacklisted hosts flagged by the audit: {flagged}")
    print(f"Blacklist: {len(final)} curated urls ({blacklist_summary(final)})")
    return final


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def main() -> int:
    vt_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    gsb_key = os.environ.get("GSB_API_KEY", "").strip()
    if not vt_key and not gsb_key:
        print("No VIRUSTOTAL_API_KEY / GSB_API_KEY set - antivirus audit skipped.")
        return 0

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    cache_path = ROOT / CACHE_FILE
    bl_path = ROOT / BLACKLIST_FILE
    cache = load_cache(cache_path)
    host_urls = hosts_in_lists(ROOT / "all.txt")
    print(f"Hosts in all.txt: {len(host_urls)}; cached verdicts: {len(cache)}")

    # Hosts to (re)check: unknown first, then the stalest ones, capped.
    pending = [h for h in host_urls if h not in cache or cache_stale(cache[h], today, CACHE_TTL_DAYS)]
    pending.sort(key=lambda h: (cache.get(h, {}).get("checked", ""), h))

    if gsb_key:
        verdicts = gsb_lookup(pending, gsb_key)
        for host, threat in verdicts.items():
            cache[host] = {"status": MALICIOUS, "source": f"safebrowsing:{threat}", "checked": today}
        print(f"Safe Browsing: checked {min(len(pending), 500)} hosts, {len(verdicts)} flagged")

    if vt_key:
        # Hosts Safe Browsing already flagged today keep the stronger verdict.
        remaining = [h for h in pending if cache.get(h, {}).get("checked") != today]
        lookups = errors = 0
        for host in remaining:
            if lookups >= VT_MAX_LOOKUPS:
                print(f"VirusTotal: cap of {VT_MAX_LOOKUPS} lookups reached for this run")
                break
            if errors >= 5:
                print("VirusTotal: too many errors, stopping this run")
                break
            if lookups:
                time.sleep(VT_MIN_INTERVAL)  # public API: 4 requests/minute
            status, source = vt_lookup(host, vt_key)
            lookups += 1
            if status == UNKNOWN:
                errors += 1  # transient error (rate limit, 5xx): retried next run
                continue
            cache[host] = {"status": status, "source": source, "checked": today}
            save_cache(cache_path, cache)  # checkpoint after every lookup
            write_progress(ROOT / PROGRESS_FILE, host_urls, cache, today)
        print(f"VirusTotal: {lookups} lookups")
    else:
        # only Safe Browsing ran: mark the still-unknown hosts so they are not
        # retried over and over without a VT key
        for host in pending:
            if host not in cache:
                cache[host] = {"status": CLEAN, "source": "safebrowsing:none", "checked": today}

    save_cache(cache_path, cache)
    write_progress(ROOT / PROGRESS_FILE, host_urls, cache, today)

    ua = os.environ.get("UA", "Mozilla/5.0")
    update_blacklist_for_hosts(cache, host_urls, bl_path, ua)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
