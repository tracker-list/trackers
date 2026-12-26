#!/usr/bin/env python3
"""Repo-level assertions run by the CI before anything is committed.

Checks the generated files are internally consistent:
  * blank-line layout on every list / blacklist / scrape file
  * aria2 files equal their comma-joined source list
  * best.txt is a subset of all.txt and all.txt is the union of the protocol files
  * README counts match the files
  * index.json: valid JSON, documented keys in order, counts and `updated` match
    the list files / blacklist files / the README's ``Updated:`` line
  * blacklist.txt: only curated "# problem" headers (in SECTION_ORDER) + URLs,
    every URL under a header, no duplicate URLs, nothing leaked into all.txt
    (an empty file is valid: every curated entry can be re-checked and alive)
  * failed.txt: exists (it may be empty), only "# failed verification: *" headers
    (in SECTION_ORDER) + URLs, same layout/URL checks
  * no URL appears in both blacklist.txt and failed.txt
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_trackers import (  # noqa: E402
    BEST_MAX,
    BEST_MAX_RTT_MS,
    BLACKLIST_FILE,
    FAILED_FILE,
    FAILED_PREFIX,
    INDEX_FILE,
    LATENCY_FILE,
    OUTPUT_FILES,
    SCRAPE_FILE,
    SECTION_ORDER,
    load_latency,
    readme_updated,
    split_host_port,
)

PROTOCOL_KEYS = ["http", "https", "udp", "ws", "i2p", "yggdrasil", "yggdrasil_ip"]
README_LABELS = {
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
# index.json schema (README): top-level keys, nested key orders.
INDEX_TOP_KEYS = ["updated", "blacklist", "counts"]
INDEX_BLACKLIST_KEYS = ["curated", "failed"]
INDEX_COUNT_KEYS = list(OUTPUT_FILES)  # all, best, http, https, udp, ip, ws, i2p, ...
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

errors: list[str] = []


def fail(msg: str) -> None:
    errors.append(msg)


def read_block_file(path: Path) -> list[str]:
    """Read a blank-line separated file, asserting the layout."""
    if not path.exists():
        fail(f"{path.name}: missing")
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    urls: list[str] = []
    for i, line in enumerate(lines):
        if i % 2 == 0:
            if not line.strip():
                fail(f"{path.name}: line {i + 1} should hold an entry")
            else:
                urls.append(line.strip())
        elif line.strip():
            fail(f"{path.name}: line {i + 1} should be blank (blank-line layout broken)")
    return urls


def is_url(line: str) -> bool:
    return "://" in line and split_host_port(line)[1] is not None


def read_sectioned(path: Path, kind: str) -> set[str]:
    """Read a sectioned blacklist file, asserting layout + section rules.

    ``kind`` is "curated" (blacklist.txt: curated sections only) or "failed"
    (failed.txt: ``failed verification: *`` sections only). Both files may be
    empty: ``write_blacklist({})`` produces an empty file, which simply means
    zero entries.

    Layout is the one ``write_blacklist()`` produces: one entry per odd line,
    blank lines in between (``# problem`` / blank / url / blank / url / ...).
    Returns the set of URLs found (empty when the file is missing/invalid).
    """
    name = path.name
    if not path.exists():
        fail(f"{name}: missing")
        return set()
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not any(raw.strip() for raw in lines):
        return set()  # empty blacklist: zero entries, nothing to check
    urls: set[str] = set()
    current = None
    header_rank = -1
    for i, raw in enumerate(lines, start=1):
        line = raw.strip()
        if i % 2 == 0:
            if line:
                fail(f"{name}: line {i} should be blank (blank-line layout broken)")
            continue
        if not line:
            fail(f"{name}: line {i} should hold a section header or a URL")
            continue
        if line.startswith("#"):
            section = line.lstrip("#").strip()
            if section not in SECTION_ORDER:
                fail(f"{name}: line {i}: unknown section {section!r}")
            else:
                if kind == "curated" and section.startswith(FAILED_PREFIX):
                    fail(
                        f"{name}: line {i}: {section!r} is a CI check failure and belongs "
                        f"in {FAILED_FILE}, not {name}"
                    )
                if kind == "failed" and not section.startswith(FAILED_PREFIX):
                    fail(
                        f"{name}: line {i}: curated section {section!r} is not allowed in "
                        f"{name} (it belongs in {BLACKLIST_FILE})"
                    )
                rank = SECTION_ORDER.index(section)
                if rank < header_rank:
                    fail(f"{name}: line {i}: section {section!r} is out of order")
                header_rank = max(header_rank, rank)
            current = section
            continue
        if current is None:
            fail(f"{name}: line {i}: URL before any section header")
        if not is_url(line):
            fail(f"{name}: line {i}: not a tracker URL: {line!r}")
        if line in urls:
            fail(f"{name}: duplicate entry {line!r}")
        urls.add(line)
    if kind == "curated" and header_rank < 0:
        fail(f"{name}: no section headers")
    return urls


def check_index(root: Path, lists: dict[str, list[str]], curated: set[str],
                failed: set[str], readme_date: str) -> None:
    """index.json: documented schema (keys + order) and counts matching the files."""
    path = root / INDEX_FILE
    if not path.exists():
        fail(f"{INDEX_FILE}: missing (it is written by every generator run)")
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except ValueError as exc:
        fail(f"{INDEX_FILE}: invalid JSON ({exc})")
        return
    if not isinstance(data, dict):
        fail(f"{INDEX_FILE}: top level must be a JSON object")
        return

    if list(data) != INDEX_TOP_KEYS:
        fail(f"{INDEX_FILE}: keys must be {INDEX_TOP_KEYS} (got {list(data)})")

    updated = data.get("updated")
    if not isinstance(updated, str) or not DATE_RE.match(updated):
        fail(f"{INDEX_FILE}: 'updated' must be a YYYY-MM-DD date string (got {updated!r})")
    elif readme_date and updated != readme_date:
        fail(f"{INDEX_FILE}: 'updated' is {updated!r} but README says {readme_date!r}")

    block = data.get("blacklist")
    if not isinstance(block, dict):
        fail(f"{INDEX_FILE}: 'blacklist' must be an object")
    else:
        if list(block) != INDEX_BLACKLIST_KEYS:
            fail(f"{INDEX_FILE}: blacklist keys must be {INDEX_BLACKLIST_KEYS} (got {list(block)})")
        expected = {"curated": len(curated), "failed": len(failed)}
        for key in INDEX_BLACKLIST_KEYS:
            got = block.get(key)
            if got != expected[key]:
                fail(
                    f"{INDEX_FILE}: blacklist.{key} is {got!r}, expected {expected[key]} "
                    f"(entries in {'blacklist.txt' if key == 'curated' else 'failed.txt'})"
                )

    block = data.get("counts")
    if not isinstance(block, dict):
        fail(f"{INDEX_FILE}: 'counts' must be an object")
    else:
        if list(block) != INDEX_COUNT_KEYS:
            fail(f"{INDEX_FILE}: counts keys must be {INDEX_COUNT_KEYS} (got {list(block)})")
        for key in INDEX_COUNT_KEYS:
            got = block.get(key)
            if got != len(lists[key]):
                fail(f"{INDEX_FILE}: counts.{key} is {got!r}, expected {len(lists[key])}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--root",
        default=str(ROOT),
        help="directory holding the generated files (default: repo root)",
    )
    root = Path(ap.parse_args().root).resolve()

    lists: dict[str, list[str]] = {}
    for key, filename in OUTPUT_FILES.items():
        urls = read_block_file(root / filename)
        lists[key] = urls
        # Only all.txt must be non-empty: a protocol list with no tracker of
        # that kind yet (e.g. ws.txt) is valid.
        if key == "all" and not urls:
            fail(f"{filename}: empty")
        for url in urls:
            if not is_url(url):
                fail(f"{filename}: not a tracker URL: {url!r}")
        if len(set(urls)) != len(urls):
            fail(f"{filename}: duplicate entries")

    # scrape.txt is optional metadata but must keep the layout when present
    scrape_path = root / SCRAPE_FILE
    if scrape_path.exists():
        for url in read_block_file(scrape_path):
            if not is_url(url):
                fail(f"{SCRAPE_FILE}: not a tracker URL: {url!r}")

    # aria2 single-line variants
    for key in ("all", "best"):
        aria = root / f"{key}_aria2.txt"
        if not aria.exists():
            fail(f"{aria.name}: missing")
            continue
        content = aria.read_text(encoding="utf-8")
        if content.count("\n") != 1 or not content.endswith("\n"):
            fail(f"{aria.name}: must be exactly one line")
        if content.rstrip("\n") != ",".join(lists[key]):
            fail(f"{aria.name}: out of sync with {key}.txt")

    # best ⊆ all
    all_set = set(lists["all"])
    missing = sorted(set(lists["best"]) - all_set)
    if missing:
        fail(f"best.txt: {len(missing)} entries are not in all.txt (e.g. {missing[0]})")

    # best selection rule (update_trackers.select_best): entries keep the all.txt
    # order (best.txt is a subsequence), the list is capped at BEST_MAX and every
    # entry must have a measured RTT <= BEST_MAX_RTT_MS; 0 disables the rule.
    all_order = {u: i for i, u in enumerate(lists["all"])}
    best_pos = [all_order[u] for u in lists["best"] if u in all_order]
    if best_pos != sorted(best_pos):
        fail("best.txt: entries are not in all.txt order")
    if BEST_MAX > 0 and len(lists["best"]) > BEST_MAX:
        fail(f"best.txt: {len(lists['best'])} entries exceed the cap BEST_MAX={BEST_MAX}")
    if BEST_MAX_RTT_MS > 0:
        latency = load_latency(root / LATENCY_FILE)
        over = [u for u in lists["best"] if u not in latency or latency[u] > BEST_MAX_RTT_MS]
        if over:
            fail(f"best.txt: {len(over)} entries exceed BEST_MAX_RTT_MS={BEST_MAX_RTT_MS:g} ms "
                 f"or have no measured RTT (e.g. {over[0]})")

    # all == union of the protocol files (ip.txt is an overlay subset)
    union: set[str] = set()
    for key in PROTOCOL_KEYS:
        union.update(lists[key])
    if union != all_set:
        extra = sorted(all_set - union)
        absent = sorted(union - all_set)
        fail(f"all.txt != union(http, https, udp, ws, i2p, yggdrasil, yggdrasil_ip): "
             f"not in any file={len(extra)}, in file not in all={len(absent)}")

    # ip.txt must be a subset of all.txt
    if not set(lists["ip"]) <= all_set:
        fail("ip.txt: contains entries not in all.txt")

    # README counts + the "Updated:" date index.json must mirror
    readme_date = ""
    readme = root / "README.md"
    if not readme.exists():
        fail("README.md: missing")
    else:
        text = readme.read_text(encoding="utf-8", errors="replace")
        readme_date = readme_updated(text)
        if not readme_date:
            fail("README.md: no well-formed 'Updated: YYYY-MM-DD' line")
        for key, label in README_LABELS.items():
            marker = f"- **{label}**: {len(lists[key])} trackers"
            if marker not in text:
                fail(f"README.md: count for {label} is stale (expected {marker!r})")

    # blacklist.txt (curated) + failed.txt (CI check failures)
    curated = read_sectioned(root / BLACKLIST_FILE, "curated")
    failed = read_sectioned(root / FAILED_FILE, "failed")
    both = sorted(curated & failed)
    if both:
        fail(f"blacklist.txt / failed.txt: {len(both)} urls appear in both files (e.g. {both[0]})")
    for name, urls in ((BLACKLIST_FILE, curated), (FAILED_FILE, failed)):
        leaked = sorted(all_set & urls)
        if leaked:
            fail(f"{name}: {len(leaked)} blacklisted trackers leaked into all.txt (e.g. {leaked[0]})")

    # index.json: documented schema + counts mirroring the files above
    check_index(root, lists, curated, failed, readme_date)

    if errors:
        for err in errors:
            print(f"::error::{err}")
        print(f"Validation failed with {len(errors)} error(s)", file=sys.stderr)
        return 1

    print(
        "Lists OK: "
        + " ".join(f"{k}={len(v)}" for k, v in lists.items())
        + f" blacklist={len(curated)} failed={len(failed)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
