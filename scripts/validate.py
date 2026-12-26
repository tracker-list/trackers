#!/usr/bin/env python3
"""Repo-level assertions run by the CI before anything is committed.

Checks the generated files are internally consistent:
  * blank-line layout on every list / blacklist / scrape file
  * aria2 files equal their comma-joined source list
  * best.txt is a subset of all.txt and all.txt is the union of the protocol files
  * README counts match the files
  * blacklist: only "# problem" headers + URLs, headers in SECTION_ORDER,
    every URL under a header, no duplicate URLs, nothing blacklisted leaked
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from update_trackers import OUTPUT_FILES, SCRAPE_FILE, SECTION_ORDER, split_host_port  # noqa: E402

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


def main() -> int:
    lists: dict[str, list[str]] = {}
    for key, filename in OUTPUT_FILES.items():
        urls = read_block_file(ROOT / filename)
        lists[key] = urls
        if not urls:
            fail(f"{filename}: empty")
        for url in urls:
            if not is_url(url):
                fail(f"{filename}: not a tracker URL: {url!r}")
        if len(set(urls)) != len(urls):
            fail(f"{filename}: duplicate entries")

    # scrape.txt is optional metadata but must keep the layout when present
    scrape_path = ROOT / SCRAPE_FILE
    if scrape_path.exists():
        for url in read_block_file(scrape_path):
            if not is_url(url):
                fail(f"{SCRAPE_FILE}: not a tracker URL: {url!r}")

    # aria2 single-line variants
    for key in ("all", "best"):
        aria = ROOT / f"{key}_aria2.txt"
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

    # README counts
    readme = ROOT / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        for key, label in README_LABELS.items():
            marker = f"- **{label}**: {len(lists[key])} trackers"
            if marker not in text:
                fail(f"README.md: count for {label} is stale (expected {marker!r})")

    # blacklist
    seen_urls: set[str] = set()
    bl_path = ROOT / "blacklist.txt"
    if not bl_path.exists():
        fail("blacklist.txt: missing")
    else:
        lines = bl_path.read_text(encoding="utf-8", errors="replace").splitlines()
        current = None
        header_rank = -1
        for i, raw in enumerate(lines, start=1):
            line = raw.strip()
            if not line:
                continue
            if line.startswith("#"):
                current = line.lstrip("#").strip()
                if current not in SECTION_ORDER:
                    fail(f"blacklist.txt: line {i}: unknown section {current!r}")
                else:
                    rank = SECTION_ORDER.index(current)
                    if rank < header_rank:
                        fail(f"blacklist.txt: line {i}: section {current!r} is out of order")
                    header_rank = max(header_rank, rank)
                continue
            if current is None:
                fail(f"blacklist.txt: line {i}: URL before any section header")
            if not is_url(line):
                fail(f"blacklist.txt: line {i}: not a tracker URL: {line!r}")
            if line in seen_urls:
                fail(f"blacklist.txt: duplicate entry {line!r}")
            seen_urls.add(line)
        if not header_rank >= 0:
            fail("blacklist.txt: no section headers")
        leaked = sorted(all_set & seen_urls)
        if leaked:
            fail(f"blacklist.txt: {len(leaked)} blacklisted trackers leaked into all.txt (e.g. {leaked[0]})")

    if errors:
        for err in errors:
            print(f"::error::{err}")
        print(f"Validation failed with {len(errors)} error(s)", file=sys.stderr)
        return 1

    print(
        "Lists OK: "
        + " ".join(f"{k}={len(v)}" for k, v in lists.items())
        + f" blacklist={len(seen_urls)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
