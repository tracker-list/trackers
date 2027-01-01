# trackers

Updated: 2027-01-01

- **ALL**: 328 trackers
- **BEST**: 100 trackers
- **HTTP**: 82 trackers
- **HTTPS**: 32 trackers
- **UDP**: 170 trackers
- **IP**: 92 trackers
- **WS**: 10 trackers
- **I2P**: 22 trackers
- **Yggdrasil**: 3 trackers
- **Yggdrasil IP**: 9 trackers

## Files

| File | Contents |
| --- | --- |
| `all.txt` | every tracker, fastest first (smoothed RTT from `latency.tsv`) |
| `best.txt` | candidates are the union of the `best` lists, kept in `all.txt` order, filtered to a smoothed RTT ≤ `BEST_MAX_RTT_MS` (default 300 ms — entries without a measured RTT, i.e. `ws://`/I2P/Yggdrasil, do not pass) and capped at the fastest `BEST_MAX` (default 100); `0` disables either rule (both set in the workflow env) |
| `http.txt` | `http://` trackers |
| `https.txt` | `https://` trackers |
| `udp.txt` | `udp://` trackers |
| `ip.txt` | overlay view: every tracker whose host is a global IP literal instead of a domain (also present in its protocol file, like ngosang's `*_ip` lists); Yggdrasil IPv6 literals (`200::/7`) are excluded — they live only in `yggdrasil_ip.txt` |
| `ws.txt` | WebSocket trackers |
| `i2p.txt` | I2P trackers |
| `yggdrasil.txt` | Yggdrasil trackers |
| `yggdrasil_ip.txt` | Yggdrasil IPv6 trackers (200::/7) |
| `all_aria2.txt` / `best_aria2.txt` | comma-separated single-line variants for aria2 |
| `blacklist.txt` | curated blacklist grouped by problem (`# section` header + URLs): upstream blacklists merged with manual edits; the permanent curated sections are kept across runs, while the re-probed `duplicate` / `unreachable` entries follow the run's checks; never holds the CI's own check failures (those live in `failed.txt`) |
| `failed.txt` | per-run check failures grouped by problem (`# failed verification: dns\|tcp\|tls\|http\|udp` header + URLs, same blank-line layout); rewritten from scratch every run and re-probed on the next one |
| `scrape.txt` | `http(s)` trackers that answered `/scrape` with a bencoded dict |
| `latency.tsv` | per-tracker smoothed RTT (`url⇥ms⇥last seen`), input for the ordering, expires after 30 days |
| `av_cache.tsv` | host reputation verdicts (`host⇥status⇥source⇥checked`), refreshed by the antivirus audit |
| `av_progress.txt` | audit progress snapshot (`updated`, `checked`, `pending`, `flagged …`), saved in the repo after every run |
| `index.json` | machine-readable index of the counts (schema below) |

`index.json` is 2-space indented JSON, written next to the lists every run (`counts` matches the
bullets above and the list files, `updated` equals the `Updated:` date, `blacklist.curated` /
`blacklist.failed` are the entry counts of `blacklist.txt` / `failed.txt`):

```json
{
  "updated": "YYYY-MM-DD",
  "blacklist": {
    "curated": N,
    "failed": M
  },
  "counts": {
    "all": N,
    "best": N,
    "http": N,
    "https": N,
    "udp": N,
    "ip": N,
    "ws": N,
    "i2p": N,
    "yggdrasil": N,
    "yggdrasil_ip": N
  }
}
```

Line format: one tracker URL per line, each followed by a blank line (same layout as the upstream lists). `blacklist.txt` and `failed.txt` are sectioned: `# problem` headers, then the URLs with that problem, same blank-line layout. The `*_aria2.txt` files are a single comma-separated line.

## Automation

`.github/workflows/update-trackers.yml` runs daily (00:00 UTC) and on manual `workflow_dispatch`:

1. rebuild the curated `blacklist.txt`: merge the upstream blacklists (`BLACKLIST_SOURCES`) into the
   curated sections, keeping manual edits; section headers are normalised, the loudest problem wins
2. fetch every source list (`SOURCES_ALL`, `SOURCES_BEST`)
3. normalize: strip comments/blank lines, require an announce path, fill in default port 80/443
4. drop anything whose URL — or host, for the hostile sections (`detected by antivirus software`,
   `suspicious`) — is in `blacklist.txt`
5. checks per tracker (see the table below); `ws://`, I2P and Yggdrasil entries are kept without
   a probe
6. re-probe the entries in `failed.txt` and the curated `# unreachable` / `# duplicate` sections:
   alive ones re-enter the candidate pool (a live `# duplicate` is collapsed silently), dead ones
   stay in `failed.txt` with the fresh reason. Unlike the permanent curated sections, these two are
   re-probed on every verified run
7. collapse duplicates: within the same parent domain (a host with at least three labels; hosts
   without a parent are never collapsed), announces resolving to the same
   `(resolved ip, scheme, port, path)` keep one URL; IP-literal, I2P and Yggdrasil hosts are never
   collapsed at all. The rest are dropped for this run only and are never written back to a
   blacklist — the same-endpoint duplicates are re-derived from the sources on every run, so a
   collapsed URL comes back automatically if the surviving one dies
8. record RTT, order the lists fastest-first (`latency.tsv`, EMA, new trackers last), probe
   `/scrape` for the `http(s)` survivors -> `scrape.txt`; select `best.txt` from the `SOURCES_BEST`
   candidates in that order — RTT threshold `BEST_MAX_RTT_MS` (default 300 ms), then cap at the
   fastest `BEST_MAX` entries (default 100); `0` disables either rule
9. write the run's check failures into `failed.txt`: anything that failed lands under
   `# failed verification: dns|tcp|tls|http|udp`; the file is rewritten from scratch every run
10. guards, both checked before anything is written: the mass-drop guard aborts when the previous
    `all.txt` had ≥50 entries and the new one would shrink by more than 50% (`--max-drop-pct` /
    `--allow-mass-drop`); the source-health guard aborts when a critical source (ngosang, xiu2)
    returns nothing or more than 25% of the sources fail — it is skipped under `--no-verify`
11. split by protocol into the files above, rebuild the aria2 variants and write `index.json`
12. all writes (steps 9–11) go into a temporary staging directory that is checked with
    `python3 scripts/validate.py --root <dir>`; the files are swapped into place only when validation
    passes, and the `Updated:` line here is only bumped when published list content actually changed
    (a no-op run keeps the previous date)
13. commit and push if anything changed

Commits are authored by `github-actions[bot]`, one new commit per run (`Update tracker lists (date)`,
or `Update tracker lists + antivirus audit (date)` when the audit run also regenerated the lists).
`av-audit.yml` uses `Antivirus audit (date)` when only `av_cache.tsv` / `av_progress.txt` changed and
no list changed. History is never rewritten or squashed by the CI.

### CI

`.github/workflows/ci.yml` runs on every push to `main`, every pull request targeting `main` and on
`workflow_dispatch`: `python3 scripts/validate.py` on the repo plus a network-free generator smoke
test on Python 3.12, 3.13 and 3.14. The smoke test runs `scripts/update_trackers.py --no-verify
--no-blacklist-update` with local `file://` copies of the committed `all.txt` / `best.txt` /
`blacklist.txt` as its sources (plus the committed `blacklist.txt`, `failed.txt`, `latency.tsv` and
`README.md` seeded into the scratch dir), then validates the scratch output with
`python3 scripts/validate.py --root <dir>`.

Actions in every workflow are pinned to commit SHAs, and Dependabot updates the pins weekly. The two
scheduled workflows (`update-trackers.yml`, `av-audit.yml`) share one concurrency group and push
with rebase-retry; their commit steps stage explicit paths and commit only when content files
changed (av-audit also commits when `av_cache.tsv` or `av_progress.txt` changed). Failures of the
scheduled workflows are reported to an open issue labelled `automation` titled `Automation failure`.

### Checks

| Layer | What is checked | Failure -> |
| --- | --- | --- |
| normalize | scheme, announce path (`/announce`, `/a`, ws without path), Cloudflare `104.`/`172.` hosts, non-global IP literals, default ports | dropped silently |
| blacklist (`blacklist.txt` + `failed.txt`) | exact URL for every section; whole host for `detected by antivirus software` / `suspicious` | filtered before checks |
| DNS | host resolves to a public address | `failed verification: dns` |
| TCP | connect to host:port (1.5 s, 2 attempts) | `failed verification: tcp` |
| TLS | certificate chain verified against the system store, hostname match (`https` + `wss`) | `failed verification: tls` |
| HTTP announce | `GET <path>?...` (`/announce` or `/a`) returns a bencoded dict (a `failure reason` dict still counts) | `failed verification: http` |
| UDP | BEP-15 connect probe, `action=0` + matching tid (2.0 s, 2 attempts, own pass) | `failed verification: udp` |

`scripts/validate.py` (run before every commit, `--root DIR` to check a staging directory instead of
the repo) asserts: blank-line layout on every file, aria2 variants equal their comma-joined source,
`best.txt ⊆ all.txt` (in `all.txt` order, at most `BEST_MAX` entries, each with a measured RTT
≤ `BEST_MAX_RTT_MS` when the rule is on), `all.txt` = union of the protocol files, `ip.txt ⊆ all.txt`,
README counts
match the files, `index.json` counts and `updated` match the files and the README, blacklist files
only hold `# section` headers (in section order) plus URLs with no duplicates and nothing that leaked
into `all.txt`, no URL appears in both `blacklist.txt` and `failed.txt`, `blacklist.txt` carries only
curated sections while `failed.txt` carries only `failed verification: *` sections (and may
legitimately be empty).

Run it locally with `python3 scripts/update_trackers.py` (`--no-verify` to skip the network checks, `--out DIR` to write elsewhere, `--root DIR` on `validate.py` to validate that directory).

`blacklist.txt` is written by the CI, so hand edits belong in its permanent curated sections (under
the right `# <problem>` header) and are kept across runs (a curated entry always outranks a check
failure).
The `# failed verification: *` sections live in `failed.txt` and are regenerated from the run's
checks every run — they are not copied from anywhere and must not be edited by hand.

## Sources

`SOURCES_ALL` (candidates for `all.txt`), `SOURCES_BEST` (candidates for `best.txt`) and
`BLACKLIST_SOURCES` are set in the workflow env of `.github/workflows/update-trackers.yml`, which is
authoritative; the built-in defaults in `scripts/update_trackers.py` mirror it (kept in sync by hand).

| Source | Lists |
| --- | --- |
| [ngosang/trackerslist](https://github.com/ngosang/trackerslist) | `trackers_all`, per-protocol `*_http/_https/_udp/_ws/_i2p/_yggdrasil/_yggdrasil_ip/_ip`, `trackers_best` |
| [xiu2/TrackersListCollection](https://github.com/xiu2/TrackersListCollection) | `all`, `http`, `nohttp`, `other`, `best` |
| [newtrackon.com](https://newtrackon.com/api/) | `/api/live`, `/api/all`, `/api/stable` |
| [DeSireFire/animeTrackerList](https://github.com/DeSireFire/animeTrackerList) | `AT_all.txt`, `AT_best.txt` |
| [adysec/tracker](https://github.com/adysec/tracker) | `trackers_all.txt`, `trackers_best.txt` |
| [Tunglies/TrackersList](https://github.com/Tunglies/TrackersList) | `all.txt` |
| [hezhijie0327/Trackerslist](https://github.com/hezhijie0327/Trackerslist) | `dist/combine.txt`, `dist/tracker.txt` |
| [kris3713/UltimateBTTrackersList](https://github.com/kris3713/UltimateBTTrackersList) | `ultimate_trackers.txt` |

Not used: mirrors/forks that add nothing (`scriptzteam/BitTorrent-Tracker-List`, GitLab forks of
ngosang, `trackerslist.com` which mirrors XIU2), and lists whose entries never survive
verification (`xXSalamanderXx/salamander-trackers`, `1265578519/OpenTracker`).

## Blacklist

Two files, both grouped by problem: one `# <problem>` header, then every tracker with that problem,
in the same blank-line layout as the lists. `blacklist.txt` holds the curated entries only (upstream
blacklists merged with manual edits; kept across runs except the re-probed `duplicate` / `unreachable`
sections); `failed.txt` holds the CI's own check failures (rewritten from scratch every run).

| File | Section | Filled by |
| --- | --- | --- |
| `blacklist.txt` | `detected by antivirus software` | upstream blacklists + antivirus audit (host-wide ban) |
| `blacklist.txt` | `suspicious` | upstream blacklists + antivirus audit (host-wide ban) |
| `blacklist.txt` | `error`, `malfunction`, `fake seeds`, `registered torrents`, `deprecated by owner`, `blocked by IDNA ban`, `requested by sysadmin`, `other` | upstream blacklists, merged with manual edits and de-duplicated; permanent — kept across runs |
| `blacklist.txt` | `duplicate`, `unreachable` | upstream blacklists + manual edits, but re-probed on every verified run: alive → back into the candidate pool (collapsed silently for `duplicate`), dead → `failed.txt` |
| `failed.txt` | `failed verification: dns`, `tcp`, `tls`, `http`, `udp` | this repo's own checks — refreshed every run, re-probed next run |

Upstream reason phrasings are normalised (`duplicate of udp://…`, `Repeat / 重复(副本)` → `duplicate`,
`malfunction redirect` → `malfunction`, …). A URL only keeps its most severe reason, and a curated
entry always outranks a check failure.

Re-probing and merge behaviour:

- Every URL in `failed.txt` and every curated entry in the re-probed sections (`# unreachable`,
  `# duplicate`) is checked again on each run: if it answers it is unbanned and re-enters the
  candidate pool, if it still fails it lands in `failed.txt` under the fresh
  `failed verification: *` section.
- Existing/upstream `# duplicate` entries that are alive again are collapsed silently from the
  candidate pool (one URL per same endpoint survives, see the Automation steps).
- Same-endpoint duplicates collapsed from the lists are no longer written to `blacklist.txt` (or to
  `failed.txt`): they are re-derived from the sources every run, so they come back automatically if
  the surviving URL dies.
- `failed.txt` is regenerated from the run's checks every run — never edit it by hand. Hand edits
  belong in the permanent curated sections of `blacklist.txt`, under the right `# <problem>` header,
  and are kept across runs.
- `validate.py` invariants: both files hold only `# section` headers (in section order) plus URLs,
  every URL sits under a header, no URL appears twice, no URL appears in both files (`failed.txt`
  may legitimately be empty), nothing blacklisted leaked into `all.txt`, `blacklist.txt` carries
  only curated sections and `failed.txt` only `failed verification: *` sections.

## Antivirus audit

`.github/workflows/av-audit.yml` runs **every Monday at odd hours** (`0 1-23/2 * * 1` → 01:00,
03:00, …, 23:00 UTC) and on `workflow_dispatch` — a weekly reset. It checks every host in `all.txt`
against host reputation engines and writes the result into the two host-ban sections of
`blacklist.txt`:

| Verdict | Written to | Rule |
| --- | --- | --- |
| malicious | `# detected by antivirus software` | VirusTotal `malicious ≥ 2`, or any Safe Browsing match |
| suspicious | `# suspicious` | VirusTotal `malicious + suspicious ≥ 3` (and not malicious) |
| clean | — (audit-managed entries are removed again) | everything else / unknown to VirusTotal |

- **VirusTotal**: `GET /api/v3/domains/{host}` or `/api/v3/ip_addresses/{ip}` — public API is
  **4 requests/minute, 500/day**, so lookups are paced 15 s apart (`VT_MIN_INTERVAL`) and capped at
  30 per run (`VT_MAX_LOOKUPS` — the workflow sets 30 and the script default is also 30). The run
  works through the stale hosts oldest-first, and no run exceeds ~8 min. It stops after 5 VirusTotal
  errors in total (accumulated over the run, not necessarily consecutive).
- **Google Safe Browsing**: `POST /v4/threatMatches:find` — one request covers up to 500 hosts.
- `av_cache.tsv` keeps `host ⇥ status ⇥ source ⇥ checked` and is checkpointed after every
  VirusTotal lookup; `av_progress.txt` holds the simple `checked/pending/flagged` counters. Safe
  Browsing verdicts are saved at the end of the run instead. Both files are committed by each run
  that completes — a cancelled run does not commit.
- `AV_TTL_DAYS=7`: verdicts are reset **weekly**, not daily. Each Monday's runs re-check the hosts
  oldest-first, 30 lookups per run (~8 min), so a full sweep of ~200 hosts takes ~7 runs and
  finishes in the same day (`timeout-minutes: 45`); the other six days do nothing.
- Entries coming from the upstream blacklists are never removed by the audit. The two host-ban
  sections (`detected by antivirus software`, `suspicious`) are re-derived from `av_cache.tsv`, so a
  hand edit there for a host that is in the cache is overwritten — put hand edits under the other
  `# <problem>` headers.
- If `blacklist.txt` changed, the lists are regenerated (`update_trackers.py`), validated and
  committed together. Without the secrets (`VIRUSTOTAL_API_KEY`, `GSB_API_KEY`) the step prints a
  skip message and exits 0, so forks still work.

## License

The scripts in `scripts/` are MIT licensed — see [`LICENSE`](LICENSE). The published tracker lists
and generated data files are dedicated to the public domain under
[CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) — the dedication is declared for the
data files only; the repo bundles the MIT `LICENSE` file and not the CC0 text.
