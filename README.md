# trackers

Updated: 2026-12-26

- **ALL**: 256 trackers
- **BEST**: 157 trackers
- **HTTP**: 47 trackers
- **HTTPS**: 21 trackers
- **UDP**: 148 trackers
- **IP**: 91 trackers
- **WS**: 8 trackers
- **I2P**: 20 trackers
- **Yggdrasil**: 3 trackers
- **Yggdrasil IP**: 9 trackers

## Files

| File | Contents |
| --- | --- |
| `all.txt` | every tracker, fastest first (smoothed RTT from `latency.tsv`) |
| `best.txt` | union of the `best` lists, same order (subset of `all.txt`) |
| `http.txt` | `http://` trackers |
| `https.txt` | `https://` trackers |
| `udp.txt` | `udp://` trackers |
| `ip.txt` | overlay view: every tracker whose host is an IP literal instead of a domain (also present in its protocol file, like ngosang's `*_ip` lists) |
| `ws.txt` | WebSocket trackers |
| `i2p.txt` | I2P trackers |
| `yggdrasil.txt` | Yggdrasil trackers |
| `yggdrasil_ip.txt` | Yggdrasil IPv6 trackers (200::/7) |
| `all_aria2.txt` / `best_aria2.txt` | comma-separated single-line variants for aria2 |
| `blacklist.txt` | blacklisted trackers grouped by problem (`# section` header + URLs); curated from upstream blacklists, plus the CI's own check failures |
| `scrape.txt` | `http(s)` trackers that answered `/scrape` with a bencoded dict |
| `latency.tsv` | per-tracker smoothed RTT (`url⇥ms⇥last seen`), input for the ordering, expires after 30 days |
| `av_cache.tsv` | host reputation verdicts (`host⇥status⇥source⇥checked`), refreshed by the antivirus audit |
| `av_progress.txt` | audit progress snapshot (`updated`, `checked`, `pending`, `flagged …`), saved in the repo after every run |

Line format: one tracker URL per line, each followed by a blank line (same layout as the upstream lists). `blacklist.txt` is sectioned: `# problem` headers, then the URLs with that problem, same blank-line layout. The `*_aria2.txt` files are a single comma-separated line.

## Automation

`.github/workflows/update-trackers.yml` runs daily (00:00 UTC) and on manual `workflow_dispatch`:

1. rebuild `blacklist.txt`: merge the upstream blacklists (`BLACKLIST_SOURCES`) into the curated
   sections, keeping manual edits; section headers are normalised, the loudest problem wins
2. fetch every source list (`SOURCES_ALL`, `SOURCES_BEST`)
3. normalize: strip comments/blank lines, require an announce path, fill in default port 80/443
4. drop anything whose URL — or host, for the hostile sections (`detected by antivirus software`,
   `suspicious`) — is in `blacklist.txt`
5. checks per tracker (see the table below); `ws://`, I2P and Yggdrasil entries are kept without
   a probe
6. collapse duplicates: domain-hosted announces resolving to the same `(ip, scheme, port, path)`
   keep one URL, the rest go to `# duplicate`
7. record RTT, order the lists fastest-first (`latency.tsv`, EMA, new trackers last), probe
   `/scrape` for the `http(s)` survivors -> `scrape.txt`
8. write the check results back into the blacklist: anything that failed lands under
   `# failed verification: dns|tcp|tls|http|udp`. Those entries (and the upstream `# unreachable`
   section) are re-verified on the next run and removed from the blacklist if the tracker
   answers again
9. guards: abort without writing when all.txt shrinks by more than 50% (mass-drop guard,
   `--max-drop-pct` / `--allow-mass-drop`), or when a critical source (ngosang, xiu2) returns
   nothing or more than 25% of the sources fail
10. split by protocol into the files above, rebuild the aria2 variants and update the counts here
11. `python3 scripts/validate.py` asserts internal consistency, then commit and push if anything changed

Commits are authored by `github-actions[bot]`, one new commit per run (`Update tracker lists (date)`,
or `Update tracker lists + antivirus audit (date)` when the audit run also regenerated the lists).
History is never rewritten or squashed by the CI.

### Checks

| Layer | What is checked | Failure -> |
| --- | --- | --- |
| normalize | scheme, announce path (`/announce`, `/a`, ws without path), Cloudflare `104.`/`172.` hosts, non-global IP literals, default ports | dropped silently |
| blacklist | exact URL for every section; whole host for `detected by antivirus software` / `suspicious` | filtered before checks |
| DNS | host resolves to a public address | `failed verification: dns` |
| TCP | connect to host:port (1.5 s, 2 attempts) | `failed verification: tcp` |
| TLS | certificate chain verified against the system store, hostname match (`https` + `wss`) | `failed verification: tls` |
| HTTP announce | `GET /announce?...` returns a bencoded dict (a `failure reason` dict still counts) | `failed verification: http` |
| UDP | BEP-15 connect probe, `action=0` + matching tid (2.0 s, 2 attempts, own pass) | `failed verification: udp` |

`scripts/validate.py` (run before every commit) asserts: blank-line layout on every file, aria2
variants equal their comma-joined source, `best.txt ⊆ all.txt`, `all.txt` = union of the protocol
files, `ip.txt ⊆ all.txt`, README counts match the files, blacklist only holds `# section`
headers (in section order) plus URLs with no duplicates and nothing that leaked into `all.txt`.

Run it locally with `python3 scripts/update_trackers.py` (`--no-verify` to skip the network checks, `--out DIR` to write elsewhere).

`blacklist.txt` is written by the CI, so hand edits belong in its curated sections and are kept
across runs (a curated entry always outranks a check failure). The `# failed verification: *`
sections are regenerated from the run's checks — they are not copied from anywhere.

## Sources

`SOURCES_ALL` (candidates for `all.txt`) and `SOURCES_BEST` (candidates for `best.txt`) are set
in the workflow env; the defaults live in `scripts/update_trackers.py`.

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

`blacklist.txt` is grouped by problem: one `# <problem>` header, then every tracker with that
problem, in the same blank-line layout as the lists.

| Section | Filled by |
| --- | --- |
| `detected by antivirus software` | upstream blacklists (host-wide ban) |
| `suspicious` | upstream blacklists (host-wide ban) |
| `error`, `malfunction`, `duplicate`, `fake seeds`, `registered torrents`, `deprecated by owner`, `blocked by IDNA ban`, `requested by sysadmin`, `unreachable`, `other` | upstream blacklists, merged and de-duplicated |
| `duplicate` (extra entries) | same-endpoint duplicates collapsed from the lists |
| `failed verification: dns`, `tcp`, `tls`, `http`, `udp` | this repo's own checks — refreshed every run, re-probed next run |

Upstream reason phrasings are normalised (`duplicate of udp://…`, `Repeat / 重复(副本)` → `duplicate`,
`malfunction redirect` → `malfunction`, …). A URL only keeps its most severe reason.

## Antivirus audit

`.github/workflows/av-audit.yml` runs **every Monday, every two hours** (`0 */2 * * 1`) and on
`workflow_dispatch` — a weekly reset, the rest of the week stays idle. It checks every
host in `all.txt` against host reputation engines and writes the result into the two host-ban
sections of `blacklist.txt`:

| Verdict | Written to | Rule |
| --- | --- | --- |
| malicious | `# detected by antivirus software` | VirusTotal `malicious ≥ 2`, or any Safe Browsing match |
| suspicious | `# suspicious` | VirusTotal `malicious + suspicious ≥ 3` (and not malicious) |
| clean | — (audit-managed entries are removed again) | everything else / unknown to VirusTotal |

- **VirusTotal**: `GET /api/v3/domains/{host}` or `/api/v3/ip_addresses/{ip}` — public API is
  **4 requests/minute, 500/day**, so lookups are paced 15 s apart (`VT_MIN_INTERVAL`) and capped at
  30 per run (`VT_MAX_LOOKUPS`) — the run works through the stale hosts oldest-first, so a full
  sweep finishes within a day and no run exceeds ~8 min. Back off after 5 consecutive errors.
- **Google Safe Browsing**: `POST /v4/threatMatches:find` — one request covers up to 500 hosts.
- `av_cache.tsv` keeps `host ⇥ status ⇥ source ⇥ checked` and is checkpointed after every
  lookup; `av_progress.txt` holds the simple `checked/pending/flagged` counters — both are committed
  by each run, so progress survives a cancelled job.
- `AV_TTL_DAYS=7`: verdicts are reset **weekly**, not daily. Each Monday's runs re-check the hosts
  oldest-first, 30 lookups per run (~8 min), so a full sweep of ~200 hosts takes ~7 runs and
  finishes in the same day (`timeout-minutes: 45`); the other six days do nothing.
- Entries coming from the upstream blacklists or your own edits are never removed by the audit —
  only hosts present in the cache are managed.
- If `blacklist.txt` changed, the lists are regenerated (`update_trackers.py`), validated and
  committed together. Without the secrets (`VIRUSTOTAL_API_KEY`, `GSB_API_KEY`) the step prints a
  skip message and exits 0, so forks still work.
