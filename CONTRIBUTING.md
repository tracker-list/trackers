# Contributing

Thanks for helping. A few rules keep the generated lists reproducible.

## Never hand-edit generated files

Every list and data file (`all.txt`, `best.txt`, `*_ip`/protocol files, `*_aria2.txt`, `scrape.txt`,
`latency.tsv`, `failed.txt`, `index.json`) is rebuilt by CI on each daily run. `av_cache.tsv` and
`av_progress.txt` are written by the Monday av-audit runs (the daily generator only commits them when
it also commits list changes) — they are not rebuilt by the daily run. Edits to all these files are
overwritten — change the generator in `scripts/` or the sources in the workflow instead. Do not
hand-edit the counts or the `Updated:` line in `README.md` either; the generator rewrites them.

## Hand edits to the blacklist

Curated blacklist entries live in `blacklist.txt` and are kept across runs: put a URL under the
matching `# <problem>` section header (add a new `# <problem>` header if the section does not exist
yet — see `SECTION_ORDER` in `scripts/update_trackers.py` for the known problems and their order).
The exceptions are the re-probed `# duplicate` / `# unreachable` sections and the two host-ban
sections (`detected by antivirus software`, `suspicious`), which the Monday antivirus audit
re-derives from `av_cache.tsv` — a hand edit there for a cached host is overwritten.
Upstream blacklists are merged on top of your edits every run, and the loudest reason wins, so use
the right header. Do not add `# failed verification: *` sections by hand — those live in
`failed.txt`, which is regenerated from scratch on every run.

## Running locally

The scripts are stdlib-only Python 3 (no dependencies to install).

```sh
mkdir -p /tmp/trackers-out
cp README.md blacklist.txt /tmp/trackers-out/
# still fetches the source lists, so it needs the network
python3 scripts/update_trackers.py --no-verify --out /tmp/trackers-out
python3 scripts/validate.py --root /tmp/trackers-out
```

`--no-verify` skips only the network probes (DNS/TCP/TLS/HTTP/UDP), the duplicate-collapse pass and
the scrape pass — the source lists are still fetched from `SOURCES_ALL`, `SOURCES_BEST` and
`BLACKLIST_SOURCES`, so it still needs the network: with the in-generator validation an offline run
that fetches nothing fails validation and publishes nothing. To run fully offline, point those three
variables at local `file://` copies, e.g.:

```sh
SOURCES_ALL="file://$PWD/all.txt" \
SOURCES_BEST="file://$PWD/best.txt" \
BLACKLIST_SOURCES="file://$PWD/blacklist.txt" \
python3 scripts/update_trackers.py --no-verify --no-blacklist-update --out /tmp/trackers-out
```

`--no-blacklist-update` keeps `blacklist.txt` and `failed.txt` exactly as they are: no upstream
merge and no check results recorded for that run.

To check the repo itself:

```sh
python3 scripts/validate.py
```

## Pull requests

`.github/workflows/ci.yml` runs on every push to `main`, every pull request targeting `main` and on
`workflow_dispatch`: `scripts/validate.py` on the repo plus a network-free smoke generation with
`--no-verify --no-blacklist-update` on Python 3.12, 3.13 and 3.14. Please keep the scripts
stdlib-only and make sure both steps pass for your change.

## Commits

- Short imperative subject line describing what changed (for example `Add yggdrasil_ip list`), with
  a body when the reason is not obvious.
- The CI writes its own commits as `Update tracker lists (YYYY-MM-DD)`,
  `Update tracker lists + antivirus audit (YYYY-MM-DD)` or `Antivirus audit (YYYY-MM-DD)`.
- Never commit `__pycache__/` or `*.pyc` (they are git-ignored, keep it that way).

## Licence

Contributions are released under the repo licence — see [`LICENSE`](LICENSE).
