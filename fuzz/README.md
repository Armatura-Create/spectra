# Fuzz targets

One [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) target per parser of untrusted
data. A target fails on a panic, on a broken invariant (`assert!`), on a slow input
(`-timeout`) and on excessive memory (`-rss_limit_mb`).

| Target | Input | Comes from | Invariant beyond "no panic" |
|---|---|---|---|
| `session_source` | exe file name, pasted link | backend, clipboard | origin = host and port shown in the consent |
| `domain` | host | backend | the host the client connects to is always shown |
| `ruleset` | ruleset JSON | backend | a backend rule never poses as a built-in one |
| `glob` | `*`/`?` pattern, path | backend, player's PC | same answer as a reference matcher |
| `jcs` | any JSON | backend | canonical form parses back and is a fixed point |
| `server_messages` | discovery, session info, claim, problem+json | backend | accepted URLs stay on the agreed origins |
| `sse` | control channel bytes | backend | frames do not depend on chunking |
| `media` | WHIP/WHEP `Location`, SDP, avatar | media server, backend | resource on the endpoint origin; avatar is a raster `data:` URL |
| `prefetch` | Prefetch file (SCCA, MAM) | player's PC | entry limits |
| `usn` | USN journal buffer | player's PC | — |
| `eventlog` | rendered event XML | player's PC | — |
| `pca` | `PcaAppLaunchDic.txt` | player's PC | entry limit |
| `steam_vdf` | Steam VDF files | player's PC | — |
| `cs2_text` | `trustedlaunch.cfg`, `.cfg`, launch options | player's PC | no secret survives redaction (D35) |
| `appx` | package signature, block map | player's PC | — |
| `probe_path` | probe path, registry string | backend, player's PC | path stays under its variable; no `..`, device names or streams |

Kernel module lists (`win/drivers.rs`) are parsed only on Windows and are not covered.

## Run

Linux or WSL, with nightly Rust, `cargo install cargo-fuzz` and a C++ compiler:

```bash
cargo +nightly fuzz run sse                 # one target, until stopped
./run-all.sh 86400                          # all targets in parallel, 24 h each
```

`run-all.sh` keeps the corpus, crashes and logs in `$FUZZ_WORK` (default `~/spectra-fuzz`).
`seeds.py` writes the starting corpus from `spec/examples` and hand-written samples.
To reproduce a crash: `cargo +nightly fuzz run <target> <artifact file>`.
