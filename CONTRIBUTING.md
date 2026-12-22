# Contributing to SPECTRA

SPECTRA runs **elevated on other people's PCs** and talks to **third-party servers**.
Every change is reviewed with that in mind; please read the rules below before you open a
pull request. Architecture and the reasons behind decisions (D1–D48) are in
[`docs/DESIGN.md`](docs/DESIGN.md) (in Russian); the contract for backends is in [`spec/`](spec).

## Setup

- Rust stable, 1.92 or newer (`x86_64-pc-windows-msvc` on Windows).
- Node.js LTS for the UI in `ui/`.
- On Windows: Visual Studio Build Tools 2022 with "Desktop development with C++", and the
  WebView2 Runtime. CMake and NASM are not needed. If the `CC` environment variable is set
  (for example to `cl.exe`), unset it for the build (`Remove-Item Env:CC`): otherwise the
  `cc` crate skips the Windows SDK paths and `aws-lc-sys` fails with `C1034`.
- The window and the collectors are Windows-only; the rest builds and is tested on Linux and
  macOS too. Code that only compiled for Windows (for example with `cargo xwin check`) is
  **not tested**: say so in the pull request.

## Checks

CI runs these on Linux and Windows (`.github/workflows/ci.yml`). Run them before you push:

```bash
npm --prefix ui ci && npm --prefix ui test && npm --prefix ui run build   # spectra-app embeds ui/dist
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace -- -D warnings          # the shipping configuration, without dev-ca
cargo test --workspace --all-features
licenses/generate.sh --check   # after a dependency change; needs cargo-about 0.9
```

A change of `Cargo.lock` or `ui/package-lock.json` usually changes the third-party licenses:
run `licenses/generate.sh` and commit `THIRD_PARTY_LICENSES.md` with it. A new license must be
OSI-approved and added to `about.toml` or `licenses/npm.mjs` in a reviewed commit: signed
releases may contain open-source components only (D46).

Fuzzing: see [`fuzz/README.md`](fuzz/README.md). A new parser of untrusted data needs a fuzz
target.

## Rules that are never bent

1. **Never execute anything that came from a server**: code, scripts, shell commands, binaries
   or plugins. Rules are declarative data.
2. **Never send file contents**, except CS2 `.cfg`/`.vcfg` files and registry values asked for
   by a probe, within their limits.
3. **Probes check exact paths only**: no wildcards, no directory listing, at most 5000 probes
   in 120 s; network paths, device names (`COM1`, `CON`, …) and NTFS streams are never touched.
4. **Processes are opened with `PROCESS_QUERY_LIMITED_INFORMATION` only**; no memory reads, no
   module lists.
5. **No drivers, services, autostart, hiding, antivirus tampering or OS protection bypass**, no
   registry writes, nothing kept between runs (except the WebView2 folder while running).
6. **No remote input control.** The admin only talks and writes.
7. **TLS is always verified.** The `dev-ca` cargo feature exists for the mock server and is
   never enabled in a release (the release workflow checks the binary).
8. **The session key stays in Rust**, in memory, zeroed on exit. The WebView gets no keys,
   tokens or backend URLs, and JavaScript never talks to the network.
9. **Everything from a backend is untrusted**: shown as text, size-limited, parsed without
   panics.
10. Regular expressions from rules use the `regex` crate only (linear time).
11. **No telemetry**, no update checks: the client talks only to the current session's backend,
    its media server and the STUN/TURN servers it names.
12. **No secrets in the repository**, not even "real" test ones, and **no data from real
    machines** (dumps, reports, logs): the repository is public.

A change that needs to break one of these is not accepted; open an issue to discuss the problem.

## How the code is written

- `unsafe` only in `crates/spectra-collect/src/win/`, in small functions, each block with a
  `// SAFETY:` comment. The workspace forbids it everywhere else.
- Windows code under `#[cfg(windows)]`; `spectra-protocol` and `spectra-rules` do not depend on
  `windows`. Windows paths are parsed explicitly by `\` and `/`, never through `std::path`,
  whose rules depend on the build OS.
- Errors: `thiserror` in libraries, `anyhow` only in binaries. No `unwrap()`/`expect()` outside
  tests, except for provable invariants with a comment.
- No check can stop the scan: timeouts and caught panics become a `failed` status. Every
  collection has a limit and says `truncated`. Everything in a report is sorted.
- Numbers in signed documents are integers within ±(2^53−1); 64-bit values are decimal strings.
- New dependencies: only when the workspace or the standard library cannot do it; versions in
  `[workspace.dependencies]`; no git dependencies.
- A known ceiling of a simplification gets a `// ponytail: <ceiling>, <how to extend>` comment.
- Commits follow Conventional Commits (`feat(collect): …`, `fix(core): …`, `docs: …`).

## Changing the contract

The JSON Schemas in `spec/schemas` are generated from the types in `crates/spectra-protocol`;
never edit them by hand. A contract change updates, in one pull request:

1. the types in `crates/spectra-protocol`;
2. the schemas and the report test vector: `SPECTRA_BLESS=1 cargo test -p spectra-protocol`;
3. `spec/examples`, `spec/PROTOCOL.md` and `spec/openapi.yaml`;
4. `mock-server`;
5. `docs/DESIGN.md` §11–12.

When you change the example ruleset, recompute its hash in `session-info.full.json`,
`claim-request.basic.json` and `report.typical.json`, and update its copy in
`claim-response.full.json`. Files use LF line endings (`.gitattributes`): schemas and vectors
are compared byte for byte.

Protocol versions follow semver: a MINOR only adds optional fields, events and capabilities;
a MAJOR gets a new `/vN` prefix.

## Manual checks on Windows

Tests cover the logic; these runs cover what only a real Windows PC shows. Run them from an
**elevated** terminal (the client always runs elevated) and, where noted, also from a normal
one. Keep every output out of the repository: it holds data from your machine.

### Collectors

```powershell
cargo test -p spectra-collect             # tests/windows.rs and tests/windows_p5.rs
cmd /c "cargo run --release -q -p spectra-collect --example dump > dump.json"
```

(`cmd /c` because `>` in Windows PowerShell 5.1 writes UTF-16.) Check in `dump.json`:

- the OS version and Secure Boot match `winver` and `msinfo32`; `elevation.mode` is
  `same_account` when you confirmed UAC with your own account;
- the active SteamID64 matches your profile, `running_app_id` is `730` while CS2 runs, and
  `known_accounts` has no account names;
- CS2 files from Valve are `valid`/`embedded`; the only unsigned Valve DLLs are the ones the
  built-in rule `builtin/known-unsigned-valve-modules` hides; system binaries are `valid`
  through catalogs, Store apps through their package (`kind = package`);
- configs are capped at 64 KiB and secrets are redacted; `trustedlaunch.cfg` appears parsed in
  `trusted_launch`, not as text;
- a release dump takes seconds, not minutes.

Without elevation, Prefetch, BAM, USN and the Security log must say `requires_administrator`.

**Process access audit (critical).** Every `OpenProcess` must ask for `0x1000`
(`PROCESS_QUERY_LIMITED_INFORMATION`) only. With CS2 running, elevated:

```powershell
logman start spectra-openprocess -p Microsoft-Windows-Kernel-Audit-API-Calls -ets -o openprocess.etl
cmd /c "target\release\examples\dump.exe > dump.json"
logman stop spectra-openprocess -ets
tracerpt openprocess.etl -o openprocess.xml -of XML -y
```

In `openprocess.xml`, every event from the dump process must have `DesiredAccess = 0x1000`.
Anything else is a release blocker.

### A whole scan against the mock server

```powershell
cargo run -p mock-server -- --rules --chat --challenge
$env:SPECTRA_DEV_CA = "mock-server-data\mock-ca.pem"
cargo run --release -p spectra-core --features dev-ca --example headless -- SPECTRA_localhost~8443_<CODE>.exe --i-am-testing --print-sent > headless.log
```

The session waits for the admin; end it with a `session_ended` event
(`POST https://localhost:8443/mock/sessions/<CODE>/events`, body
`{"event":"session_ended","data":{"reason":"admin"}}`; `curl.exe` needs `--ssl-no-revoke`).
Expect: the scan finishes, the upload succeeds, no `high`/`critical` findings on a clean PC,
and no `severity`/`confidence` in "what was sent".

### The player window and live media

```powershell
npm --prefix ui ci; npm --prefix ui run build
cargo build --release -p spectra-app --features dev-ca
& "<MediaMTX folder>\mediamtx.exe" mock-server\mediamtx.yml
cargo run -p mock-server -- --live-media --recording --challenge --rules --chat --media-upstream http://127.0.0.1:8889 --code-ttl 7200 --max-duration 7200
```

Copy `target\release\spectra.exe` under the name the mock prints
(`SPECTRA_localhost~8443_<code>.exe`) into a folder with `mock-server-data\mock-ca.pem` and run
it. Open the test admin page in Edge with WebRTC over loopback allowed:

```powershell
Start-Process msedge -ArgumentList "--user-data-dir=$env:TEMP\mock-admin-edge","--allow-loopback-in-peer-connection","--no-first-run","http://127.0.0.1:8444/mock/admin?code=<code>"
```

Check: UAC is required; the consent shows the server address, the community and the admin
marked as reported by the server, and the number of probes; the scan shows its stages; the
screen picker offers whole screens only; the admin sees the screen and hears the player, and
the player hears the admin; recording, monitor request, challenge code and chat work; HTML in
chat shows as text; the report and "what was sent" open; ending by the player or the admin
closes the window, and no `spectra-webview-*` folder is left in `%TEMP%`.

### Before a release

1. CI is green on the commit that gets the tag.
2. A build from `release.yml` (a manual run, or the draft release): `Get-FileHash` of the
   downloaded exe matches `SHA256SUMS.txt`, and
   `gh attestation verify <exe> --repo Armatura-Create/spectra` passes.
3. That exe, named `SPECTRA_localhost~8443_<code>.exe`, against the mock server: it refuses
   the mock's certificate (releases never trust the development CA).
4. With a `dev-ca` build: the window and live media checks above. The window opens and every
   screen works (the navigation guard lets the app's own pages through).
5. Windows 10 22H2, if a machine is available: the collector checks and the window checks.

A tag `vX.Y.Z` makes `release.yml` build the exe and create a **draft** pre-release; a
maintainer publishes it. With signing switched on (D46, `SPECTRA_SIGN`), the build waits until
the approver approves the signing request in SignPath, checks that the signature is valid and
that the signer is SignPath Foundation, and only then computes the SHA-256 and the
attestation. See the [code signing policy](README.md#code-signing-policy).
