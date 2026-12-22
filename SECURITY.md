# Security policy

SPECTRA runs **elevated on a player's PC** and talks to a **backend run by a third
party**. Bugs in it matter, and reports are very welcome.

## Reporting a vulnerability

Please report privately, through GitHub:
**[Security → Report a vulnerability](https://github.com/Armatura-Create/spectra/security/advisories/new)**.
Do not open a public issue for a vulnerability.

Include what you found, the version or commit, and how to reproduce it. A proof of
concept against the mock server (`cargo run -p mock-server`) is ideal. This is a
volunteer project: expect a first answer within two weeks. Fixes go into the next
release, and the advisory is published together with it, with credit if you want it.

Supported versions: the latest release only.

In scope: the client (`crates/`, `ui/`), the protocol (`spec/`) and the built-in rules.
`mock-server` is a reference for developers, not a production backend; report problems
in it as ordinary issues. Problems of a particular community's backend belong to its
operators.

## What SPECTRA is, and what it protects

A community admin asks a player to run SPECTRA. The client scans the PC, uploads a
signed report to the community's backend, and shares the screen and the microphone
with the admin. What has to stay safe:

- **the player's PC**: the client has administrator rights there;
- **the player's privacy**: only what the player agreed to leaves the PC;
- **the integrity of the report**: what the backend stores is what the client sent;
- **the screen and the microphone**: shared only during the session the player accepted.

Trust boundaries: the backend is **untrusted** for the client (it may be malicious or
compromised), and so is everything it sends; the player's PC is untrusted for the
backend (the player may be the cheater). The WebView that draws the window is treated
as untrusted too: it gets no keys, tokens or backend URLs and cannot reach the network.

## Threat model

| Threat | Mitigations | What remains |
|---|---|---|
| **Forged client** sends a clean report | Live screen and voice; identity binding on the backend (Steam data, IP, in-game challenge code); signed, replay-protected requests | **High, by design.** An open-source user-mode client can always be rebuilt and modified. The live session is the primary defense; the report is an aid for the admin, never a verdict. |
| **Malicious backend**: phishing for the screen, probing the disk | Consent screen with the domain shown in full (IDN in Unicode and punycode, mixed alphabets in red); nothing runs without consent; the client never executes anything it receives; rules are declarative data; probes check exact paths only (no wildcards, no listing, no `..`, no device names, network paths or NTFS streams), at most 5000 in 120 s; the player sees every probe in "what was sent" | With admin rights, probes tell whether an exact path exists, the hash and signature of a file, and the value of a registry entry (≤ 1 KiB; values with `password` or `setsteamaccount` in the name or key are redacted). Before consent the player sees only how many probes there are. Anyone can run a server: a signature on the client says nothing about who runs the check. |
| **Backend serves a modified executable** | SHA-256 in every release and a build provenance attestation; the protocol asks backends to show the hash and the release link | Players rarely compare hashes. Releases are not Authenticode-signed yet ([code signing policy](README.md#code-signing-policy)), so SmartScreen does not help. |
| **Man in the middle** | HTTPS only, rustls with the system certificate store, no way to turn verification off in releases; no redirects | — |
| **Stolen session code** | One-time code, short claim deadline, bound to the client's key at claim | The window between download and claim. |
| **Replayed or altered requests** | Ed25519 signature over method, path, timestamp, nonce and body hash; ±60 s window; nonce store on the backend | Depends on the backend implementing the checks. |
| **Injection into the window** | Bundled resources only; strict CSP (`default-src 'self'`, network access for IPC only); navigation off the app's pages and new windows are refused; backend strings are shown as text; the admin's avatar is checked and passed as a small raster `data:` image | — |
| **Hostile input to parsers** (backend messages, Prefetch, event logs, Steam files, …) in an elevated process | Rust without `unsafe` in parsers; size and count limits everywhere; every parser of untrusted data is fuzzed | A logic bug gives a wrong report, not code execution. |
| **Resource exhaustion** by the backend or by crafted files | Responses ≤ 4 MiB, SSE lines ≤ 64 KiB and events ≤ 256 KiB, SDP ≤ 64 KiB, avatar ≤ 256 KiB, chat ≤ 1000 characters and 200 lines; every inventory has an item limit and is marked `truncated`; each check has a timeout and a failing check cannot stop the scan | A report above the backend's size limit fails to upload, visibly. |
| **Session key or token in JavaScript** | Keys and tokens live only in Rust, in memory, zeroed on exit; no IPC command signs data the UI chooses (the only signed text from the UI is the player's chat message, to the chat endpoint) | — |
| **Leftovers on the PC** | Nothing is written to disk or the registry except the WebView2 folder in `%TEMP%`, removed on exit and cleaned up on the next start after a crash | — |

### What the client never does

- execute anything that came from a server: code, scripts, commands, binaries or plugins;
- send file contents, except CS2 `.cfg`/`.vcfg` files (with passwords and server tokens
  redacted) and registry values requested by a probe (≤ 1 KiB);
- open processes with more than `PROCESS_QUERY_LIMITED_INFORMATION`, read their memory or
  list their modules;
- install drivers or services, add autostart entries, hide itself, or touch antivirus
  settings;
- control the mouse or the keyboard: the admin can only talk and write;
- talk to anyone but the backend of the current session, its media server and the STUN/TURN
  servers it names: no telemetry, no update checks (what Windows and WebView2 do on their own
  is in the [privacy policy](PRIVACY.md#other-network-requests)).

## Hardening done before the first release

- **Fuzzing.** 16 cargo-fuzz targets cover every parser of untrusted data, with
  security invariants where they exist (for example: an accepted URL stays on the agreed
  origin; no secret survives config redaction; an accepted probe path stays under its
  variable). See [`fuzz/README.md`](fuzz/README.md). The campaign found and fixed a
  wildcard-matching bug that let a `*` in a command line dodge a rule, and an overflow in
  date parsing.
- **WebView and IPC audit.** The CSP, the window's permissions and the list of IPC
  commands are pinned by tests (`crates/spectra-app/src/lib.rs`): a new command fails the
  build until it is reviewed.
- **Resource limits.** Every input from the network or the disk has a size or count limit;
  the SSE parser got a limit on the size of one event.
- **Releases** are built by GitHub Actions from a tag, with pinned action versions,
  without caches, and are checked for development code (`dev-ca`).

## Verifying a release

Each release lists the SHA-256 of `spectra-<version>-windows-x64.exe`. A backend serves
this same file under another name; the hash does not change.

```powershell
Get-FileHash .\SPECTRA_*.exe -Algorithm SHA256
gh attestation verify .\SPECTRA_*.exe --repo Armatura-Create/spectra
```

The second command checks that the file was built by this repository's release workflow.

## Code signing

Signing goes through SignPath Foundation; the rules, the roles and the current status are
in the [code signing policy](README.md#code-signing-policy). Releases are not signed yet.
Once they are, the signature must be valid and the signer must be **SignPath Foundation**:

```powershell
Get-AuthenticodeSignature .\SPECTRA_*.exe | Format-List Status, SignerCertificate
```

A signed file whose signer is anyone else is not ours: report it as described above. The
SHA-256 and the attestation in a signed release are computed from the signed file.
