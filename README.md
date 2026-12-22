<h1 align="center">SPECTRA</h1>

<p align="center">
  <a href="https://github.com/Armatura-Create/spectra/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Armatura-Create/spectra/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Armatura-Create/spectra/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Armatura-Create/spectra?include_prereleases&sort=semver"></a>
  <img alt="Platform: Windows 10/11 x64" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-0078D6">
  <a href="spec/PROTOCOL.md"><img alt="Protocol 1.0" src="https://img.shields.io/badge/protocol-1.0-6f42c1"></a>
  <a href="LICENSE"><img alt="Client: GPL-3.0" src="https://img.shields.io/badge/client-GPL--3.0-blue"></a>
  <a href="spec/LICENSE"><img alt="Contract: Apache-2.0" src="https://img.shields.io/badge/contract-Apache--2.0-green"></a>
</p>

<p align="center">
  Open-source player checks for CS2 communities: a portable Windows scanner with a signed,
  explainable report, and a live screen and voice session with the admin.
</p>

---

An admin of a CS2 community suspects a player and asks for a check. The player downloads
SPECTRA from the community's site and runs it. After the player agrees, SPECTRA:

- **scans the PC**: processes and their signatures, kernel drivers, programs launched in
  the last days (Prefetch, BAM, PCA, the NTFS change journal, event logs), CS2 files,
  configs and the modules the game itself recorded as loaded, USB devices, Defender
  exclusions, plus exact-path checks the community asks for;
- **uploads a signed report** with findings that explain themselves: what was found, how
  serious it is, and what the admin should check next;
- **shares one monitor and the microphone** with the admin, who talks and writes but never
  controls the PC.

There is no verdict. The admin decides, and the live session weighs more than the report.

| Consent | Scan |
|---|---|
| ![The consent screen: the server address, what will happen and where the data goes](docs/images/consent.png) | ![The scan in progress, with the chat beside it](docs/images/scanning.png) |
| **What was sent** | **Voice and screen** |
| ![The report the server received, down to each probe](docs/images/sent.png) | ![Choosing voice or chat and sharing a monitor](docs/images/live.png) |

## For players

- There are two ways to get SPECTRA. From your community's check page: the file name
  carries the server address and the session code (`SPECTRA_<server>_<code>.exe`), so there
  is nothing to type. Or from the
  [releases](https://github.com/Armatura-Create/spectra/releases) here: start it and paste the
  link to your check. Nowhere else.
- Before it does anything, SPECTRA shows the server's address in large letters. Agree only
  if you know this community and expect a check from it.
- Check that a file from a community's page is genuine: its SHA-256
  (`Get-FileHash .\SPECTRA_*.exe`) must match the one in the
  [release](https://github.com/Armatura-Create/spectra/releases). Open the release yourself:
  a dishonest page can show any number. Releases are not code-signed yet (see
  [Code signing policy](#code-signing-policy)), so Windows warns about the file.
- SPECTRA asks for administrator rights: Windows keeps the launch history it reads behind
  them.
- It never installs anything, never runs in the background, never sends your files' contents
  (except CS2 configs, with password lines removed) and never controls your mouse or
  keyboard. When you no longer need it, delete the downloaded file: nothing else is left.
- "What was sent" shows the whole report, except how serious each finding is rated. "End
  check" stops everything at any moment.
- Your data goes only to your community's servers and the connection servers they name,
  never to the SPECTRA project. What is collected and who is responsible for it:
  [privacy policy](PRIVACY.md) ([кратко по-русски](PRIVACY.ru.md)).

Requirements: Windows 10 22H2 or Windows 11, x64, with the WebView2 Runtime (built into
Windows 11).

## For communities and backend developers

SPECTRA has no central server. Each community runs its own backend that implements a public
contract:

- [`spec/PROTOCOL.md`](spec/PROTOCOL.md): the protocol, with [`openapi.yaml`](spec/openapi.yaml),
  JSON Schemas generated from the client's types, examples and test vectors;
- [`docs/BACKEND_GUIDE.md`](docs/BACKEND_GUIDE.md): serving the executable, verifying
  signatures, rules and probes, media, storing reports and privacy;
- [`mock-server`](mock-server): the executable reference with a test admin page (screen,
  voice, chat, a report a new admin can read):

  ```bash
  cargo run -p mock-server -- --rules --chat
  ```

- [`crates/spectra-rules`](crates/spectra-rules): the rule engine, so a backend can match
  the same rules on its side and keep its signatures private.

The contract (`spec/`, `spectra-protocol`, `spectra-rules`, `mock-server`) is Apache-2.0,
so open and closed backends alike can reuse it.

## Building

Rust stable (1.92 or newer) with the MSVC toolchain, Node.js LTS, and on Windows the Visual
Studio Build Tools with "Desktop development with C++".

```powershell
npm --prefix ui ci
npm --prefix ui run build
cargo build --release -p spectra-app
cargo test --workspace --all-features
```

The window and the collectors run on Windows only; the rest of the workspace builds and is
tested on Linux and macOS as well. Fuzz targets live in [`fuzz/`](fuzz).

## Security

SPECTRA runs elevated and talks to third-party servers, so it is built defensively: the
client executes nothing it receives, the window has no network access, every parser of
untrusted data is fuzzed. The threat model and how to report a vulnerability are in
[`SECURITY.md`](SECURITY.md).

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

**Status:** the application to SignPath Foundation is being prepared. Releases up to now,
including v0.1.1, are **not signed**; each release says whether it is signed. Until then,
check a file by its SHA-256 and build attestation ([`SECURITY.md`](SECURITY.md#verifying-a-release)).

How releases are signed, once the application is approved:

- Only files built by this repository's [release workflow](.github/workflows/release.yml)
  on GitHub-hosted runners, from a tagged commit, are signed and released: the portable
  `spectra-<version>-windows-x64.exe`. A trial signature uses SignPath's test
  certificate and is never released. Its metadata (product name `SPECTRA`, product version
  equal to the release version) is checked by SignPath before signing.
- Every request to sign a release is approved by hand by the approver below.
- The signer shown by Windows is **SignPath Foundation**.
- The signature says who built the file, **not who runs the check**: anyone can run a server
  for SPECTRA. Look at the address on the consent screen. If someone uses SPECTRA to deceive
  players, tell us in an [issue](https://github.com/Armatura-Create/spectra/issues).

Team roles:

- Authors (committers): [Armatura-Create](https://github.com/Armatura-Create) and
  [serv-up](https://github.com/serv-up);
- Reviewer: [Armatura-Create](https://github.com/Armatura-Create); changes from anyone else
  come as pull requests and are reviewed before they are merged;
- Approver (the only one): [Armatura-Create](https://github.com/Armatura-Create).

All team members must use multi-factor authentication on GitHub and SignPath.

Privacy: SPECTRA sends data to the servers of the community the player sees and agrees to; see
the [privacy policy](PRIVACY.md). Third-party components and their licenses are in
[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md); the window is drawn by Microsoft Edge
WebView2, see the [Microsoft Privacy Statement](https://www.microsoft.com/privacy/privacystatement).

## License

The client is [GPL-3.0](LICENSE). The contract — `spec/`, `crates/spectra-protocol`,
`crates/spectra-rules` and `mock-server` — is [Apache-2.0](spec/LICENSE).
