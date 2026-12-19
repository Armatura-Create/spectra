# SPECTRA

Open-source Windows client for CS2 anti-cheat investigations: a player, at an admin's request,
runs a portable scanner that produces a signed, explainable report and shares the screen and
voice with the admin. Backends are self-hosted by communities and implement a public contract.

**Status:** in development, not usable yet. Protocol, mock backend and session core work; the Windows collectors compile but have not been run on Windows.

- Design: [`docs/DESIGN.md`](docs/DESIGN.md) — decisions D1–D37 in §0
- Phases: [`docs/PHASES.md`](docs/PHASES.md)
- Rules for contributors and AI agents: [`AGENTS.md`](AGENTS.md)

## License

Client: GPL-3.0 ([`LICENSE`](LICENSE)). The contract — `spec/`, `crates/spectra-protocol`, `crates/spectra-rules` and `mock-server` — is Apache-2.0, so backends (open or closed) can reuse it.
