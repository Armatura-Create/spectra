# Building a SPECTRA backend

A practical guide for communities that want to check players with SPECTRA. The normative
contract is [`spec/PROTOCOL.md`](../spec/PROTOCOL.md) with the schemas and the OpenAPI file
next to it; this guide explains how to get it right in practice and links the sections.

You build three things:

1. an **admin side**: create a session, watch the player, read the report;
2. the **API** the client talks to (discovery, session, claim, state, report, control
   channel, chat, end);
3. **media**: a WHIP/WHEP server such as [MediaMTX](https://github.com/bluenviron/mediamtx)
   behind your own authorization, plus STUN/TURN.

Run the reference implementation first: `cargo run -p mock-server -- --rules --chat`
gives you every endpoint and error, and `/mock/admin?code=…` is a minimal admin page
(screen, voice, chat and a report view). Compare your answers with it.

## 1. Serving the executable

The client learns your host and the session code **from its own file name**
(PROTOCOL §3), so you must serve the file yourself:

```http
HTTP/1.1 200 OK
Content-Type: application/vnd.microsoft.portable-executable
Content-Disposition: attachment; filename="SPECTRA_cs.example.com_K7F2QX9A3M.exe"
```

- Take the official release from GitHub, verify it once (`sha256sum -c SHA256SUMS.txt`
  and `gh attestation verify <file> --repo Armatura-Create/spectra`), and serve it
  **byte for byte**. Never patch or repack it: the player can only check a hash that
  matches the release.
- A non-default port goes after `~` (`SPECTRA_cs.example.com~8443_K7F2QX9A3M.exe`): `:` is
  not allowed in Windows file names. IDN hosts go in punycode.
- A redirect to GitHub cannot set the file name. Serve the bytes from your origin.
- On the download page, show **the SHA-256 and a link to the release** it belongs to, and
  a short note: "SPECTRA is open source; Windows warns because the file is not
  code-signed yet".
- Also show the fallback link `https://cs.example.com/…?spectra_session=K7F2QX9A3M`. If the
  browser renamed the file, the player pastes it into the client (or the client finds it in
  the clipboard).

## 2. Sessions and codes

- Codes are Crockford Base32, 10–16 characters (≥ 50 bits), from a cryptographic random
  source. The code in `GET …/sessions/{code}` is all an attacker needs to see the
  pre-consent info, so rate-limit that endpoint per IP.
- Keep the claim deadline (`session-info.expires_at`) short: about 10 minutes from the
  moment the admin creates the session. `max_duration_s` (60 minutes is a good default)
  starts at claim.
- **Claim is atomic and single use** (PROTOCOL §5). Store the client's public key with the
  session. A repeated claim with the same key returns the original response (the client
  retries after a lost response); any other key gets 409 `session_consumed`.
- Reject a claim whose `consent` differs from your session info in `capabilities`,
  `ruleset_sha256`, `media_origin` or `probe_count`. The player agreed to exactly that.
- `server_time` must be accurate (NTP): players' clocks are often wrong, and the client
  signs with your time.

## 3. Verifying signed requests

Every request after claim is signed (PROTOCOL §6). The usual mistakes:

- **Hash the body as received.** For the report upload that is the gzip bytes. Verify
  before decompressing, and do not re-serialize JSON before hashing.
- **Use the path as sent**, including your `api_base` prefix and the query string.
- **Strict Ed25519** (reject non-canonical signatures and small-order keys); most libraries
  have a `verify_strict` or equivalent.
- **Window and nonces.** Reject `|now − timestamp| > 60 s`. Keep each session's nonces for at
  least 120 s and reject repeats with 401 `replay_detected`. A TTL cache keyed by
  `(session, nonce)` is enough.
- Test against [`spec/test-vectors/request-signature.json`](../spec/test-vectors/request-signature.json)
  and [`spec/examples/report-envelope.test-vector.json`](../spec/examples/report-envelope.test-vector.json)
  before you test against the client.

## 4. Rules and probes

- The ruleset hash is `SHA-256(JCS(the JSON exactly as you send it))` (PROTOCOL §8). Compute
  it over the same document you put into the claim response. The JCS here only has to
  handle integers: rulesets and reports have no floats.
- Send `probe_count` equal to the number of probes; the player sees that number before
  agreeing.
- Want to keep your signatures private? Use **probes-only mode**: send probes without rules
  and match the results on your side with the same engine (the Apache-2.0 crate
  `spectra-rules`). Probe paths still reach the player's PC and can be read there.
- Every rule should carry `advice`: what the admin should check next, in plain words.
  Admins who are new to checks rely on it.

## 5. Control channel, state and chat

- The control channel is SSE with signed GETs (PROTOCOL §9). Give every event an `id` and
  replay events after `Last-Event-ID` on reconnect. Send `ping` at least every 30 s.
- Keep one event well under 256 KiB and lines under 64 KiB; the client drops a stream over
  those limits and reconnects.
- The client posts `state` on every change and at least every 15 s. After 60 s of silence,
  show the admin "connection lost".
- Chat (capability `chat`): deduplicate player messages by `client_msg_id`, show them as
  plain text, at most 1000 characters.

## 6. Live media

- Put MediaMTX (or another WHIP/WHEP server) behind your own check of `media_token`. The
  mock server shows one way: it validates the token and relays the SDP to MediaMTX.
- Both endpoints must be on the `media_origin` you show in the consent.
- Players are often behind NAT: provide **TURN** (with short-lived credentials) in
  `ice_servers`, not only STUN.
- The client publishes simulcast (a high layer for live viewing, a low one for recording)
  with H.264 preferred, and the microphone as Opus. Record the low layer plus both voices if
  you record (about 150–250 MB per hour), and send `recording_started` and
  `recording_stopped`: the player sees a "Recording" mark.

## 7. Reports

- Verify the envelope (PROTOCOL §7) against the key registered at claim **before** an admin
  sees the report. Store the report as received; it is evidence.
- Accept at least 20 MiB compressed; answer 413 `report_too_large` above your limit.
- A report is untrusted input: escape every string in the admin UI (paths, process names,
  command lines, config contents and chat can all be crafted).
- **Never show an automatic verdict.** Show findings with their severity, confidence and
  advice, and show the limitations of each check: `partial`, `failed`, `unavailable` and
  `skipped` are never "clean". The admin decides, and the live session weighs more than the
  report: anyone can build a modified client.

## 8. Storing data and privacy

A report holds personal data: the player's SteamID64, file paths that contain the Windows
user name, the list of programs run in the last N days, device names, and CS2 configs.
Recordings hold the player's screen and voice.

- Publish a privacy policy that says what you collect, why, for how long and who sees it.
- Recommended retention for reports and recordings: **30 days**, longer only for an open
  appeal. Delete on request.
- Limit access to the admins who run checks, and log who opened which report.
- Tell players before the check that the screen and voice are shared and, if so, recorded;
  the client shows the same in the consent screen and marks recording while it lasts.
- Laws on recording and personal data differ by country; you, as the operator, are
  responsible for following them.

## 9. Checklist

The short list is PROTOCOL §12. Before you invite players:

- [ ] The download page serves the official binary with `Content-Disposition`, shows its
      SHA-256 and the release link, and offers the fallback link.
- [ ] Your answers match the mock server for every endpoint and error code.
- [ ] Signatures, nonces and the report envelope pass the test vectors.
- [ ] TURN works from a network behind NAT.
- [ ] The admin UI escapes report strings and shows limitations and advice, not a verdict.
- [ ] The privacy policy and the retention job are in place.
