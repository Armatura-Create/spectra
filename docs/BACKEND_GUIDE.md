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
  a short note on why the browser and Windows may warn (below).
- Also show the fallback link `https://cs.example.com/…?spectra_session=K7F2QX9A3M`. If the
  browser renamed the file, the player pastes it into the client (or the client finds it in
  the clipboard). The same link works with the file from the GitHub release, so offer that as
  an equal way: "download SPECTRA from GitHub and paste this link". A cautious player should
  not have to take the program from you.
- For the player this page is the download page of SPECTRA. Link its
  [privacy policy](../PRIVACY.md), [code signing policy](../README.md#code-signing-policy) and
  source code there, next to **your own** privacy policy (section 8).

### Why the browser and Windows warn

Browsers (Chrome, Edge) and Windows SmartScreen judge a downloaded program by its
signature and by how many people have downloaded it before. Releases of SPECTRA are not
code-signed yet: signing through SignPath Foundation is being prepared
([code signing policy](../README.md#code-signing-policy)). A new version is also
downloaded rarely at first. So a player may see "this file is not commonly downloaded" in
the browser or "Windows protected your PC" when starting it. Once releases are signed,
Windows will show **SignPath Foundation** as the publisher; a signed file still builds
reputation over time, so a warning can appear for a while after each new version.

What helps players, and what to put on the page:

- the SHA-256 of the file and the link to the release it came from, so the player can
  compare them (`Get-FileHash .\SPECTRA_*.exe`). Ask them to compare with the release page on
  GitHub, not only with your page;
- a plain explanation that an "uncommon", "suspicious" or "unrecognized" warning is about an
  unsigned or rarely downloaded file. A warning that names a virus or calls the file
  **dangerous** is a different case: the player should not run the file and should tell you,
  and you should compare its hash with the release and tell us in an issue;
- how to keep the file in the browser and start it, in the browser's own words: in Edge
  "…" → "Keep" → "Show more" → "Keep anyway", in Chrome "Download suspicious file" or "Keep"
  (the wording changes between versions); in the Windows dialog "More info" → "Run anyway".

Do not tell players to turn off their antivirus, SmartScreen, Defender or the browser's
Safe Browsing, and do not tell them to add SPECTRA to exclusions. A check never needs it,
and players who learn to do it are easier to trick. If an antivirus deletes the file,
first compare the hash of what you serve with the release. If it is the same, report it to the
vendor as a false positive with the release link, and to us in an issue; if not, stop serving
it.

Text you can use on the download page (replace `<SHA-256>` and `<release link>`):

> **Why does the browser or Windows warn?**
> SPECTRA is a free open-source program. Releases are not code-signed yet, and a new
> version is downloaded rarely at first, so Chrome, Edge or Windows may warn that the file
> is uncommon, suspicious or unrecognized. First check that the file is the official one:
> its SHA-256 must be `<SHA-256>`, the same as on the [release page](<release link>). Then
> choose "Download suspicious file" or "Keep" in the browser and, when you run it, "More
> info" → "Run anyway". If the hash differs, or a warning names a virus or calls the file
> dangerous, do not run it and tell us. You can also download SPECTRA from the release page
> and paste the link to your check. Never turn off your antivirus or SmartScreen for a check.

> **Почему браузер или Windows предупреждают?**
> SPECTRA - бесплатная программа с открытым кодом. Выпуски пока не подписаны цифровой
> подписью, а новую версию поначалу скачивают редко, поэтому Chrome, Edge или Windows могут
> предупредить, что файл редкий, подозрительный или неизвестный. Сначала проверьте, что файл
> официальный: его SHA-256 должен быть `<SHA-256>`, как на [странице выпуска](<release link>).
> Затем выберите в браузере «Скачать подозрительный файл» или «Сохранить», а при запуске -
> «Подробнее» → «Выполнить в любом случае». Если хэш другой или предупреждение называет вирус
> или опасный файл, не запускайте его и напишите нам. Можно скачать SPECTRA и со страницы
> выпуска, а в программу вставить ссылку на проверку. Не отключайте антивирус и SmartScreen
> ради проверки.

When releases are signed, replace the first sentences with: "SPECTRA is signed; Windows
shows SignPath Foundation as the publisher. A new version may still be uncommon for a
while."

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

A report holds personal data: the SteamID64 of every Steam account used on the PC, the
Windows account SID, file paths that contain Windows user names, command lines of unsigned
programs, traces of programs and scripts for the last N days (also of other people who use
the PC), devices, Defender exclusions, registry values your probes ask for, and CS2 configs.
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
- [ ] Your privacy policy and the retention job are in place, and the download page links
      SPECTRA's privacy and code signing policies.
