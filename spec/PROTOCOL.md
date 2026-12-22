# SPECTRA protocol 1.0

> License: Apache-2.0. Audience: developers of community backends.
> Status: stable, spoken by clients 0.1.x. Changes follow semver: a MINOR only adds (§4), a MAJOR gets a new `/vN` prefix.
> Practical advice on top of this contract: [`docs/BACKEND_GUIDE.md`](../docs/BACKEND_GUIDE.md).
> Key words MUST, SHOULD, MAY are used as in RFC 2119.

SPECTRA is an open-source Windows client that runs a player check requested by a
community admin: it scans the player's PC, uploads a signed report, and shares the
screen and voice with the admin. **You implement the backend.** This document, together with
the files next to it, is everything you need. You do not need to read the client code.

| File | What it is |
|---|---|
| `openapi.yaml` | Endpoints, headers, status codes |
| `schemas/*.schema.json` | JSON Schema 2020-12 of every message, **generated from the client's types** (source of truth for shapes) |
| `examples/*.json` | Valid examples; each is checked against its schema and the client types in CI |
| `test-vectors/*.json` and `examples/report-envelope.test-vector.json` | Deterministic signatures to test your verification code |
| `../mock-server` (Rust) | Executable reference behaviour of this document; run it to see real responses (`cargo run -p mock-server -- --help`) |

## 1. What the client guarantees, and what it doesn't

- The client never executes anything it receives (rules are declarative data), never sends file contents (except CS2 `.cfg`/`.vcfg` files and capped registry values), never reads process memory, and never controls the player's input.
- Requests after `claim` and the report are signed by a per-session Ed25519 key. This proves integrity and freshness, **not** that the binary is genuine: anyone can build the open-source client and change it. Your admins MUST treat the live screen session as the primary defense against a forged client, and the report as an investigation aid. It is not a verdict.

## 2. Flow

```
Admin creates session ─► backend shows the player a page with a download button
Player downloads SPECTRA_<host>_<CODE>.exe (served by you) ─► runs it (UAC)
client  GET  /.well-known/spectra                    (discovery)
client  GET  {api}v1/sessions/{CODE}                 (pre-consent info)
        … player reads the consent screen, clicks "Agree" …
client  POST {api}v1/sessions/{CODE}/claim           (signed with the new key)
client  GET  control_url  (SSE)        ║  WHIP publish screen+mic, WHEP play admin voice
client  POST {api}v1/sessions/{id}/state (progress, heartbeat)
client  PUT  {api}v1/sessions/{id}/report
        … conversation with the admin, optional chat …
backend SSE session_ended  or  client POST {api}v1/sessions/{id}/end
```

## 3. Session source and the download

The client learns the backend and the code from **its own file name**:

```
SPECTRA_<host>[~<port>]_<code>[ (n)|(n)|-n].exe
host  lowercase IDNA A-label (punycode), [a-z0-9.-]
port  1..65535; "~" because ":" is illegal in Windows file names; omit for 443
code  Crockford Base32 (0-9 A-H J K M N P-T V-Z), 10..16 chars (≥ 50 bits)
```

Browser suffixes such as ` (1)` are tolerated. Example: `SPECTRA_cs.example.com_K7F2QX9A3M.exe`.

Backend requirements:

- You MUST serve the official release binary **yourself**, with
  `Content-Disposition: attachment; filename="SPECTRA_<host>_<CODE>.exe"`. A redirect to GitHub cannot set the file name.
- You SHOULD show the binary's SHA-256 and a link to the matching official release on the download page, so the player can verify that they got the unmodified build. Every release lists the SHA-256 and carries a build provenance attestation (`gh attestation verify <file> --repo Armatura-Create/spectra`). Never modify the file: its hash would no longer match a release.
- Fallback for renamed files: any `https://` URL with a `spectra_session=<CODE>` query parameter, which the player pastes or the client finds in the clipboard. Host and port come from the URL. Plain `http` is never accepted.

## 4. Discovery and versioning

`GET https://<host>[:port]/.well-known/spectra` → [`discovery`](schemas/discovery.schema.json).

- `api_base` MUST be `https`, MUST have the **same origin** as the session, and MUST end with `/`. Endpoint paths are relative to it. Otherwise the client refuses: the origin is what the player consented to.
- `protocol_versions` lists the `MAJOR.MINOR` versions you speak. The client requires the same MAJOR. A MINOR only adds optional fields, events and capabilities. Both sides MUST ignore unknown fields in messages they receive. Rulesets are the exception (§8).
- Every request carries `Spectra-Protocol: 1.0` and `User-Agent: SPECTRA/<version>`. Answer 400 `invalid_request` if an API request lacks the header, and 426 `protocol_unsupported` if its MAJOR is not one you speak.

## 5. Pre-consent info and claim

`GET {api}v1/sessions/{code}` → [`session-info`](schemas/session-info.schema.json) ([example](examples/session-info.full.json)).
It contains everything the player agrees to. Its `expires_at` is the **claim deadline of the one-time code** (keep it short, e.g. 10 minutes); `max_duration_s` is how long the session lasts **after** claim. Once the code is claimed, this endpoint answers 409 `session_consumed`. The info contains community, admin, `capabilities`, `media_origin`, `probe_count`, `ruleset` (id, version, **sha256**), the inventory window and the time limit, plus `server_time`. It has no secrets. You MUST rate-limit this endpoint per IP.

`POST {api}v1/sessions/{code}/claim` with [`claim-request`](schemas/claim-request.schema.json):

- The request is signed (§6) with the private key matching `client_public_key`. Verify it with that key: this is proof of possession.
- `consent` repeats what the player saw. You MUST reject the claim (400) if `capabilities`, `ruleset_sha256`, `media_origin` or `probe_count` differ from your session info.
- The code is **single use**: claim it atomically. A repeated claim **with the same `client_public_key`** (a client retrying after a lost response, with a fresh signature) MUST return the original response. A claim with any other key returns 409 `session_consumed`.
- `probe_count` MUST equal the number of probes in the ruleset you return. The player consents to that number, and the client checks it against the pinned ruleset.
- The response is [`claim-response`](schemas/claim-response.schema.json). Its `expires_at` is claim time + `max_duration_s`. It contains `session_token`, `server_time`, `control_url`, `media` (if `live_media`), the full `ruleset`, and `challenge` (if `identity_challenge`). The client aborts with `end{reason:"consent_mismatch"}` if anything differs from session info, including the ruleset hash (§8).

## 6. Request signatures

After claim, every request carries `Authorization: Bearer <session_token>` **and**:

```
Spectra-Timestamp: <unix seconds, client clock corrected by server_time>
Spectra-Nonce:     <16 random bytes, base64url without padding>
Spectra-Signature: base64url(Ed25519(payload))

payload = METHOD "\n" PATH_AND_QUERY "\n" TIMESTAMP "\n" NONCE "\n" hex(SHA-256(body))
```

- `METHOD` is upper-case. `PATH_AND_QUERY` is the request path as sent, **including** the `api_base` path (for example `/spectra-api/v1/sessions/s1/state`). `body` is the request body **exactly as transmitted**: for the gzip report upload it is the compressed bytes, so you can verify the signature before decompressing. `hex` is lower-case. For an empty body (GET) it is the SHA-256 of zero bytes.
- You MUST verify with the key registered at claim, using strict Ed25519 verification (reject non-canonical signatures and small-order keys). Reject if `|your_now − TIMESTAMP| > 60 s`. Reject a nonce already seen for this session within at least 120 s. Respond 401 with `signature_invalid` or `replay_detected`.
- Player clocks are often wrong. The client computes `offset = server_time − local_now` from your responses and signs with `local_now + offset`. Keep `server_time` accurate.
- Test your implementation against [`test-vectors/request-signature.json`](test-vectors/request-signature.json).

## 7. Progress, report, end, chat

- `POST …/state` ([schema](schemas/state-update.schema.json)): stage, status and percent, monitor count and the streamed monitor, media state. Monitor indexes (`displays.streamed_index`, `request_monitor_switch.target_index`) are 0-based, with monitors ordered left to right, then top to bottom. `streamed_index` is absent when nothing is streamed or the client cannot tell which monitor it is. `media.microphone` says whether the admin can hear the player: `on`, `muted` (by the player, for now), `chat_only` (the player chose to answer in the chat) or `unavailable` (no microphone, or Windows denies access). It is optional: accept a state without it. Sent on every stage or media change and at least every 15 s as a heartbeat. Treat 60 s of silence as "connection lost".
- `PUT …/report`, `Content-Encoding: gzip`, `Idempotency-Key: <report.report_id>`, body = [`report-envelope`](schemas/report-envelope.schema.json) wrapping a [`report`](schemas/report.schema.json):
  - `report.session_id` MUST equal the session and the `Idempotency-Key` MUST equal `report.report_id`, otherwise 400 `invalid_request`.
  - Verify: `envelope == "spectra.report-envelope/1"`, `alg == "Ed25519"`, `canonicalization == "JCS-RFC8785"`, `public_key` equals the key registered at claim, and the signature verifies over **JCS (RFC 8785) of `report`**. Re-serializing the JSON does not break the signature. Test with [`examples/report-envelope.test-vector.json`](examples/report-envelope.test-vector.json), signed with the public test key from §6.
  - Responses: 201 stored; 200 same `report_id` with identical content; 409 `report_conflict` if a different report exists for the session; 413 `report_too_large` above your limit, which MUST be at least 20 MiB compressed.
  - Numbers in reports are safe integers only (±(2^53−1)). 64-bit values (USN, registry QWORD, SteamID64) are decimal strings. There are no floats.
  - `signature.kind` says where a valid signature comes from: `embedded` (Authenticode in the file), `catalog` (a Windows catalog), `package` (a file of an MSIX/Store package, covered by the package signature through its block map). `unsigned` always means *verified* unsigned; a file that could not be checked is `not_checked` or `error`.
  - `inventory.cs2.trusted_launch` is CS2’s own record (`trustedlaunch.cfg`) of third-party modules that were loaded into the game, within the inventory window: unique paths with the number of launches, the latest launch (CS2 keeps ~7-minute precision) and the file as it is on disk now (`null` if deleted).
  - System and history facts:
    - `environment.os.boot_time` is the last boot as Windows reports it; with Fast Startup a shutdown is not a boot.
    - `inventory.processes[].is_client` is `true` for the SPECTRA client: its own process and, since client 0.1.1, any other running copy of the same executable (same SHA-256; players start the file twice). Client 0.1.0 marked only its own process. Until releases are code-signed the client runs unsigned, often from Downloads; the built-in rules skip it, and your rules can do the same with `{"field": "is_client", "is": {"eq": false}}`.
    - `identity_binding.challenge`: `issued` is `true` if the client had an in-game code before it sent the report (in the claim response or as `challenge_issued`; a code sent later is not in the report). `displayed_at` is when the window first showed a code, by the player's own clock (`timing.clock_skew_ms` says how far off it is); client 0.1.0 always sent `null`.
    - `inventory.drivers` joins loaded kernel modules and driver services by path. `image` always carries the path, also when the file is gone (`file_missing: true`, nothing else known about it). Windows lists loaded modules in its ANSI code page: a path that lost letters there has `?` in their place, `file_missing` is `false` and the signature is `not_checked` because nothing is known about the file. The `drivers` check then says `some_driver_paths_lost_characters`, and a built-in rule reports the driver.
    - `inventory.pca` (Windows 11 22H2+) is the Program Compatibility Assistant's record: the last launch of each program, no hashes. `inventory.amcache` is always empty: the hive is held by the system, and `history.amcache` says `amcache_locked_by_system`.
    - `inventory.eventlog[].summary` is written by the client in English from the event's fields. User names are left out.
    - `inventory.prefetch[].referenced_executables` are paths as Windows records them (`\VOLUME{…}\…`). Data files are not sent.
    - `inventory.devices[].instance_id`: a device's own serial number and the address of a Bluetooth device are replaced with `[serial]` (client 0.1.0: only USB and HID serial numbers). Vendor and product ids stay.
  - History checks state what they cover: `coverage.from` is where the data really starts. Logs and the change journal roll over by size, often within days or hours, so it can be later than the requested window.
  - Some limitation codes are facts that rules can match (`checks` by `id` and `limitations`):
    - `history.prefetch`: `prefetch_disabled`, `sysmain_disabled`, `prefetch_empty`;
    - `history.usn`: `usn_journal_created_in_window`, `usn_journal_shorter_than_window`, `usn_journal_inactive`;
    - `history.eventlog` and `codeintegrity`: `<log>_log_shorter_than_window`, `<log>_log_requires_administrator`, where `<log>` is `security`, `system` or `code_integrity`;
    - `history.pca`: `pca_record_not_present` (Windows 10 and early Windows 11);
    - `drivers`: `some_driver_paths_lost_characters`;
    - any check: `requires_administrator`. The client always runs elevated, so seeing it means something went wrong.
  - `checks` are in execution order, which is fixed for a client version. The last one is `rules`: the evaluation of the built-in rules and yours. It is `partial` if some rules were rejected (`rules.rejected`) and `failed` if the evaluation did not finish; then `findings` is empty and means nothing.
  - Reading the report: a check with `status: "completed"` and no findings is clean **within its stated limitations**. `partial`, `failed`, `unavailable` and `skipped` are never clean. `findings[].evidence[].ref` points into `inventory`. The client never computes an overall verdict, and you SHOULD NOT present one as automatic.
- `POST …/end` ([schema](schemas/end-request.schema.json)): the player pressed "End check", or the client hit a fatal problem. Show the admin the stage at which it happened.
- After the session has ended (either side) or passed its `expires_at`, answer every session request with 410 `session_expired`.
- `POST …/chat` ([schema](schemas/player-chat-message.schema.json)), only with the `chat` capability: deduplicate by `client_msg_id`, max 1000 characters.

## 8. Rulesets and probes

[`ruleset`](schemas/ruleset.schema.json) ([examples](examples/ruleset.rules-and-probes.json)) is declarative data:

- **Strict parsing.** The client rejects the whole ruleset if it has any unknown field or operator. Rules are never applied partially.
- **Pinned hash.** `session-info.ruleset.sha256 = hex(SHA-256(JCS(ruleset JSON exactly as you send it in the claim response)))`. Defaults count: omitting `"effect":"report"` and sending it explicitly are different documents with different hashes.
- **Probes** check exact paths only. There are no wildcards and no directory listing, `..` is not allowed, nor is a path component that ends with a dot or a space (Windows trims those, so `.. ` would mean `..`), and there are at most 5000 probes with a 120 s budget. File paths are `X:\…` or start with `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `%PROGRAMFILES%`, `%PROGRAMFILES(X86)%`, `%STEAM%` or `%CS2%`, all expanded for the **player's** profile. Registry paths start with `HKLM\`, `HKCU\` (the player's hive) or `HKU\`. Results land in `report.inventory.probes`, and the player sees every probe in "what was sent".
- **Probe results** (`inventory.probes`, one per probe, sorted by `probe_id`):
  - `exists` is filled whenever it could be determined, whether or not `exists` was in `collect`. `null` means "unknown": see `error`.
  - Files: `file` holds only what was asked for. `metadata` gives size, times and PE version info; `sha256` gives the hash (or `sha256_skipped`); `signature` gives the Authenticode result (otherwise `signature.status` is `not_checked`). A folder may be probed for existence and metadata; asking it for `sha256` or `signature` gives `error: "directory"`.
  - Registry: `registry.last_write` only with `metadata`; `value_type` and `value` only with `value`. Numbers are decimal strings, `expand_sz` is not expanded, strings are cut to 1 KiB (`error: "value_truncated"`, `value` holds the first 1 KiB). Other value types are not read (`error: "unsupported_value_type"`). If the value name or the key path contains `password` or `setsteamaccount` (any case), the value is not read either: `value` is `"[redacted]"`, with its `value_type` and no error (since client 0.1.1).
  - `error` codes: `variable_unresolved` (e.g. `%CS2%` without CS2), `invalid_path`, `device_name` (a component such as `CON` or `COM1`: never opened), `network_path` (UNC path or network drive: never touched, the client talks only to your backend), `access_denied`, `os_error_<n>` (Windows error number), `directory`, `unsupported_value_type`, `malformed_value`, `value_truncated`, `not_run_time_budget` (the 120 s budget ran out before this probe).
  - Device names, network paths and NTFS streams (`file:stream`) are never probed: the client refuses them before touching the disk. Every other exact path is probed.
  - The `probes` check is `partial` if any probe has an error other than `value_truncated`, and `partial` with `truncated: true` if the budget ran out. Without probes it is `skipped` (`no_probes_in_session`).
- **Probes-only mode.** You MAY send probes without rules and match the results on your side. This keeps your detection logic off players' machines. Probe paths still reach the client.
- Numbers are safe integers. Regular expressions use Rust `regex` syntax (linear time, no look-around or backreferences).
- **Facts are the report itself.** `match.fact` is a dotted path to a collection in the report JSON: an array yields its elements (`inventory.processes[3]`), and an object yields itself (`environment.security`). `where[].field` is a dotted path inside one element, exactly as in [`report.schema.json`](schemas/report.schema.json) (for example `image.signature.status`). The client validates both against the schema and rejects a rule with an unknown collection or field. Allowed collections:
  `environment.os`, `environment.security`, `environment.elevation`, `environment.displays`, `identity_binding`, `identity_binding.steam`, `identity_binding.steam.known_accounts`, `checks`, `inventory.processes`, `inventory.drivers`, `inventory.prefetch`, `inventory.bam`, `inventory.amcache`, `inventory.pca`, `inventory.usn_journals`, `inventory.usn`, `inventory.eventlog`, `inventory.cs2`, `inventory.cs2.files`, `inventory.cs2.configs`, `inventory.cs2.demos`, `inventory.cs2.trusted_launch`, `inventory.cs2.trusted_launch.modules`, `inventory.devices`, `inventory.defender`, `inventory.probes`.
- **Semantics.** A `match` is true if at least one element satisfies every predicate, and those elements become the evidence. A missing or `null` field matches only `exists: false`. For an array field (for example `inventory.usn` → `reasons`), a predicate holds if it holds for any element. `all`, `any` and `not` are boolean, and evidence is the union of the true branches. `finding` refers to another rule, suppress rules included (they run first), and cycles or dangling references reject the rule. One finding is produced per rule; its `id` equals the rule id, with at most 50 evidence references. Comparisons (`eq`, `in`, `not_in`) are exact; use `glob` (case-insensitive `*`/`?`) or `regex` for paths.
- **Type checking.** Operators are checked against the field's schema type when the rule is compiled: `regex`/`glob` need strings, `range` needs integers (64-bit values are strings), `eq`/`in` values must have the field's type and, for enums, be an allowed value (`"unsignd"` is rejected). Objects accept only `exists`. At most 64 predicates per rule.
- **Advice.** A rule MAY carry `advice`: what the admin should check next, in plain words (for example, what to ask the player and which innocent causes are common). The client copies it into the finding unchanged (`findings[].advice`, `null` without it). Every built-in rule has advice. Show it next to the finding: admins who are new to checks rely on it.
- **Suppression is visible.** `effect: suppress` rules run first and hide the facts they match from the other rules. They need at least one predicate per `match`, cannot use `finding`, and still produce a finding (with their own severity) that lists what they hid.
- **Reserved ids.** Ids starting with `builtin/` belong to the client's built-in rules; backend rules with that prefix are rejected.
- **Built-in rules** ship with the client (`crates/spectra-rules/builtin/meta.json`); their version is in `report.rules.builtin_version`. You can correlate with them through `finding`.
- **Server-side matching.** The engine is the Apache-2.0 crate `spectra-rules`, so a backend can run the same rules over a received report.

## 9. Control channel (SSE)

`GET control_url` with the signed headers (§6); `text/event-stream`. Frame: `id:`, `event: <name>`, `data: <json>`. The JSON form `{"event","data"}` is described by [`control-event`](schemas/control-event.schema.json).

| Event | When |
|---|---|
| `admin_joined` / `admin_left` | The admin opens or leaves the session view (avatar and voice indicator) |
| `request_monitor_switch` | The admin asks to see another monitor |
| `recording_started` / `recording_stopped` | Recording state; the client shows "● Recording" |
| `challenge_issued` | In-game challenge code to display |
| `identity_result` | `confirmed` / `mismatch` / `unavailable` (no details reach the player) |
| `chat_message` | Admin message (shown as plain text) |
| `session_expiring` | Warning, for example 300 s before `max_duration_s` |
| `session_ended` | End of session; the client cleans up and exits |
| `ping` | Keep-alive, at least every 30 s |

The client ignores unknown event names and reconnects with `Last-Event-ID`. It drops the stream and reconnects if a line is longer than 64 KiB or one event's `data` is larger than 256 KiB. Every (re)connection is a new signed GET with a fresh timestamp and nonce, so a stock browser `EventSource` with automatic reconnects is not a valid client. On reconnect, replay the events with `id` greater than `Last-Event-ID`.

## 10. Live media (capability `live_media`)

- WHIP ([RFC 9725](https://www.rfc-editor.org/rfc/rfc9725)) at `media.whip_url`: one peer connection with the screen video (simulcast layers: high for live, low for recording) and the microphone (Opus). WHEP at `media.whep_url`: the admin's voice. Both use `Authorization: Bearer <media_token>` (not request-signed, so standard WHIP/WHEP servers work). Both URLs MUST be on `media_origin`.
- Non-trickle ICE: the client sends a complete offer. Provide STUN/TURN in `ice_servers` with short-lived TURN credentials.
- The client streams only a whole monitor, never a window, and never captures system audio.
- Recording (capability `recording`) is yours to implement. Recommended: the low simulcast layer plus both voices in one file (about 150–250 MB per hour). Send `recording_started` and `recording_stopped`.
- WHEP is an IETF draft at the time of writing, so check the version your media server implements.

## 11. Errors

`application/problem+json` (RFC 9457) with a machine-readable `code` ([schema](schemas/problem.schema.json)):

| code | status | Client behaviour |
|---|---|---|
| `invalid_request` | 400 | Bug report: the request violated the schema |
| `consent_mismatch` | 400 | The claim's consent differs from your session info |
| `session_not_found` | 404 | Explains and exits |
| `session_expired` | 410 | Explains and exits |
| `session_consumed` | 409 | Explains and exits |
| `protocol_unsupported` | 426 | Shows `releases_url` |
| `signature_invalid` / `replay_detected` | 401 | Fails the request |
| `rate_limited` | 429 | Retries after `Retry-After` |
| `report_conflict` | 409 | Stops uploading |
| `report_too_large` | 413 | Stops uploading |
| `capability_unavailable` | 409 | Disables the feature |

Network errors, 429 and 5xx are retried with exponential backoff (1 → 30 s, with jitter) while the session is alive. Other 4xx responses are not retried.

## 12. Backend security and privacy checklist

- [ ] HTTPS everywhere (session origin, API, media, TURN over TLS where possible).
- [ ] Codes: ≥ 50 bits, short TTL, single-use claim, rate-limited lookups.
- [ ] Signature verification, ±60 s window, nonce store, strict Ed25519.
- [ ] Consent fields in the claim match the session info. The ruleset hash is computed over the exact bytes you send.
- [ ] Report verified against the claimed key before it is shown to admins.
- [ ] Player-supplied text (chat, report strings) escaped in the admin UI. Reports are untrusted input.
- [ ] Serve the official binary, show its SHA-256 and the release link.
- [ ] Publish a privacy policy. Recommended retention for reports and recordings: **30 days**. Tell players how to request deletion.
- [ ] Never treat a report as an automatic verdict.
