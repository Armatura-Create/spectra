# SPECTRA privacy policy

Version of 2026-12-22. It applies to the SPECTRA client from this repository, version
0.1.0 and later. A short Russian version is in [`PRIVACY.ru.md`](PRIVACY.ru.md).

SPECTRA is a program that a CS2 community asks a player to run when it checks the player's
PC. The player starts it, sees what it will do, and decides whether to agree. This document
says what SPECTRA collects, where it sends it and who is responsible for it afterwards.

## Who receives your data

SPECTRA has no central server. **Each check is run by a community** (the operator of a game
server or a group of servers), on that community's own server. SPECTRA sends data only to:

- **the community's check server**: its address is in the file name
  (`SPECTRA_<server>_<code>.exe`) or in the link you paste, and SPECTRA shows it in large
  letters on the consent screen before anything is collected;
- **the community's media server**, if the check includes screen and voice: its address is
  shown on the consent screen as "Media server";
- **the STUN and TURN servers that the community's server names** when the check starts:
  they help the screen and voice connection get through your router (WebRTC).

**The SPECTRA project receives nothing.** SPECTRA has no telemetry, no analytics, no
crash reports and no update checks, and it does not talk to GitHub or to any server of
ours. One of the authors, [serv-up](https://github.com/serv-up), also runs the CS2 community
nodecs.net; it receives the data of the players it checks, like any other community and
only from its own checks. Other network requests that happen while it runs are listed in
[Other network requests](#other-network-requests).

The community decides why it checks you, which of the collected data it keeps, how long and
who can see it. It is responsible for that under its own privacy policy and the law that
applies to it. To see, correct or delete what a community stored about you, contact **that
community** (its website, Discord or forum). The SPECTRA project cannot see or delete it.

## Before you agree

Until you press "Agree", SPECTRA collects nothing about your PC. It only asks the check
server for the description of the check, and for that the server gets the session code,
the SPECTRA version and, like any website, your IP address. The description contains the
community and admin name (as the server reports them), whether screen, voice, recording and
chat are part of the check, how many days of history it covers, how many exact-path checks
it asks for, the media server address and the time limit. All of this is on the consent
screen.

If the file name has no server address and code (for example, the browser renamed the
file), SPECTRA looks for a check link in your clipboard and offers it on its first
screen. Anything else in the clipboard is ignored, and the clipboard is never sent.

You can decline. You can end the check at any moment with "End check" or by closing the
window: the scan, the screen and the microphone stop at once.

After the scan, **"What was sent"** shows the whole report the check server received, down
to every exact-path check and its result. Only the rating of each finding (how serious
and how certain it is) is left out there: the admin sees it. Besides the report, the server
receives the progress of the check, described below.

## What SPECTRA collects after you agree

The report is described field by field in
[`spec/schemas/report.schema.json`](spec/schemas/report.schema.json). Anything outside that
schema is not in the report. It covers the last N days of history, at most 90; the community
sets N (usually 30) and the consent screen shows it.

**Processes and their files.** Running processes: name, process and parent ids, owner
(Windows account SID, a permanent identifier of the account), start time and the
executable file. The command line is collected only for `cs2.exe` and for processes whose
executable is unsigned or has an invalid signature. A command line can contain anything
the program was started with; only what follows the words named under CS2 below is
replaced.

**File metadata** (for the files of processes, drivers, CS2 and its modules, and for
exact-path checks that ask for it): path, size, creation and modification time, SHA-256
hash (files up to 256 MB), version information (product, company, file version,
original file name) and the digital signature (signer, issuer, status, time). Not the contents.

**Kernel drivers**: loaded modules and installed driver services, with the metadata of
their files.

**Traces of programs and scripts** (`.exe`, `.dll`, `.sys` and other executable files, and
scripts such as `.bat`, `.ps1`, `.py`, `.js`, `.lua`, `.jar`, `.ahk`): Windows Prefetch
(launches, and the executable files each program loaded), the background activity
moderator (BAM), the Program Compatibility Assistant log (Windows 11), the NTFS change
journal (USN) of every fixed disk (such files created, deleted or renamed), and a few
Windows event log entries: logs being cleared, services and drivers being installed, and
files that Windows Code Integrity blocked or could not verify. These entries have a path or
program name and times (Prefetch also the number of launches), not the file metadata above;
for the change journal, also its id and how far back it goes. **Except for BAM, they belong to the whole PC**:
if other people use it, their programs are in them too. Windows keeps the Amcache file
locked; SPECTRA does not get around that and reports it as unavailable.

**CS2**: the installation folder, build, launch options, the game's executable files,
the config files (`.cfg` and `.vcfg`, up to 64 KB each and 1 MB in total), the list of
demos (name, size, time; not the demos) and the third-party modules CS2 itself recorded
as loaded into the game. **A config line that mentions `password` or the server token
`sv_setsteamaccount` is replaced whole before sending; in launch options and command
lines the value after such a word is replaced with `[redacted]`.** Configs are taken from
the game folder and from the Steam account that is signed in now, not from other accounts.
The rest of a config is sent as text and can contain, for example, your chat binds, your
in-game name or server addresses.

**Steam**: the SteamID64 of the signed-in account and of the other Steam accounts that have
signed in on this PC, with the time of their last sign-in, and the id of the Steam game
that is running now, whichever it is. **Not** the names of Steam profiles.

**Devices**: USB, HID and PCI devices with their class, description, vendor and product id
and driver. **A serial number or a Bluetooth address in the device id is replaced with
`[serial]`** (version 0.1.0 replaced only the serial numbers of USB and HID devices).

**Windows Defender**: whether real-time protection is on, and the path, process and
extension exclusions.

**Windows**: edition, version and build, architecture, last boot time; Secure Boot,
memory integrity (HVCI), test signing, kernel debugging and the vulnerable driver
blocklist; whether SPECTRA runs elevated and under which accounts; how many monitors
there are and which one is shared.

**Exact-path checks from the community** ("probes"): whether a file or registry entry
exists at an exact path the community named; for files, if asked, the file metadata above;
for registry entries, if asked, **the value** (numbers and strings up to 1 KB). A registry
value can be personal. If its name or key contains `password` or `setsteamaccount`,
`[redacted]` is sent instead (since version 0.1.1); a secret under another name is not
recognized. The paths can also belong to other Windows accounts on this PC. No wildcards and no folder listings,
at most 5000 checks. You see their number before agreeing and every one of them in "What
was sent".

**Results**: which checks ran and their status, the rules applied and what they found, and
when the in-game code, if the community uses one, was shown to you; when the scan ran, and
how far your PC's clock is from the server's.

**About SPECTRA itself**: its version, the hash of its executable and the protocol version.

**Progress of the check**, sent apart from the report at every change and at least every 15
seconds until the check ends: the stage and percent, how many monitors there are and
which one is shared, whether the screen and voice work, and whether the microphone is on.

**File paths can contain your Windows user name** (for example
`C:\Users\<name>\Downloads\...`), and file names can contain other personal words.
SPECTRA sends paths as they are.

**What SPECTRA does not collect**: the contents of your files (except CS2 configs as
described above), passwords from configs, the memory of the game or other programs,
other monitors, system and game sound, the names of Steam profiles, browser history,
messages or documents. The admin does see whatever is on the monitor you share.

## Screen, voice, chat and recording

These are part of a check only if the consent screen lists them.

- **Screen**: one whole monitor, shown live to the admin. You choose it in the Windows
  sharing dialog, and the admin can ask you to show another one. Single windows and other
  monitors are not shared. **Everything on that monitor is visible**, messages and
  notifications included: close what you do not want to show.
- **Voice**: your microphone and the admin's voice. You can choose chat only or mute the
  microphone. Game and system sound are not sent.
- **Chat**: text messages between you and the admin go through the check server.
- **Recording**: if the consent screen says so, the community's server records the screen
  and both voices. SPECTRA shows "● Recording" from the start until the server says that it
  has stopped. The recording is made and stored by the community, not by SPECTRA. Like any
  program, SPECTRA cannot tell if a server records without announcing it.

The check server also learns what every server learns: your IP address and the time of the
check. The media server and the STUN/TURN servers see your IP address too. To connect the
screen and voice, the media server also receives the network addresses WebRTC finds on
your PC; these can include addresses in your home network or VPN.

## What stays on your PC

SPECTRA installs nothing and writes nothing to the registry. While it runs, Microsoft
WebView2 keeps a temporary folder in `%TEMP%`; SPECTRA deletes it on exit, or on the next
start after a crash. The session key and the report live only in memory. To remove
SPECTRA, delete the file you downloaded.

## Other network requests

Besides the community's servers above, these requests can happen while SPECTRA runs. None
of them carries data from the report.

- **Certificate checks by Windows.** SPECTRA checks the server's HTTPS certificate with the
  Windows certificate store (`rustls-platform-verifier`). For the server's own certificate
  Windows may ask the certificate authority whether it was revoked (OCSP or a revocation
  list), fetch an intermediate certificate the server did not send (the AIA address in the
  certificate), and update its root certificates from Microsoft. These addresses come from
  the certificate and from Windows, not from SPECTRA. The authority sees your IP address and
  which certificate is being checked. If the answer does not come, the connection still
  goes on (a failed revocation lookup is ignored); a revoked or invalid certificate stops
  it.
- **Microsoft Edge WebView2.** The SPECTRA window is drawn by the WebView2 Runtime, a
  Microsoft component that is part of Windows 11 and installed separately on Windows 10. The
  window loads only pages built into SPECTRA and is not allowed to reach the network
  (content security policy); that is why SPECTRA turns off the SmartScreen check of web pages
in this one window. SmartScreen in Windows and in your browser is not changed.
  WebView2 is updated by Microsoft independently of SPECTRA, and Microsoft may collect
  diagnostic data from it according to your Windows diagnostic data settings. See the
  [Microsoft Privacy Statement](https://www.microsoft.com/privacy/privacystatement) and the
  [WebView2 data and privacy notes](https://learn.microsoft.com/microsoft-edge/webview2/concepts/data-privacy).

We have not measured these requests with a traffic capture on every Windows version; the
list is based on how the components are documented and configured.

## Retention and deletion

SPECTRA keeps nothing after the window closes. The community's server keeps the report,
the chat and the recording for as long as its own policy says. Our guide for communities
recommends **30 days**, longer only for an open appeal, and deleting data on request
([`docs/BACKEND_GUIDE.md`](docs/BACKEND_GUIDE.md), section 8). Ask the community that
checked you to see or delete your data.

## Children

SPECTRA is used by game communities that set their own age rules. It does not ask for or
collect your age. A check shares your screen and voice: if you are under age, ask a parent
or guardian first.

## Changes and contact

Changes to this policy are made in this file; its history is the Git history of
[`PRIVACY.md`](https://github.com/Armatura-Create/spectra/commits/main/PRIVACY.md).
Questions about SPECTRA itself: [GitHub issues](https://github.com/Armatura-Create/spectra/issues).
Security problems: [`SECURITY.md`](SECURITY.md). Questions about data a community stored:
that community.
