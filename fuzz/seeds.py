"""Writes a small starting corpus for every fuzz target into <out>/<target>/.

Seeds come from the public examples in spec/ and from hand-written samples; no data
from real machines. Usage: python3 fuzz/seeds.py <out-dir>
"""

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "spec" / "examples"
BS = chr(92)


def example(name: str) -> bytes:
    return (EXAMPLES / name).read_bytes()


def win(path: str) -> str:
    return path.replace("/", BS)


SSE = "".join(
    f"event: {doc['event']}\nid: {i}\ndata: {json.dumps(doc['data'])}\n\n"
    for i, doc in enumerate(
        json.loads(p.read_text("utf-8")) for p in sorted(EXAMPLES.glob("control-event.*.json"))
    )
)

SEEDS: dict[str, list[bytes]] = {
    "session_source": [
        b"SPECTRA_cs.example.com_K7F2QX9A3M.exe",
        b"SPECTRA_localhost~8443_K7F2QX9A3M (1).exe",
        b"spectra_xn--80ak6aa92e.com_k7f2qx9a3m-2.EXE",
        b"https://cs.example.com/s?code=K7F2QX9A3M",
        b"https://cs.example.com:8443/spectra?x=1&code=k7f2qx9a3m",
    ],
    "domain": [b"\x00cs.example.com", b"\x01xn--80ak6aa92e.com", b"\x00xn--pple-43d.com"],
    "ruleset": [
        example("ruleset.rules-and-probes.json"),
        example("ruleset.probes-only.json"),
        (ROOT / "crates" / "spectra-rules" / "builtin" / "meta.json").read_bytes(),
    ],
    "glob": [
        win("*/AppData/Local/Temp/*.exe\0C:/Users/p/AppData/Local/Temp/x/LOADER.EXE").encode(),
        b"a?c*\0abcdef",
    ],
    "jcs": [p.read_bytes() for p in sorted(EXAMPLES.glob("*.json"))],
    "server_messages": [b"\x00" + example("discovery.basic.json")]
    + [b"\x01" + example(n) for n in ("session-info.full.json", "session-info.scan-only.json")]
    + [b"\x02" + example("claim-response.full.json")]
    + [b"\x03" + example(n) for n in ("problem.protocol-unsupported.json", "problem.session-consumed.json")],
    "sse": [b"\x03" + SSE.encode(), b"\x00: comment\r\nevent: ping\r\ndata\r\n\r\n"],
    "media": [
        b"/whip/s_01JF5X0J8Q/resource/1",
        b"https://evil.example/x",
        b"//media.cs.example.com:443/r",
        b"v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\n",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        b"RIFF\x00\x00\x00\x00WEBPVP8 ",
    ],
    "prefetch": [
        b"\x1e\x00\x00\x00SCCA" + bytes(0x100),
        b"MAM\x04\x00\x10\x00\x00" + bytes(64),
        b"MAM\x84\x00\x10\x00\x00\x00\x00\x00\x00" + bytes(64),
    ],
    "usn": [bytes(8) + (60).to_bytes(4, "little") + (2).to_bytes(2, "little") + bytes(54)],
    "eventlog": [
        (
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            "<Provider Name='Service Control Manager'/><EventID Qualifiers='16384'>7045</EventID>"
            "<TimeCreated SystemTime='2026-12-18T21:04:05.6427360Z'/><Channel>System</Channel>"
            "</System><EventData><Data Name='ServiceName'>gdrv &amp; co</Data>"
            f"<Data Name='ImagePath'>{win('/??/C:/Users/p/AppData/Local/Temp/gdrv.sys')}</Data>"
            "</EventData></Event>"
        ).encode(),
        (
            "<Event xmlns='x'><System><Provider Name='Microsoft-Windows-Eventlog'/>"
            "<EventID>104</EventID><TimeCreated SystemTime='2026-12-18T21:00:00.1Z'/>"
            "<Channel>System</Channel></System><UserData><LogFileCleared xmlns='y'>"
            "<Channel>Application</Channel></LogFileCleared></UserData></Event>"
        ).encode(),
    ],
    "pca": [
        win("C:/Users/p/Downloads/x.exe|2026-12-01 10:00:00.000\r\nC:/Tools/y.exe|2026-12-02 11:00:00.123\r\n").encode(),
        b"\xff\xfe" + win("C:/a.exe|2026-12-01 10:00:00.000\r\n").encode("utf-16-le"),
    ],
    "steam_vdf": [
        b'"users"\n{\n\t"76561198000000001"\n\t{\n\t\t"AccountName"\t\t"x"\n\t\t"MostRecent"\t\t"1"\n\t\t"Timestamp"\t\t"1797595200"\n\t}\n}\n',
        b'"libraryfolders"\n{\n\t"0"\n\t{\n\t\t"path"\t\t"D:\\\\SteamLibrary"\n\t\t"apps"\n\t\t{\n\t\t\t"730"\t\t"1"\n\t\t}\n\t}\n}\n',
        b'"AppState"\n{\n\t"appid"\t\t"730"\n\t"installdir"\t\t"Counter-Strike Global Offensive"\n\t"buildid"\t\t"1"\n}\n',
    ],
    "cs2_text": [
        win("3,3,4848,0x1db5f3c,0xcb29a25f\n~C:/Program Files/Discord/hook.dll\nGXS:;TFL:1;DTR:0\n").encode(),
        b'bind "F1" "say hi"\nrcon_password "secret"\n+sv_password "a b" -novid +sv_setsteamaccount=TOKEN\n',
    ],
    "appx": [
        (
            "<?xml version='1.0'?><BlockMap xmlns='x' HashMethod='http://www.w3.org/2001/04/xmlenc#sha256'>"
            "<File Name='app.exe' Size='5' LfhSize='37'><Block Hash='LCa0a2j/xo/5m0U8HTBBNBNCLXBkg7+g+YpeiGJm564=' Size='5'/></File>"
            f"<File Name='{win('Dir/app.exe')}' Size='0' LfhSize='30'/></BlockMap>"
        ).encode(),
        b"PKCX\x30\x82APPXAXPC" + bytes(32) + b"AXBM" + bytes(32),
    ],
    "probe_path": [
        win("%USERPROFILE%/AppData/Roaming/x.exe").encode(),
        win("%CS2%/game/bin/win64/x.dll").encode(),
        win("%STEAM%/./a/COM1.txt").encode(),
        b"%USERPROFILE%\\%SystemRoot%\\x",
    ],
}


def main() -> None:
    out = pathlib.Path(sys.argv[1])
    for target, seeds in SEEDS.items():
        folder = out / target
        folder.mkdir(parents=True, exist_ok=True)
        for i, seed in enumerate(seeds):
            (folder / f"seed-{i:02}").write_bytes(seed)


if __name__ == "__main__":
    main()
