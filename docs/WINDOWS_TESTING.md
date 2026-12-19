# Проверка на Windows

Код Windows-части пишется на macOS и проверяется там только компиляцией (`cargo xwin check`/`clippy`). Этот чек-лист — то, что нужно прогнать на настоящей Windows 10 22H2 / 11 x64. Найденное — в issue или в «Текущее состояние» AGENTS.md.

## 0. Окружение

- Rust stable (rustup, toolchain `x86_64-pc-windows-msvc`), Visual Studio Build Tools 2022 («Desktop development with C++»).
- Steam с установленной CS2; желательно второй локальный аккаунт Windows **без** прав администратора (для проверки UAC «под чужим аккаунтом»).
- Process Explorer (Sysinternals) — для проверки хэндлов.

```powershell
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Ожидание: всё зелёное нативно (на Mac это проверялось только кросс-компиляцией; в частности aws-lc-rs собирается нативно впервые).

## 1. P4 — сборщики (`spectra-collect`)

Из **повышенного** терминала (как будет работать клиент, D11):

```powershell
cargo test -p spectra-collect          # включая tests/windows.rs
cmd /c "cargo run -q -p spectra-collect --example dump > dump.json"
```

`cmd /c` нужен потому, что `>` в Windows PowerShell 5.1 пишет UTF-16 и может испортить кириллицу. В `dump.json` данные с реальной машины: файл в `.gitignore`, не коммитить, репозиторий публичный.

| # | Что проверить в `dump.json` | Ожидание |
|---|---|---|
| 1 | `os.value` | Версия/сборка/UBR совпадают с `winver`; Windows 11 называется «Windows 11». |
| 2 | `os.security` | `secure_boot` совпадает с `msinfo32` («Состояние безопасной загрузки»). |
| 3 | `elevation.value.mode` | `same_account`, если UAC подтверждён своим паролем. |
| 4 | **UAC под чужим аккаунтом**: войти обычным пользователем, запустить терминал «от имени администратора» с паролем админа, повторить dump | `mode = other_account`, `interactive_sid` ≠ `process_sid`, Steam-данные — **игрока**, а не админа. |
| 4a | Если в п. 4 SID игрока не определился или определился неверно | Игрок сейчас определяется как владелец первого `explorer.exe` в сессии. Сообщить, тогда переходим на владельца окна оболочки (`GetShellWindow`). |
| 5 | `steam.value.active_steamid64` | Совпадает с SteamID64 профиля (steamid.io) при запущенном Steam; `null`, если Steam не залогинен. |
| 6 | `steam.value.running_app_id` | `730` при запущенной CS2, иначе `null`. |
| 7 | `steam.value.known_accounts` | Нет имён аккаунтов и ников — только SteamID64 и время. |
| 8 | `cs2.value.install_path`, `build_id` | Совпадают с библиотекой Steam и `appmanifest_730.acf`. |
| 9 | `cs2.value.files` | `cs2.exe` и DLL из `game\bin\win64`; у файлов Valve `signature.status = valid`, `kind = embedded`, `signer` ≈ «Valve». |
| 10 | `cs2.value.configs` | `.cfg` из `game\csgo\cfg` и `userdata\<id активного аккаунта>\730\local\cfg` (D36); содержимое ≤ 64 КБ; строки с `password` и `setsteamaccount` заменены целиком на `// [redacted by SPECTRA: …]`, в launch options и командной строке вместо значения стоит `[redacted]` (D35). |
| 11 | `processes.value` | Есть `cs2.exe` (если запущена) с `command_line`; у подписанных процессов `command_line = null` (D28). |
| 12 | Системные бинарники (`C:\Windows\System32\notepad.exe` и т.п. в `processes`) | `signature.status = valid`, `kind = catalog` — **проверка каталожных подписей**. Если `unsigned` — баг в `win/signature.rs`. |
| 13 | `processes.check.limitations` | Может быть `some_processes_not_openable_with_limited_access` (защищённые процессы) — это нормально. |
| 14 | `elapsed_ms` | Порядок секунд; если > 60 с — хэширование образов слишком медленное, сообщить. |

### Эталон чистой установки CS2 (обязательно для P6)

Встроенное правило `builtin/unsigned-module-in-cs2-dir` имеет severity `high` и участвует в `critical`-корреляции. Если чистая установка CS2 содержит хоть одну неподписанную DLL в `game\bin\win64` или `game\csgo\bin\win64`, правило будет срабатывать у всех игроков.

1. На машине без модов и оверлеев сохранить `cs2.value.files` из `dump.json` в `fixtures/clean-cs2-files.json` (без личных путей — только относительные имена и `signature`).
2. Сообщить, есть ли файлы со `status` ≠ `valid`. Если есть — правило нужно сузить или понизить, иначе критерий P6 «нет high/critical на чистом корпусе» не выполнен.

### Хэндлы к `cs2.exe` (D12 — критично)

1. Запустить CS2, открыть Process Explorer → View → Lower Pane View → Handles.
2. Выбрать процесс `cargo`/`dump.exe` во время работы dump (можно поставить точку останова или запустить dump в цикле).
3. Убедиться, что хэндл на `cs2.exe` (если виден) имеет доступ **только** `Query limited information` (0x1000). Любые `VM Read`, `VM Write`, `Query information` (0x400) — баг, остановить работу.

## 2. P3 — ядро против mock-сервера

```powershell
cargo run -p mock-server -- --rules --chat --challenge
# в другом окне:
$env:SPECTRA_DEV_CA = "mock-server-data\mock-ca.pem"
cargo run -p spectra-core --features dev-ca --example headless -- SPECTRA_localhost~8443_<КОД>.exe --i-am-testing
```

Ожидание: как на macOS — claim, загрузка отчёта `Created`, события от `/mock`, завершение.

## 3. P0 — спайк (ещё не начат)

См. `docs/PHASES.md`, P0: WebView2 с правами администратора, `getDisplayMedia`/микрофон (в т.ч. под чужим аккаунтом), simulcast, WHEP, эхоподавление, удаление временной папки WebView2, имя exe с ` (1)`, Amcache.
