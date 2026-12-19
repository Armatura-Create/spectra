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

Ожидание: всё зелёное нативно. Проверено 2026-12-19 на Windows 11 (сборка 26300), Rust 1.100.1, VS Build Tools 2022 17.14: aws-lc-rs собирается без CMake и NASM.

**Если в системе задана переменная `CC`** (например, полный путь к `cl.exe`), крейт `cc` берёт компилятор как есть и не подставляет пути Windows SDK. Сборка aws-lc-sys тогда падает с `C1034: stdalign.h: не указан путь поиска включаемых файлов`. Уберите её на время сборки: `Remove-Item Env:CC` (только в текущем окне).

## 1. P4 — сборщики (`spectra-collect`)

**Прогон 2026-12-19** (Windows 11 Pro 26H2, сборка 26300.10253; CS2 27459479 запущена; с повышением и без): пункты 1–3 и 5–14 и проверка хэндлов — как ожидается. Пункт 4 (UAC под чужим аккаунтом) не проверен. Найденное исправлено, см. коммиты от этой даты и D38, D39.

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
| 9 | `cs2.value.files` | `cs2.exe` и DLL из `game\bin\win64`; у файлов Valve `signature.status = valid`, `kind = embedded`, `signer` ≈ «Valve Corp.». Valve поставляет без подписи `bc7e.dll`, `ispc_texcomp.dll`, `qtadvanceddocking-qt5.dll`: их прячет встроенное правило `builtin/known-unsigned-valve-modules`. Любой другой `unsigned` — сообщить. |
| 10 | `cs2.value.configs`, `cs2.value.trusted_launch` | `.cfg` и `.vcfg` (D38) из `game\csgo\cfg` и `userdata\<id активного аккаунта>\730\local\cfg` (D36); содержимое ≤ 64 КБ; строки с `password` и `setsteamaccount` заменены целиком на `// [redacted by SPECTRA: …]`, в launch options и командной строке вместо значения стоит `[redacted]` (D35). `trustedlaunch.cfg` в `configs` нет: он разобран в `trusted_launch` (запуски за 30 дней, модули с `FileMeta`). |
| 11 | `processes.value` | Есть `cs2.exe` (если запущена) с `command_line`; у подписанных процессов `command_line = null` (D28). |
| 12 | Системные бинарники (`C:\Windows\System32\cmd.exe`, `conhost.exe` и т.п. в `processes`) | `signature.status = valid`, `kind = catalog` или `embedded` — **проверка каталожных подписей**. Приложения из `C:\Program Files\WindowsApps` (виджеты, Store) — `valid`, `kind = package` (D39). Если `unsigned` — баг в `win/signature.rs`. |
| 13 | `processes.check.limitations` | Может быть `some_processes_not_openable_with_limited_access` (защищённые процессы) — это нормально. |
| 14 | `elapsed_ms`, `timings_ms` | Release-сборка: секунды (2026-12-19 без повышения: 4,3 с, из них CS2 2,5 с, процессы 1,7 с). Debug в ~6 раз медленнее из-за неоптимизированного SHA-256 — это не ошибка. Если в release > 60 с — сообщить. |

### Эталон чистой установки CS2 (обязательно для P6)

Встроенное правило `builtin/unsigned-module-in-cs2-dir` имеет severity `high` и участвует в `critical`-корреляции. Если чистая установка CS2 содержит хоть одну неподписанную DLL в `game\bin\win64` или `game\csgo\bin\win64`, правило будет срабатывать у всех игроков.

1. На машине без модов и оверлеев сохранить `cs2.value.files` из `dump.json` в `crates/spectra-rules/fixtures/clean-cs2-files.json` (без личных путей — только относительные имена и `signature`).
2. Сообщить, есть ли файлы со `status` ≠ `valid`. Если есть — правило нужно сузить или понизить, иначе критерий P6 «нет high/critical на чистом корпусе» не выполнен.

**Сделано 2026-12-19** (сборка CS2 27459479, с Workshop Tools): 117 из 120 файлов подписаны (Valve, Intel, NVIDIA, Microsoft), три DLL Valve — без подписи (см. п. 9). Тест `builtin_rules_are_quiet_on_a_clean_cs2_install` проверяет критерий P6 на этом эталоне. Повторить на установке **без** Workshop Tools, когда будет возможность: если там список неподписанных другой, обновить правило и эталон.

### Хэндлы к `cs2.exe` (D12 — критично)

Хэндл живёт миллисекунды, поэтому основной способ — аудит ядра: ETW-провайдер `Microsoft-Windows-Kernel-Audit-API-Calls` пишет каждый вызов `OpenProcess` с запрошенными правами (`DesiredAccess`). Из повышенного терминала, с запущенной CS2:

```powershell
logman start spectra-openprocess -p Microsoft-Windows-Kernel-Audit-API-Calls -ets -o openprocess.etl
cmd /c "target\release\examples\dump.exe > dump.json"
logman stop spectra-openprocess -ets
tracerpt openprocess.etl -o openprocess.xml -of XML -y
```

В `openprocess.xml` у событий от процесса dump (`Execution ProcessID` = `pid` из `dump.json`) с `TargetProcessId` = PID `cs2.exe` должно быть `DesiredAccess = 0x1000`. Любое другое значение — баг, остановить работу.

Запасной способ — Process Explorer:

1. Запустить CS2, открыть Process Explorer → View → Lower Pane View → Handles.
2. Выбрать процесс `cargo`/`dump.exe` во время работы dump (можно поставить точку останова или запустить dump в цикле).
3. Убедиться, что хэндл на `cs2.exe` (если виден) имеет доступ **только** `Query limited information` (0x1000). Любые `VM Read`, `VM Write`, `Query information` (0x400) — баг, остановить работу.

## 2. P3, P6 — ядро с настоящим сканом против отдельного mock-сервера

```powershell
cargo run -p mock-server -- --rules --chat --challenge
# или со своим набором проб и правил: --ruleset мой-набор.json --chat
```

Во втором окне, **повышенном** (клиент всегда работает с правами администратора, D11):

```powershell
$env:SPECTRA_DEV_CA = "mock-server-data\mock-ca.pem"
cargo run --release -p spectra-core --features dev-ca --example headless -- SPECTRA_localhost~8443_<КОД>.exe --i-am-testing --print-sent > headless.log
```

`--print-sent` печатает «что отправлено» (D10). Это данные с вашей машины: держите лог вне репозитория. Сессия ждёт админа. Завершить её за админа:

```powershell
'{"event":"session_ended","data":{"reason":"admin"}}' | Out-File -Encoding ascii end.json
curl.exe --ssl-no-revoke --cacert mock-server-data\mock-ca.pem -H "Content-Type: application/json" --data "@end.json" https://localhost:8443/mock/sessions/<КОД>/events
```

`curl.exe` в Windows (Schannel) без `--ssl-no-revoke` не принимает сертификат mock-сервера: у тестового CA нет списка отзыва.

Ожидание:
- claim → скан (8 проверок, `rules` последней) → загрузка `Created` → `Ended by backend: Admin` → выход с кодом 0;
- в отчёте нет находок `high`/`critical` на чистой машине;
- пробы отвечают по PROTOCOL §8: имена устройств и сетевые пути не трогаются, типы реестра кроме DWORD/QWORD/SZ/EXPAND_SZ не читаются;
- в «что отправлено» у находок нет `severity` и `confidence`.

**Результат 2026-12-19** (Windows 11, с повышением и без, release):
- скан занял 3,8–4,5 с: 302 процесса, 120 файлов CS2, 35 конфигов;
- на наборе из 19 проб и 2 правил всё ответило как ожидалось: `cs2.exe` — хэш и подпись Valve, занятый `NTUSER.DAT` — размер без хэша, `pagefile.sys` — `too_large`, `COM1` — `device_name`, `HKCU` прочитан через `HKU\<SID игрока>`, `MULTI_SZ` — `unsupported_value_type`;
- находки только `info`: подавленные DLL Valve, правило по пробе, корреляция;
- найдено и исправлено: правило с `finding` на suppress-правило отклонялось как неразрешённая ссылка.

## 2a. P5 — ядро системы и история

Тесты `crates/spectra-collect/tests/windows_p5.rs` гонять дважды: из обычного и из **повышенного** терминала.

```powershell
cargo test -p spectra-collect --test windows_p5 -- --nocapture --test-threads=1
```

Ожидание:
- без повышения Prefetch, BAM, USN и журнал Security дают `unavailable` с `requires_administrator`, остальное работает;
- с повышением:
  - Prefetch — каждый `.pf` разбирается, имя и хэш из заголовка совпадают с именем файла, последний запуск — со временем изменения файла. Допустим один нечитаемый файл (Windows как раз переписывает его или он испорчен — тогда в сообщении его имя);
  - BAM — непустой для игрока; USN — журнал системного тома и покрытие;
  - у загруженных драйверов без файла путь сохранён, подпись `not_checked`.

Полный скан с повышением — раздел 2 (`headless`): 17 проверок и `rules`, без `high`/`critical` на чистой машине.

**Результат 2026-12-19** (Windows 11 build 26300, с повышением):
- **Скан и находки.** Весь скан занял 8 с. Находки только `info`, `low` и `medium`: драйверы во временных папках — HWiNFO, CPU-Z 157–159 (загружен `cpuz159` из `Windows\Temp`, его файл временами удаляется), античит игры; одно исключение Defender в пользовательской папке.
- **Prefetch:** 763 файла, 762 разобраны со всеми проверками смещений. `FURMARK_GUI.EXE-…pf` — 41 КБ нулей, файл испорчен, похоже, аварией во время стресс-теста. Причина `zeroed_file`.
- **USN:** журналы `C:` и `D:` хранят около 4 часов (`usn_journal_shorter_than_window`), 2600 записей об исполняемых файлах.
- **Журнал Security:** 10 дней из 30. Defender: исключения читаются только с повышением.
- **Не проверено:** Windows 10, выключенный Prefetch, пересозданный USN-журнал, очищенный журнал событий.

## 2b. P7 — окно игрока (`spectra-app`)

Сборка (dev-сборка нужна, чтобы клиент доверял CA mock-сервера; release-сборка без `dev-ca` с mock не соединится):

```powershell
npm --prefix ui ci; npm --prefix ui run build
cargo build --release -p spectra-app --features dev-ca
cargo run -p mock-server -- --rules --chat --code-ttl 7200 --max-duration 7200
```

Mock печатает имя файла `SPECTRA_localhost~8443_<code>.exe`. Скопируйте `target\release\spectra.exe` под этим именем в отдельную папку, положите рядом `mock-server-data\mock-ca.pem` и запустите. Админская сторона — `POST https://localhost:8443/mock/sessions/<code>/events` с телом `{"event":"admin_joined","data":{"display_name":"Mock Admin"}}`, `chat_message`, `session_ended`; состояние — `GET /mock/sessions/<code>`. В `curl.exe` нужен `--ssl-no-revoke`, тела с кириллицей — из UTF-8 файла через `--data-binary @файл`.

Чек-лист:
1. Без подтверждения UAC окно не открывается (`requireAdministrator`).
2. Согласие: адрес сервера крупно, сообщество и админ помечены «по словам сервера», число проб. До «Согласен» mock не видит claim.
3. Скан: этапы и прогресс; «Завершить проверку» видна всегда.
4. «Отчёт отправлен»: «что отправлено» открывается.
5. Чат: сообщение админа с HTML и ссылкой показано обычным текстом; сообщение игрока есть в `chats` у mock.
6. Завершение игроком («Завершить проверку» → подтверждение): у mock `ended: PlayerStopped`, окно закрывается.
7. Завершение админом (`session_ended`): экран «Проверка завершена», обратный отсчёт, окно закрывается само.
8. После закрытия в `%TEMP%` нет `spectra-webview-*`.
9. Exe с другим именем: экран ввода ссылки, ссылка из буфера обмена предлагается.

**Результат 2026-12-19** (Windows 11 build 26300, четыре прогона):
- **Пройдены пп. 1–3 и 5–8.**
  - Чат в обе стороны работает; `<img onerror>` и ссылка от админа показаны текстом.
  - Папка WebView2 удаляется через ~0,25 с после закрытия окна.
- **Найдено и исправлено.** Папка оставалась после выхода: `app.exit` не закрывал WebView2 до конца процесса. Теперь окно уничтожается, папка удаляется после выхода из цикла событий.
- **Только частично.** Завершение игроком после этого исправления вживую не повторялось. Путь выхода у него общий с завершением админом, которое проверено.
- **Только в тестах:** пп. 4 и 9, ошибки (сертификат, версия протокола, сессия недействительна). Тесты — Vitest и `crates/spectra-app/tests/flow.rs`.
- **Не проверено:** Windows 10, машина без WebView2.

## 2c. P8 — live-медиа

Нужны MediaMTX 1.22.1 для Windows (скачать в папку вне репозитория) и Edge. Сборка — как в разделе 2b. Запуск из корня репозитория, каждое в своём окне:

```powershell
& "<папка MediaMTX>\mediamtx.exe" mock-server\mediamtx.yml
cargo run -p mock-server -- --live-media --recording --challenge --rules --chat --media-upstream http://127.0.0.1:8889 --code-ttl 7200 --max-duration 7200
```

Mock печатает имя файла и адрес «админки». Клиент — как в разделе 2b. «Админка» — Edge с отдельным профилем и флагом для WebRTC по 127.0.0.1:

```powershell
Start-Process msedge -ArgumentList "--user-data-dir=$env:TEMP\mock-admin-edge","--allow-loopback-in-peer-connection","--no-first-run","http://127.0.0.1:8444/mock/admin?code=<code>"
```

Чек-лист:
1. Во время скана: выбор «Голосом» или «Только чат», проверка микрофона, «Показать экран». В окне выбора только экраны; окно или вкладка отклоняются.
2. «Админка» → «Подключиться»: видно экран, слышно игрока; игрок слышит админа, панель связи показывает, что админ говорит.
3. `/state` в «админке»: `displays.streamed_index`, `media.publishing`, `media.listening`, `media.microphone`.
4. События: «Запись началась/остановлена» → «Запись» в шапке; «Попросить другой монитор» → плашка и окно выбора; код для чата → код у игрока; результат привязки → строка в чате.
5. Чат в обе стороны; сообщения игрока видны в «админке».
6. «Отчёт отправлен» → в «админке» отчёт: итог, подсказки к находкам, доказательства, проверки с объяснением ограничений; ru/en.
7. Завершение админом → окно закрывается само, в `%TEMP%` нет `spectra-webview-*`, у MediaMTX сессии закрыты.

**Результат 2026-12-19** (Windows 11 build 26300, два прогона с медиа и headless-прогон для отчёта):
- **Пройдены пп. 1–5 и 7.** В окне выбора были только экраны. H.264 и Opus доходят до «админки»; картинка и голос в обе стороны; `/state`: `displays {count: 1, streamed_index: 0}`, `publishing`/`listening` — `true`, `microphone: on`. Плашки «Запись», просьба о мониторе, код для чата, «Привязка подтверждена» — по словам владельца, выглядят нормально. Админ подключился раньше, чем игрок показал экран: «админка» дождалась потока повторами. После завершения процесса и папки WebView2 нет.
- **П. 6** — после прогона: сначала в «админке» не было чата и понятного отчёта. Добавлены лента чата, отчёт для неопытного админа, подсказки в правилах (D43). Проверено в браузере на отчёте headless-скана и на подставленных данных (HTML из отчёта показан текстом).
- **Найдено:** правило про неподписанные программы из пользовательских папок срабатывало на саму SPECTRA → D44.
- **Не проверено:** переключение на другой монитор (один монитор), эхо (в P0 подтверждено), «Только чат» и недоступный микрофон вживую, аватар админа (mock не отдаёт `avatar_url`), Windows 10, TURN.

## 2d. P9 — регресс перед релизом

Перед тегом `vX.Y.Z`; живую часть проходит владелец (окно запущено с повышением, агент его не видит).

1. CI зелёный на коммите, который получит тег.
2. Release-сборка из Actions (ручной запуск `release.yml` или черновик релиза): `Get-FileHash` скачанного exe совпадает с `SHA256SUMS.txt`, `gh attestation verify <exe> --repo Armatura-Create/spectra` проходит.
3. Этот exe под именем `SPECTRA_localhost~8443_<code>.exe` против mock-сервера: соединения нет, экран ошибки сертификата (release не доверяет CA mock, NFR-08).
4. Dev-сборка (`--features dev-ca`): пп. 1–8 раздела 2b и пп. 1–7 раздела 2c. Окно открывается и все экраны работают: защита навигации (`on_navigation`) пропускает собственные страницы.
5. Windows 10 22H2, если есть машина: раздел 1, пп. 1–8 раздела 2b.

## 3. P0 — спайк

Сделан 2026-12-19, результаты — `docs/spike-results.md`. Не проверено: захват под чужим аккаунтом (вместе с п. 4 раздела 1).
