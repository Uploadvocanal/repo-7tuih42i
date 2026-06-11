# meru's project — RUNBOOK

Полная инструкция «от свежего Windows-PC с лицензионным Xentry + VXDIAG VCX-SE до
готового Log-Report по всему, что Xentry сделал с машиной».

> **Что покрывает сниффер.** Все диагностические байты Xentry ↔ автомобиль —
> 100% (J2534 PassThru-режим **и** DoIP / C6-режим VXDIAG). Файловые/реестровые/
> процессные события Xentry на хосте — в работе (см. секцию 7).

> **Целевая аудитория.** Инженеры/мастерские, у которых есть лицензионная
> Xentry OpenShell и VXDIAG VCX-SE Benz. Не для замены лицензий Daimler. См.
> [docs/02_vxdiag_emulation.md](02_vxdiag_emulation.md) для технической карты.

---

## 0. TL;DR

```
1. Windows-PC с установленной Xentry OpenShell XDOS + VXDIAG VCX-SE (любой режим)
2. cargo install --path crates/meru  # один Rust-бинарь (все инструменты)
3. cmake -B build -S cpp + cmake --build build  # один C++ DLL (shim)
4. В одном режиме (C6 / DoIP): запустить meru doip-mitm + meru listen,
   перенастроить ConfigAssist на наш proxy IP.
   В другом режиме (PassThru / J2534): подменить vxdiag.dll нашим shim + meru listen.
5. Запустить Xentry, делать с машиной что надо, по окончании смотреть report.md.
```

Конкретные команды — ниже.

---

## 1. Подготовка Windows-хоста

### 1.1 Что должно быть установлено

- **Xentry OpenShell XDOS** (любая поддерживаемая версия с лицензией от
  Daimler/Mercedes-Benz; типичный путь установки —
  `C:\Program Files (x86)\Mercedes-Benz\`).
- **VXDIAG VxManager** (последняя версия от Allscanner, скачивается с
  vxdiag.com/vxdiagshop.eu — нужен в любом случае, для прошивки/лицензирования
  железа).
- **VXDIAG VCX-SE Benz** — спарен с PC по USB, дальше работает по Wi-Fi
  (через идущий в комплекте Wi-Fi stick) или по Ethernet (через RJ45 на VCI).

### 1.2 Какой драйвер VXDIAG ставить

VxManager при установке предлагает несколько компонент. Выберите **один**:

| Если будем сниффить через | Установить | Удалить |
|---|---|---|
| **DoIP / Ethernet** (приоритет — современные W213/W223/W206 и т.д.) | **«Benz C6»** | PassThru-J2534 |
| **J2534 PassThru** (CAN/K-Line / DTS Monaco / Vediamo / legacy Xentry) | **«Passthru-J2534»** | Benz C6 |

> Это требование самой VXDIAG, не наше: режимы конфликтуют. См. блог
> [vxdiagshop.eu/how-to-install...passthru](http://blog.vxdiagshop.eu/how-to-install-vxdiag-vcx-se-benz-driver-for-xentry-passthru/).

### 1.3 Toolchain для сборки meru

На том же Windows-хосте (или на отдельной build-машине):

- **Rust toolchain ≥ 1.85** (стабильный канал, см. `rust-toolchain.toml`):
  ```powershell
  rustup default stable
  rustup target add x86_64-pc-windows-msvc
  ```
- **MSVC 2019/2022 Build Tools** (Visual Studio Build Tools, workload «Desktop
  development with C++»). Нужен для сборки C++ shim DLL.
- **CMake ≥ 3.20** (`winget install Kitware.CMake`).
- **Git** для клонирования.

---

## 2. Сборка meru

**Быстрый путь — один скрипт (ставит зависимости + собирает всё):**

```powershell
# Windows: ставит rustup/Rust, CMake, Ninja, mingw (если их нет), затем
# собирает Rust-воркспейс (CLI + GUI) и C++ shim. MSVC используется, если
# найден; иначе mingw-w64 через Ninja.
powershell -ExecutionPolicy Bypass -File scripts\build.ps1

# Linux / CI-паритет (cross-mingw): apt-ставит build-essential, cmake,
# ninja-build, g++-mingw-w64-x86-64, затем собирает воркспейс и кросс-DLL.
scripts/build.sh
```

Скрипт идемпотентен (повторный запуск просто пересобирает). Артефакты:
`target\release\meru.exe`, `target\release\meru-gui.exe`,
`build-cpp\j2534_proxy\j2534_proxy.dll`. Флаг `--SkipDeps` (ps1) /
`--skip-deps` (sh) пропускает установку зависимостей.

**Ручная сборка (если нужно по шагам):**

```powershell
git clone https://github.com/o68774135/VM meru
cd meru
git switch feature/xentry-sniffer

# Rust workspace (meru-objectdb, meru-doip, meru-doip-mitm, meru-analyzer, CLIs, GUI, ...)
cargo build --release --workspace

# C++ J2534 shim DLL (Windows MSVC)
cmake -B build -S cpp -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release

# Artefacts:
#   target\release\meru.exe                 <-- ОДИН exe со всеми инструментами
#   build\j2534_proxy\Release\j2534_proxy.dll        <-- наш vxdiag.dll (shim)
#
# (отдельные target\release\analyzer-cli.exe / meru-etw.exe / doip-mitm-cli.exe /
#  objectdb-cli.exe тоже собираются — это тонкие обёртки над тем же кодом, что и
#  подкоманды meru.exe; для работы достаточно одного meru.exe.)
```

**Единый бинарь.** Все хост-инструменты собраны в один `meru.exe`
с подкомандами:

| Подкоманда             | Что делает                                              |
|------------------------|---------------------------------------------------------|
| `listen`               | слушатель + запись лога/`.cmcap` (бывший analyzer-cli)  |
| `replay`               | переразбор `.cmcap`/`.bin`                              |
| `etw`                  | системный ETW-захват, запуск от админа (бывший meru-etw)  |
| `ui`                   | UI Automation наблюдатель окон/текста Xentry (Windows)  |
| `doip-mitm`            | прозрачный DoIP-прокси (бывший doip-mitm-cli)           |
| `objectdb`             | разбор SMR-D/SMR-F: inspect / extract / batch           |
| `odx`                  | разбор PDX/ODX-пакетов: сервисы / DID / routines / DTC  |

```powershell
meru.exe --help            # список подкоманд
meru.exe listen --help     # опции конкретной подкоманды
```

Shim (`j2534_proxy.dll`) **остаётся DLL** — его грузит сам Xentry как драйвер
VXDIAG, exe тут не подходит. Итоговая поставка: **один `meru.exe`** (все
хост-инструменты) **+ одна `.dll`** (перехватчик внутри Xentry).

Linux-сборка работает аналогично (`cargo build`, `cmake -B build -S cpp`), но C++
DLL под Linux на работающий Xentry не подсунешь — это исключительно
build-fallback / cross-compile через mingw для CI. Под Windows MSVC даёт боевой
артефакт.

---

## 2A. GUI — `meru-gui.exe` (полностью автоматический захват)

Десктопный просмотрщик и **живой** захватчик. Всё автоматизировано — никаких
ручных CLI-команд: запусти, нажми одну кнопку, работай в Xentry.

```powershell
target\release\meru-gui.exe                 # пустое окно, готово к захвату
target\release\meru-gui.exe --auto          # сразу начать автоматический захват
target\release\meru-gui.exe --lang de        # язык интерфейса: en | ru | de
target\release\meru-gui.exe --system-wide  # захват по всей системе (без фильтра)
target\release\meru-gui.exe capture.cmcap   # сразу открыть готовый захват
```

**Язык интерфейса** (RU / EN / DE) переключается на лету выпадающим списком в
правом верхнем углу; по умолчанию определяется по локали ОС (`--lang` его
форсирует). Внутри окна сверху есть встроенная **инструкция** (кнопка
`📖 How to run` / `✖ Hide guide` показывает/прячет её). Кратко:

1. **▶ Start (auto)** — одна кнопка делает всё: поднимает слушатель TCP
   `127.0.0.1:13401` (пишет `.cmcap`), параллельно открывает named-pipe
   `\\.\pipe\meru` для шима внутри Xentry **и сам запускает**
   наблюдателей `meru etw` и `meru ui`, подключённые к этому
   слушателю. Отдельное админ-окно с CLI больше не нужно.
2. Запусти Xentry (или укажи путь в поле **Launch program** — тогда GUI
   запустит его сам). События (DLL / файлы / реестр / UDS / IOCTL / HTTP / UI)
   текут в таблицу в реальном времени.
3. Чекбоксы **ETW / UI observer / named pipe** включают/выключают источники;
   поле **Target process** ограничивает охват (по умолчанию `Xentry`).
   Чекбокс **system-wide (все процессы)** снимает фильтр по процессу и
   углубляет обход UI — захватываются все процессы (нужны права администратора).
4. Чекбоксы **UDS/IOCTL/Host/HTTP/UI** и поле **Filter** — что показывать; клик
   по строке → декодированный JSON справа.
5. **■ Stop** — финализирует `.cmcap` (имя со штампом времени, не перезатирается)
   и гасит запущенные дочерние процессы (ETW/UI/программу). Это и есть тот
   **один самодостаточный файл** для офлайн-анализа.

**Новые возможности GUI:**
- **Load engine log…** — открыть `InDia_debug.log` движка Xentry; D-PDU
  активность (запросы/ECU) разбирается через `meru-dpdu` прямо в таблицу. Это
  единственный способ увидеть офлайн/симуляционные сессии (pduSim).
- **Export…** — сохранить видимые (с учётом фильтра) события в `.jsonl` / `.csv`
  через нативный диалог сохранения (формат — по расширению файла).
- **Кнопки «…»** рядом с путём захвата и **Launch program** — нативные диалоги
  выбора файла (крейт `rfd`).
- **Нижняя панель** показывает живой статус дочерних процессов (PID,
  работает/завершён) и статистику захвата: счётчики по категориям, события/сек,
  размер `.cmcap`.
- **Ошибки слушателя** (например, занятый порт `13401`) выводятся отдельной
  строкой-предупреждением, а не теряются в stderr.
- **Настройки запоминаются** между запусками (язык, target, чекбоксы, пути,
  system-wide) — в файле `meru-gui-settings.json` рядом с exe.
- При включённом **system-wide** без прав администратора GUI показывает
  предупреждение и кнопку **↻ Перезапустить от администратора** (UAC).

> `meru-gui.exe` сам находит `meru.exe` в своей папке (`target\release\`),
> поэтому держи их рядом. Для системного ETW нужен запуск **от администратора**.

GUI переиспользует `meru-analyzer` (тот же декодер, что и CLI), поэтому строки в
таблице бит-в-бит совпадают с `meru listen --jsonl`. Файл всегда можно
переразобрать без GUI: `meru replay capture.cmcap --jsonl out.jsonl`.

> GUI рисуется через OpenGL. На обычной рабочей станции с Xentry (есть GPU) всё
> работает из коробки. На headless/RDP-VM без GPU положи рядом с `meru-gui.exe`
> программный OpenGL от Mesa (`opengl32.dll` + `libgallium_wgl.dll`, llvmpipe).

---

## 3. Режим A — Sniffer для DoIP (Benz C6)

Подходит для **W213, W222 FL, W223, W206, X253 FL, W167, EQE/EQS** и любых других
машин, для которых Xentry открывает DoIP-сессию.

### 3.1 Сетевая топология

```
+--------------+                +------------+              +---------------+
|  Xentry PC   |  TCP/UDP 13400 |  doip-mitm |              |    VCX-SE     |
| 192.168.1.50 |--------------->|    -cli    |------------->| 192.168.1.100 |
|              |                | 127.0.0.1  |              |  (Wi-Fi/LAN)  |
+--------------+                +------------+              +-------+-------+
                                       |                            |
                                       | wire-format TCP 13401      | OBD-II
                                       v                            v
                                +-------------+                   +---+
                                | analyzer-cli|                   |ECU|
                                |  → report.md|                   +---+
                                +-------------+
```

`doip-mitm-cli` слушает на том же порту 13400, что и реальный VCI; форвардит
весь TCP-трафик на реальный IP VCI, а копию каждого DoIP-кадра шлёт в
`analyzer-cli`. Для Xentry эта картина прозрачна — он думает, что VCI
переехал на `127.0.0.1` или на IP того PC, где запущен наш прокси.

### 3.2 Запуск

**Терминал 1 (анализатор):**
```powershell
.\target\release\meru.exe listen `
    --transport tcp --bind 127.0.0.1:13401 `
    --markdown report.md `
    --jsonl report.jsonl `
    --raw capture.bin `
    --println
```

> `--raw capture.bin` пишет **сырой проводной поток** один-в-один. Это тот
> единственный файл, который нужно прислать на офлайн-анализ —
> см. раздел «4A. Захват трейса для офлайн-анализа».

**Терминал 2 (DoIP-прокси):**
```powershell
.\target\release\meru.exe doip-mitm `
    --bind 0.0.0.0:13400 `
    --upstream 192.168.1.100:13400 `
    --analyzer-tcp 127.0.0.1:13401 `
    --println
```

(Замените `192.168.1.100` на реальный IP вашего VCX-SE — узнать можно через
VxManager → Network info.)

### 3.3 Перенаправление Xentry на наш прокси

В **ConfigAssist** (стартовая утилита Xentry OpenShell):

1. Откройте «VCI configuration».
2. Поле «VCI IP address» — поменяйте с реального IP VCX-SE на IP того PC, на
   котором у вас запущен `doip-mitm-cli` (обычно тот же PC, что и Xentry,
   значит — `127.0.0.1`).
3. Сохраните.

Альтернатива — на роутере перенаправить трафик с PC к VCI через MitM PC,
но это сложнее.

### 3.4 Работа

Запускаете Xentry → выбираете машину → делаете что хотели (Read DTC, Variant
Coding, Actuations, SCN, Flash и т.д.).

Все байты, которые Xentry посылает VCI и получает в ответ, идут через наш
прокси и параллельно в анализатор.

После завершения сеанса:

- `report.md` — человекочитаемый markdown с timeline-ом UDS-диалога:
  - DiagnosticSessionControl entries
  - SecurityAccess: request seed → seed → send key → unlocked / NRC
  - ReadDataByIdentifier / WriteDataByIdentifier (с raw bytes, decode plan
    позже когда подключим PDX)
  - RoutineControl invocations
  - DTC reads, ClearDTC
  - Flash sequence: RequestDownload, TransferData (с прогрессом по байтам),
    TransferExit
- `report.jsonl` — то же самое в JSON Lines (для скриптинга), **self-describing**:
  каждая строка несёт `kind` (тип кадра), `protocol_id`, `tx_flags` и, для
  host-событий, декодированный объект `host` (путь файла / имя DLL /
  ключ+значение реестра / командная строка / DoIP-пакет).
- `capture.bin` — сырой проводной поток для переразбора (см. §4A).

---

## 4. Режим B — Sniffer для J2534 PassThru (CAN / K-Line)

Подходит для **W221, W212, W204, W164** (CAN-era), legacy K-Line ECU,
а также любых сеансов через **DTS Monaco / Vediamo / Vector CANoe**, которые
дёргают J2534 PassThru напрямую.

### 4.1 Идея

Наш C++ shim DLL называется `j2534_proxy.dll`. Идея:
1. Скопировать его рядом с реальной `vxdiag.dll` в её папке установки.
2. Реальный VXDIAG_J2534.dll переименовать в **`vxdiag_original.dll`**.
3. Наш shim положить с именем **`vxdiag.dll`** (через copy + rename).
4. Если хочется без переименования: задать переменную окружения
   `MERU_OEM_J2534_DLL` с полным путём к оригиналу.

Xentry/DTS Monaco/Vediamo подгружают наш `vxdiag.dll`, мы lazy-loadим
оригинал, форвардим все 14 J2534 экспортов и копию каждого PASSTHRU_MSG шлём
в Named Pipe.

### 4.2 Установка

```powershell
# Найти текущий vxdiag.dll, который зарегистрирован в реестре:
reg query "HKLM\SOFTWARE\PassThruSupport.04.04" /s /v FunctionLibrary

# Допустим, путь = C:\Program Files (x86)\VXDIAG\VXDIAG_J2534.dll
cd "C:\Program Files (x86)\VXDIAG"
ren VXDIAG_J2534.dll VXDIAG_J2534_original.dll
copy "<repo>\build\j2534_proxy\Release\j2534_proxy.dll" VXDIAG_J2534.dll

# Сказать shim'у, где оригинал:
setx MERU_OEM_J2534_DLL "C:\Program Files (x86)\VXDIAG\VXDIAG_J2534_original.dll"
setx MERU_J2534_PIPE    "\\.\pipe\meru_j2534"
```

> ⚠️ **Перед подменой сделайте бэкап реального VXDIAG_J2534.dll**, чтобы можно
> было откатиться одним rename'ом.

### 4.3 Запуск

**Терминал 1 (анализатор слушает Named Pipe):**
```powershell
.\target\release\meru.exe listen `
    --transport named-pipe `
    --bind "\\.\pipe\meru_j2534" `
    --markdown report.md `
    --jsonl report.jsonl `
    --raw capture.bin `
    --println
```

**Дальше:** запускаете Xentry / DTS Monaco / Vediamo как обычно. Они сами
загрузят `VXDIAG_J2534.dll` (теперь это наш shim), shim откроет Named Pipe и
начнёт писать. Помимо J2534-сообщений shim шлёт host-события (открытия файлов,
загрузки DLL, чтения реестра, запуск процессов) — всё в тот же Named Pipe.

После сеанса — тот же `report.md` / `report.jsonl` / `capture.bin`.

### 4.4 Откат

```powershell
cd "C:\Program Files (x86)\VXDIAG"
del VXDIAG_J2534.dll
ren VXDIAG_J2534_original.dll VXDIAG_J2534.dll
```

---

## 4A. Захват трейса для офлайн-анализа (прислать ОДИН файл `.cmcap`)

Цель: ты снимаешь трейс на своём железе (VXDIAG + Xentry), а разбираю я —
без доступа к железу. Для этого нужен ровно **один самодостаточный файл**.

**Что запускать** — `meru listen` (режим A или B) с флагом `--capture`,
который пишет единый **`.cmcap`-бандл**:

```powershell
.\target\release\meru.exe listen `
    --transport named-pipe --bind "\\.\pipe\meru_j2534" `
    --capture xentry_capture.cmcap `
    --note "W223, считывание DTC по всем блокам"
```

1. Запусти `meru listen --capture …` **до** Xentry.
2. Прогони диагностический сеанс в Xentry как обычно — shim перехватит и
   UDS-диалог, и host-активность (файлы / реестр / DLL / процессы).
3. Закрой Xentry, затем останови анализатор (Ctrl+C).
4. Пришли мне **`xentry_capture.cmcap`** — это всё, больше ничего не нужно.

**Что такое `.cmcap`:** один файл = самоописывающий заголовок (имя инструмента,
версия формата, момент старта, источник, твоя заметка из `--note`) + сырой
проводной поток один-в-один. То есть он одновременно:

- **durable** — байт-в-байт повторяемый сырой захват (как старый `.bin`);
- **self-describing** — несёт метаданные о том, когда и откуда снят.

Я разбираю его одной командой; никакого внешнего декодера или схемы не нужно:

```powershell
.\target\release\meru.exe replay xentry_capture.cmcap `
    --jsonl xentry_replay.jsonl --markdown xentry_replay.md
```

`replay` сам распознаёт `.cmcap` по сигнатуре: печатает заголовок-манифест,
затем переразбирает кадры. Старые «голые» `.bin`-захваты (без заголовка) тоже
читаются этой же командой — формат обратно совместим.

> Если по какой-то причине нужны раздельные файлы (как раньше), доступны флаги
> `--jsonl xentry_capture.jsonl` и `--raw xentry_capture.bin`. Но для пересылки
> мне достаточно **одного `.cmcap`**.

Гарантия целостности: `replay` над `.cmcap` даёт ровно те же записи, что и live-
захват (покрыто тестом `meru-analyzer/tests/raw_capture.rs`).

---

## 5. Параллельный запуск обоих сниферов

Если интересно поймать гипотетический сценарий, где Xentry сначала пытается DoIP,
потом фолбэчится на J2534 — можно запустить **обе** ветки одновременно:

```powershell
# Терминал 1 — анализатор слушает на двух транспортах сразу:
.\target\release\meru.exe listen-multi `
    --tcp 127.0.0.1:13401 `
    --named-pipe "\\.\pipe\meru_j2534" `
    --markdown report.md
```

(Команда `listen-multi` запланирована, см. секцию 8 «Roadmap».)

---

## 6. Offline-анализ SMR-D / SMR-F файлов

Независимо от sniffer-сеанса можно прогонять отдельные файлы:

```powershell
# Inspect — что внутри файла, без расшифровки контента
.\target\release\meru.exe objectdb inspect `
    "C:\Program Files (x86)\Mercedes-Benz\Xentry\smr\W223\IC_223.smr-d"

# Extract — расшифровать и сохранить все секции в отдельные файлы
.\target\release\meru.exe objectdb extract `
    "...\IC_223.smr-d" --out extracted\IC_223

# Batch — пройтись по всей папке, сложить report.json
.\target\release\meru.exe objectdb batch `
    "C:\Program Files (x86)\Mercedes-Benz\Xentry\smr" `
    --out extracted --report report.json
```

Поддерживаются:
- SMR-D (Softing ObjectDB, ECU описания)
- SMR-F (Softing ObjectDB, flash containers — содержат прошивку)
- Любые другие файлы того же формата (header `52 90 D4 30 ...`).

Алгоритм: XOR-маска (PRNG seeded на размере) → Blowfish ECB-256 (ClientID-key,
для Daimler `ClientID=4`) → опциональный zlib → file table → bin/extract.

---

## 7. Что **ещё не** ловит сниффер (в работе)

Эти источники доступны через **внешние тулзы** уже сейчас, плюс мы добавляем их
в shim/новый ETW крейт в ближайших коммитах.

### 7.1 Какие файлы Xentry открывает с диска

**Сейчас:** используйте [Sysinternals
ProcMon](https://learn.microsoft.com/sysinternals/downloads/procmon).

1. Запустить ProcMon **до** запуска Xentry.
2. Filter → «Process Name is Xentry.exe» (и `MBLicMgr.exe`, `ZenZefiAdmin.exe`,
   `XENTRY.Diagnosis.exe`, всех потомков).
3. После сеанса: File → Save → CSV / PML.

**Готово (наш модуль, PR #2):** IAT-хуки `CreateFileW/A`, `ReadFile`,
`LoadLibraryW/A/Ex`, `RegOpenKeyEx(W/A)`, `RegQueryValueExW`, `CreateProcessW`
внутри `j2534_proxy.dll`. Когда Xentry загружает наш shim, мы патчим импорты
уже загруженных модулей, и каждое такое событие попадает в Named Pipe тем же
wire-форматом, что и J2534-сообщения. Анализатор декодирует их в `host`-объект
в JSONL.

**Остаётся (ETW, см. §9):** то, что IAT-хуки физически не видят — вызовы через
`GetProcAddress`/прямые сисколлы `ntdll`, активность **до** загрузки нашего
shim и работа **других** процессов.

### 7.2 Сетевой трафик HTTPS (ZenZefi / Daimler online)

**Готово (наблюдательно):** shim DLL хукает WinHTTP (`WinHttpSendRequest`,
`WinHttpWriteData`, `WinHttpReceiveResponse`/`WinHttpQueryHeaders`,
`WinHttpReadData`) и WinINet (`HttpSendRequestW/A`, `HttpQueryInfoW`,
`InternetReadFile`) **на границе API** — то есть видит тот *plaintext*
(метод, URL, заголовки, токены, тело JSON), который приложение и так само
отдаёт HTTP-стеку **до** TLS-шифрования и получает **после** TLS-расшифровки.
Кадры идут в тот же лог: `HttpRequest` (kind 18) и `HttpResponse` (kind 19),
`channel_id` = дескриптор запроса (коррелирует пару запрос/ответ),
`tx_flags` = полная длина тела (в кадр пишется срез до 2 КБ). В JSONL это
объект `host` с полями `request_line`/`status_line`, `headers`, `body_bytes`,
`body_preview`.

> ⚠️ Это **чистое наблюдение** там, где данные уже в открытом виде. Мы НЕ
> трогаем TLS-handshake, НЕ проверяем/подменяем сертификат, НЕ обходим
> active dealer-cert ZenZefi и НЕ выдаём себя за Daimler. Если для какой-то
> задачи это потребуется — остановимся и спросим явно.

**Дополнительно:** Wireshark с TLS-keylog (`SSLKEYLOGFILE`) — если нужен сам
сетевой поток на проводе; WinHTTP/Schannel её обычно не уважают, так что
наблюдение на границе API (выше) надёжнее для разбора прикладного протокола.

### 7.3 Системное покрытие через ETW — `meru-etw` (готово)

IAT-хуки в shim DLL видят только вызовы **внутри процесса Xentry и только
после** загрузки нашей DLL. Они структурно слепы к трём вещам:

1. активность **до** загрузки shim (ранний старт `Xentry.exe`, чтение конфигов
   до `PassThruOpen`);
2. вызовы в обход таблицы импорта (`GetProcAddress`, прямые сисколлы `ntdll`);
3. активность **других процессов** (потомки, сервисы Daimler/ZenZefi).

`meru-etw` закрывает эти дыры: он поднимает kernel-сессию Event Tracing for
Windows с провайдерами **Process / ImageLoad / FileIo / Registry**. Ядро видит
файлы, загрузки DLL, запуск процессов и чтение реестра **system-wide**,
независимо от способа вызова и момента запуска. Каждое событие нормализуется в
тот же wire-кадр (`FileOpen`/`FileRead`/`LibraryLoad`/`RegRead`/`ProcessStart`),
что и IAT-хуки, и шлётся в тот же `analyzer-cli`.

> **Запускать от имени администратора** — старт NT-kernel-logger сессии без
> прав админа падает с access-denied.

```powershell
# Терминал 1 — анализатор слушает кадры (тот же лог, что и для J2534/DoIP):
.\target\release\meru.exe listen `
    --transport tcp --bind 127.0.0.1:13401 `
    --jsonl xentry_capture.jsonl

# Терминал 2 — ETW-захват, ограниченный деревом процессов Xentry (как админ):
.\target\release\meru.exe etw `
    --connect 127.0.0.1:13401 `
    --target Xentry --target ZenZefi --target Vediamo
# …работаем в Xentry… затем Enter в Терминале 2, чтобы остановить захват.
```

Ключевые опции `meru-etw`:

| Опция | Назначение |
|-------|------------|
| `--connect <addr>` | стримить кадры в живой `analyzer-cli` (TCP). |
| `--out <file>`     | писать кадры в файл напрямую (затем `analyzer-cli replay <file>`). |
| `--target <substr>`| ограничить захват процессами с этим именем + их потомками (повторяемо). Без `--target` — вся система. |
| `--duration <sec>` | остановиться автоматически через N секунд (0 = до Enter). |

`--target` отслеживает **всё дерево** процессов: процесс попадает в захват, если
его имя совпадает с шаблоном **или** его родитель уже отслеживается, — так
ловятся все дочерние процессы Xentry (ZenZefi, Vector, helper'ы).

> ⚠️ Имена ETW-свойств в kernel-MOF слегка отличаются между сборками Windows.
> Извлечение полей сделано устойчивым (несколько кандидатов на имя, событие
> просто пропускается, если ничего не распарсилось — без падения). После первого
> прогона на железе пришлите кусок `xentry_capture.jsonl` — подстрою декодер под
> вашу сборку, если какие-то поля окажутся пустыми.

**Внутри процесса (PR #2):** `RegOpenKeyEx`/`RegQueryValueEx`, `LoadLibrary*`,
`CreateProcessW` уже ловятся IAT-хуками в shim DLL. `meru-etw` дополняет их
системным покрытием (см. выше) — вместе это даёт полную картину.

**Альтернатива без нашего тулинга:** Sysinternals ProcMon (тоже показывает
Registry / Process / Image / FileIo events; File → Save → CSV/PML).

### 7.4 UI-наблюдатель — `meru ui` (готово)

Предыдущие слои говорят, **что софт сделал** (шина, файлы, реестр, сеть). Этот
слой фиксирует, **что увидел оператор**: какие окна Xentry открыл и какой
статус / сообщение / текст ошибки показал. Это бесценно при корреляции
UDS-обмена с человеко-читаемым исходом («Блок не отвечает», «SCN-кодирование
успешно»).

Наблюдение идёт через **UI Automation** — API доступности Windows, поэтому текст
читается из современных WPF-контролов Xentry, где классический `GetWindowText`
ничего не возвращает. Захват строго пассивный: читаются только имена элементов и
заголовки окон, никакого ввода или модификации дерева. Каждое наблюдение шлётся
теми же wire-кадрами (`UiWindow` — заголовок окна; `UiText` — текст внутри окна)
в тот же `analyzer-cli`.

```powershell
# Терминал 1 — анализатор слушает кадры (тот же лог, что и выше):
.\target\release\meru.exe listen `
    --transport tcp --bind 127.0.0.1:13401 `
    --jsonl xentry_capture.jsonl

# Терминал 2 — UI-наблюдатель, ограниченный окнами Xentry:
.\target\release\meru.exe ui `
    --connect 127.0.0.1:13401 `
    --target XENTRY --target Vediamo
# …работаем в Xentry… затем Enter в Терминале 2, чтобы остановить.
```

Ключевые опции `ui`:

| Опция | Назначение |
|-------|------------|
| `--connect <addr>` | стримить кадры в живой `analyzer-cli` (TCP). |
| `--out <file>`     | писать кадры в файл напрямую (затем `meru replay <file>`). |
| `--target <substr>`| наблюдать только окна, чей заголовок содержит подстроку (повторяемо, регистронезависимо). Без `--target` — все окна (шумно). |
| `--poll-ms <ms>`   | интервал опроса дерева окон (по умолчанию 750 мс). |
| `--max-depth <n>`  | глубина обхода дерева элементов окна при сборе текста (по умолчанию 6). |
| `--duration <sec>` | остановиться автоматически через N секунд (0 = до Enter). |

Повторяющиеся заголовки и уже виденный текст дедуплицируются — кадр появляется
только когда заголовок окна **меняется** или в окне возникает **новый** текст,
так что лог не засоряется при опросе. UI-кадры в JSONL несут
`host.type = ui_window` / `ui_text` с полями `title` / `source` + `text`.

> UI Automation — Windows-only. На других платформах крейт `meru-uia` собирается
> (CI на Linux зелёный), но `meru ui` сообщит, что наблюдение доступно
> только на Windows.

### 7.5 Парсер PDX/ODX — `meru odx` (готово)

Предыдущие слои дают **сырой** обмен (байты UDS, пути файлов, окна). Этот слой —
**словарь**, который превращает байты в смысл. Xentry управляет блоками из
PDX-пакетов: PDX — это zip с ODX-XML (ISO 22901), где для каждого варианта ЭБУ
описаны диагностические сервисы, идентификаторы данных (DID), routines и тексты
кодов неисправностей (DTC). `meru-odx` разбирает такой пакет в плоский каталог,
чтобы захваченный запрос вроде `22 F1 90` назвать человеку
(«ReadDataByIdentifier / VIN»), а числовой DTC — расшифровать в текст.

Разбор офлайн (железо не нужно) — кросс-платформенный, работает и на Linux:

```powershell
# Что внутри пакета: слои/сервисы/DID/DTC
.\target\release\meru.exe odx inspect MB_ME97.pdx

# Перечни (добавь --json для машинного вывода)
.\target\release\meru.exe odx services MB_ME97.pdx
.\target\release\meru.exe odx dids     MB_ME97.pdx --json
.\target\release\meru.exe odx routines MB_ME97.pdx
.\target\release\meru.exe odx dtcs     MB_ME97.pdx

# Выгрузить весь каталог одним JSON (удобно прислать мне на анализ)
.\target\release\meru.exe odx export   MB_ME97.pdx --out catalog.json
```

Принимается как `.pdx`-пакет (zip), так и одиночный `.odx`/`.odx-d`/`.xml` —
формат определяется по содержимому (zip-magic), не по расширению. Сигнатура
запроса каждого сервиса восстанавливается из ведущих `CODED-CONST`-параметров его
REQUEST (SID + sub-function / DID / routine-id), поэтому
`OdxCatalog::match_request(&bytes)` сопоставляет захваченный запрос сервису по
самому длинному совпавшему префиксу. Встроены также стандартные таблицы ISO 14229
(`service_name(sid)`, `nrc_text(code)`) — полезны для анализа ещё до загрузки
пакета.

> Парсер устойчив к различиям экспортов: неизвестные элементы игнорируются,
> отсутствующие поля просто остаются пустыми, а непарсящийся член zip
> пропускается с предупреждением. Маппинг физических значений DID и
> Mercedes-специфичных полей дотюнится на реальном PDX-pack из Xentry.

---

## 8. Troubleshooting

### «doip-mitm-cli не подцепляется к VCI»

- Проверьте, что VCI и MitM-PC в **одной L2-сети**.
- `Test-NetConnection -ComputerName <VCI-IP> -Port 13400` должен вернуть
  `TcpTestSucceeded : True`.
- Если VCI отвечает только на свой broadcast — добавьте
  `--enable-vehicle-id-discovery` (в TODO).

### «Xentry падает с Multiplexer initialisation failed»

- В DoIP-режиме: ConfigAssist смотрит не на тот IP, либо MitM не успел
  открыть порт. Запустите `doip-mitm-cli` **до** Xentry.
- В PassThru-режиме: проверьте `dumpbin /exports VXDIAG_J2534.dll` — должны
  быть все 14 J2534-экспортов. Если меньше — подменена не та DLL.

### «analyzer-cli `Pipe closed` сразу после старта»

- Named Pipe path должен совпадать **бит в бит** между `analyzer-cli` и shim
  (env `MERU_J2534_PIPE`).
- На Windows: `\\.\pipe\meru_j2534` (двойной обратный слэш в начале).
- В PowerShell это `\\.\pipe\meru_j2534`, в cmd то же самое.

### «cargo build не находит mingw для cross-compile»

- Это нужно только для CI / Linux build-сценария. Под Windows MSVC игнорируйте
  любые сообщения про mingw — собирайте через `cmake -G "Visual Studio 17 2022"`.

---

## 9. Roadmap (что планируется)

- ~~**`meru-etw`**: ETW realtime consumer (FileIo / ImageLoad / Process /
  Registry)~~ — **сделано** (PR #7; system-wide, см. §7.3).
- ~~**`meru-analyzer.FrameKind`** расширение: `FileOpen`, `FileRead`,
  `LibraryLoad`, `RegRead`, `ProcessStart`, `DoipUdp` + декодеры~~ — **сделано**
  (PR #2; JSONL `host`-декод + raw-capture).
- ~~**`cpp/j2534_proxy` IAT-хуки**: `CreateFileW/A`, `ReadFile`, `LoadLibraryW/A`,
  `RegOpenKeyExW`, `RegQueryValueExW`, `CreateProcessW`~~ — **сделано** (PR #2).
- ~~**HTTPS-наблюдение** (WinHTTP / WinINet IAT-хуки): `HttpRequest`/`HttpResponse`
  кадры с plaintext URL/заголовков/тела на границе API, без обхода или подмены
  дилерского сертификата~~ — **сделано** (см. §7.2).
- ~~**UI-наблюдатель** (`meru-uia`, `meru ui`): окна Xentry и текст
  (статус / сообщения / ошибки) через UI Automation → кадры `UiWindow`/`UiText`~~
  — **сделано** (см. §7.4).
- ~~**PDX/ODX** парсер (`meru-odx`, `meru odx`): разбор PDX/ODX в каталог
  сервисов / DID / routines / DTC-текстов + таблицы ISO 14229~~ — **сделано**
  (см. §7.5). Маппинг физических значений DID дотюнится на реальном PDX-pack.
- ~~**Структурный разбор J2534 IOCTL** (`ioctl_dissect`): `PassThruIoctl` /
  `PassThruSetProgrammingVoltage` дешифруются в `SCONFIG_LIST` (пары
  параметр/значение для `SET_CONFIG`/`GET_CONFIG`), `SBYTE_ARRAY`
  (`FIVE_BAUD_INIT`/`FAST_INIT`) и `U32` (`READ_VBATT`, мВ) → кадры `Ioctl`
  с декодом в JSONL/Markdown~~ — **сделано**. Раньше IOCTL писался только как
  `ioctl=<id>` строкой без расшифровки конфигурации канала.
- **Variant coding engine** (`meru-coding`).
- **Flash sequencer** (`meru-flash`) с поддержкой XUS bundles.
- **`meru-secaccess-mb`**: Mercedes-специфичные seed-key алгоритмы (порт из
  публичного UnlockECU).
- **Tauri UI** (`meru-ui`): replay capture-файлов, live view, диалоги coding.

См. соответствующие issues / todo в репозитории.

---

## 10. Связанная документация

- [docs/02_vxdiag_emulation.md](02_vxdiag_emulation.md) — какой прибор
  эмулирует VXDIAG VCX-SE для Mercedes, технические детали транспортов.
- [README.md](../README.md) — обзор проекта и крейтов.
- [01_repo_survey.md](../../research/deliverables/01_repo_survey.md) — обзор
  всех 22 справочных репозиториев, лицензии, что переиспользуется.

