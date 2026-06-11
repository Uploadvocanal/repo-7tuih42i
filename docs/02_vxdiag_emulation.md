# VXDIAG VCX-SE Benz — какой прибор он эмулирует и что нам нужно ловить

**Цель документа:** зафиксировать на основании внешних источников + нашей текущей
реализации, кем именно VXDIAG VCX-SE представляется со стороны Xentry, какие
транспорты использует, и какие точки сниффинга мы уже покрываем / должны покрыть.

Это техническая база для архитектуры сниффера. Любые ссылки на конкретные модели
Mercedes даны на основании публичной документации (Bosch / Allscanner / VXDiagShop
blog / car-auto-repair.com) и нашего research-документа `01_repo_survey.md`.

---

## 1. Краткий ответ

VXDIAG VCX-SE Benz — это **универсальный MUX-клон** от Allscanner (vxdiag.com),
у которого **два рабочих режима** для Mercedes-Benz, переключаемых через VxManager:

| Режим | Эмулируемый OEM-прибор | Производитель оригинала | Транспорт |
|---|---|---|---|
| **Benz C6 mode** | **XENTRY Diagnosis VCI** (он же **SD Connect C6**) | Bosch | DoIP TCP/UDP 13400 (Ethernet / Wi-Fi) |
| **PassThru J2534 mode** | generic SAE **J2534-2** PassThru device | — | J2534 PassThru DLL (`VXDIAG_J2534.dll`) |

**Эти режимы взаимоисключающие** — на хосте либо установлен «Benz C6 driver»,
либо «Passthru-J2534 driver». Источник: блог VXDiagShop EU
([archive](http://blog.vxdiagshop.eu/how-to-install-vxdiag-vcx-se-benz-driver-for-xentry-passthru/),
скачан в `/home/ubuntu/research/vxdiag/`): *«DON'T install Benz C6 driver. If
you have installed C6 driver, uninstall it»* — при работе в PassThru-режиме.

---

## 2. Режим Benz C6 (приоритет — это «новые» машины)

### 2.1 Что эмулирует

XENTRY Diagnosis VCI (VCI XENTRY) — это **новейший официальный мультиплексер
Mercedes-Benz**, разработанный Bosch и представленный в 2018. У него:

- **Нет дисплея, нет батареи** — это «голый» VCI, мост между OBD-II и хост-PC.
- **Подключение к хосту**: USB 3.0 (только для первичного pairing) → дальше Wi-Fi
  stick (поставляется в комплекте) или Ethernet.
- **Подключение к авто**: OBD-II (16-pin) с поддержкой DoIP-линий gateway-ECU.

VXDIAG VCX-SE в режиме C6 ставит на хост драйверы, прикидывающиеся именно этим
устройством. ConfigAssist (часть Xentry OpenShell XDOS) видит его как обычный
«Multiplexer» — пара по USB → дальше работа по Wi-Fi/Ethernet.

Источник:
[car-auto-repair.com гайд по ConfigAssist](https://www.car-auto-repair.com/how-to-configure-xentry-diagnosis-vci-with-xentry-benz/)
(скачан в `/home/ubuntu/research/vxdiag/configvci.html`): *«The new device
concept consists of your diagnosis computer and the XENTRY Diagnosis VCI
multiplexer ... no battery ... no display ... connection to diagnosis computer
via Wi-Fi stick»*.

Сообщение об ошибке Xentry при сбое связи с VCI — на немецком, *«Die
Initialisierung des Multiplexers ist fehlgeschlagen»* (см. блог VXDiagShop,
[FAQ 2026-02-10](http://blog.vxdiagshop.eu)) — прямое подтверждение, что Xentry
видит VCX-SE как **Multiplexer** того же класса, что и SD Connect C4/C6.

### 2.2 Транспорт (то, что ловим в сниффере)

Полный стек DoIP по ISO 13400-2:2019:

```
+-------------------+ TCP/UDP 13400 +---------------+ OBD-II / CAN-FD +-----+
|  Xentry-host PC   |  Ethernet     |  VCX-SE (C6)  |                 | ECU |
| (Xentry OpenShell)|  /  Wi-Fi     |               |                 |     |
+-------------------+               +---------------+                 +-----+
```

**UDP/13400** — vehicle discovery:
- `0x0001` Vehicle Identification Request — broadcast «есть ли VCI на сети?»
- `0x0004` Vehicle Announcement — ответ с VIN, GID, EID, **logical address VCI**
  (например, `0x0E80` или `0x1F00` — зависит от ConfigAssist).

**TCP/13400** — диагностическая сессия:
1. Connect от Xentry к VCI IP:13400.
2. `0x0005` RoutingActivationRequest — Xentry заявляет свой **source address**
   (tester logical address) и activation type (`0x00` default, `0x01` WWH-OBD,
   `0xE0` central security).
3. `0x0006` RoutingActivationResponse — VCI подтверждает или отказывает (есть
   таблица NACK кодов).
4. Дальше пошёл UDS — каждый `0x8001` DiagnosticMessage упаковывает
   `(source, target, uds_payload)` и идёт через тот же TCP-канал.
5. Параллельно VCI шлёт `0x8002` DiagnosticMessageAck/`0x8003` Nack на каждый
   запрос, плюс периодические `0x0007` AliveCheckRequest.

Это **ровно** то, что у нас уже реализовано в `crates/meru-doip/` (header.rs +
udp.rs + tcp.rs) и `crates/meru-doip-mitm/` (transparent TCP proxy с записью в
wire-format анализатора). См. `tests/loopback.rs` и
`tests/end_to_end.rs` — оба прогоняют полный handshake.

### 2.3 Где сидит ZenZefi (online-SCN)

Параллельно с DoIP, для **online SCN coding / online flashing / variant
release** Xentry поднимает TLS-сессии с Daimler back-end через
**ZenZefi** — это локальный Windows-сервис, который держит дилерский
сертификат и проксирует TLS-handshake. Это **не идёт через VXDIAG**, это идёт
через интернет-карту PC. См. отдельную секцию «D. Сеть» ниже.

---

## 3. Режим PassThru J2534 (legacy CAN / K-Line + DTS Monaco / Vediamo)

### 3.1 Что эмулирует

Generic SAE J2534-2 PassThru device. На хост ставится `VXDIAG_J2534.dll`
(в нашей терминологии — `vxdiag.dll`), который экспортирует стандартные 14
J2534-функций (PassThruOpen, PassThruConnect, ReadMsgs, WriteMsgs, ...).

Любое приложение, работающее через J2534 (Xentry в legacy-режиме, DTS Monaco,
Vediamo, Vector CANoe и т.д.), его подхватывает через реестр Windows
(`HKLM\SOFTWARE\PassThruSupport.04.04\<vendor>\<device>`).

### 3.2 Транспорт

J2534 PassThru сам по себе не сетевой — это локальная DLL поверх USB/Wi-Fi
до железа. Все диагностические байты идут через `PassThruWriteMsgs`/
`PassThruReadMsgs` в виде `PASSTHRU_MSG` структур (header + data).

Тут наш **C++ shim DLL** (`cpp/j2534_proxy/`) делает MitM: подменяет реальный
`vxdiag.dll`, lazy-loadит оригинал как `vxdiag_original.dll`, форвардит все
вызовы, и каждое сообщение копирует в Named Pipe в нашем wire-формате.

### 3.3 Особенности при работе с Mercedes

Лицензия для Xentry на PassThru-режиме **отдельная** — Daimler выпустил
J2534 license для своего Xentry: *«If you want to use Vxdiag passthru with
Mercedes you need to buy a full Mercedes license. Vxdiag passthru license is
not a general j2534 license for all brands»* — блог VXDiagShop. Для нашего
сниффера это нерелевантно: мы ловим уже расшифрованные на хосте байты, а не
сами лицензионные проверки.

---

## 4. Сводная карта покрытия сниффером

| Слой | Покрытие сейчас | Где живёт |
|---|---|---|
| **DoIP TCP 13400** (request/response, RoutingActivation, DiagMessage, AliveCheck) | ✅ 100% | `meru-doip-mitm` + `doip-mitm-cli` |
| **DoIP UDP 13400** (Vehicle Identification + Announcement broadcast) | ⏳ декодер есть в `meru-doip::udp`, но MitM не маршрутизирует UDP-broadcast → ECU discovery текущего сеанса мы ловим (Xentry увидит UDP сам), но если хотим перехват — нужно поднять UDP-проксирование | `meru-doip-mitm` (расширить) |
| **J2534 PassThru сообщения** (Read/WriteMsgs, Filters, Periodic) | ✅ 100% (все 14 экспортов, mingw + MSVC билды зелёные) | `cpp/j2534_proxy/` |
| **J2534 IOCTL / SetProgrammingVoltage / ConfigList** | ✅ перехватывается и форвардится, но wire-формат пока пишет только Read/WriteMsgs → IOCTL-параметры теряются | `cpp/j2534_proxy/` (доделать `emit_ioctl`) |
| **VxManager localhost IPC** (Xentry → VxManager → железо, отдельный сервис от Allscanner на TCP loopback) | ⏳ нет покрытия, нужно разобраться через `netstat -ano` на реальном хосте | новый компонент `meru-vxmanager-mitm` (опционально) |
| **Xentry чтение файлов с диска** (SMR-D/SMR-F/ODX/CBF/XUS/конфигов) | ⏳ нет покрытия | план: IAT-хуки в shim + `meru-etw` consumer |
| **DLL/процесс/реестр события Xentry** | ⏳ нет покрытия | план: ETW kernel session (`meru-etw`) |
| **HTTPS наружу (ZenZefi + Daimler back-end)** | ⏳ нет покрытия | план: WinHttp/WinINet хуки (опционально, с подтверждением etики) |

---

## 5. Что добавляю в следующих коммитах

1. **`meru-doip-mitm`**: расширение wire-протокола под UDP/13400, переход TCP-only
   → TCP+UDP listener; событие `DoipUdp{Request,Announcement}` отдельно от
   `DiagnosticMessage`.
2. **`cpp/j2534_proxy`**: емит IOCTL-параметров в wire-format (новый `FrameKind::Ioctl`);
   IAT-хуки для `CreateFileW/A`, `ReadFile`, `LoadLibraryW/A`, `RegOpenKeyEx*`,
   `RegQueryValueEx*`. Каждый файл/DLL/ключ реестра, который Xentry трогает,
   попадает в тот же Named Pipe.
3. **`meru-etw`** новый крейт: ETW realtime consumer на `Microsoft-Windows-Kernel-File`,
   `-Process`, `-Image-Load`, `-Registry`. Подцепляется на старте — ловит даже
   те события, которые произошли до загрузки нашего shim DLL.
4. **`meru-analyzer`**: новые `FrameKind` (`FileOpen`, `FileRead`, `LibraryLoad`,
   `RegRead`, `Ioctl`, `DoipUdp`), декодеры, секции в Markdown-репорте
   («Files opened by Xentry», «Libraries loaded», «Registry reads», «DoIP
   discovery»).
5. **Опционально (с подтверждением)**: WinHTTP/WinINet хуки или PCAP-сторонний
   тред для перехвата HTTPS наружу — поможет понять, что Xentry грузит из
   ZenZefi / Daimler online-сервисов. ⚠️ Здесь юридически серая зона — обсудим
   перед реализацией.

---

## 6. Открытые вопросы к пользователю

1. **В каком режиме у вас сейчас VCX-SE** — Benz C6 mode (DoIP) или PassThru?
   Если оба — какой приоритет.
2. **Какие именно файлы Xentry открывает в типичном сеансе** (хотя бы пример
   списка через ProcMon) — чтобы калибровать наш файловый трейсер: только
   `*.smr-d/smr-f/odx/pdx/xus`, или всё подряд (включая .NET assemblies, log4net
   конфиги, ZenZefi cert store)?
3. **HTTPS перехват** — нужен ли вообще, или ZenZefi-трафик нас не интересует?
4. **Реальный сэмпл лога**: даже короткий `ConfigAssist → VCI pairing` + 30-секундное
   `Read DTC` поможет верифицировать наш декодер на боевых данных.

---

## 7. Источники

- VXDiagShop EU blog: [How to Install VXDIAG VCX SE Benz Driver for Xentry
  Passthru](http://blog.vxdiagshop.eu/how-to-install-vxdiag-vcx-se-benz-driver-for-xentry-passthru/)
  (скачан 2026-05-27 в `research/vxdiag/`)
- car-auto-repair.com: [How to Configure XENTRY Diagnosis VCI](https://www.car-auto-repair.com/how-to-configure-xentry-diagnosis-vci-with-xentry-benz/)
- otoideal.com: [Mercedes SD Connect C6 DoIP Diagnostic Device](https://otoideal.com/en/mercedes-sd-connect-c6-doip-diagnostic-device)
- ISO 13400-2:2019 (Diagnostic communication over IP — Transport protocol and
  network layer services)
- ISO 14229-1 (UDS application layer)
- ISO 22900-2 (D-PDU API, для D-PDU сценария Xentry, если применим)
- jglim/ODB (порт SMR-D/F парсера, MIT) — `crates/meru-objectdb`
- rnd-ash/OpenVehicleDiag, rnd-ash/ecu_diagnostics (clean-room reference для DoIP)
