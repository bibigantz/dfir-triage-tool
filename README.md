# DFIR Dead-Box / Attached-Disk Triage Tool

A clean, light-mode desktop application for triaging an attached/mounted
target disk (dead-box HDD/SSD, mounted VHD, or mounted forensic image) in a
DFIR / incident-response context. It discovers volumes, auto-detects
AV/EDR products, runs one of 8 incident-specific collection profiles into
a structured, hashed, reportable case folder, applies a 100% offline
deterministic search/filter engine against what was collected, can call
out to a locally bundled Sysinternals Suite, and lets you dig further
after the fact with a post-collection Deep Search over Prefetch, `.evtx`,
and exported text artifacts.

**No AI/ML/LLM involvement and no network calls anywhere in this tool.**
All matching is exact/substring, wildcard (`*`, `?`), or regex string
matching plus arithmetic time-window comparisons.

## Screenshots

| Target & Case | Categories & Sysinternals |
|---|---|
| ![Target & Case](docs/screenshots/target-and-case.png) | ![Categories & Sysinternals](docs/screenshots/categories-sysinternals.png) |

| Results Dashboard |
|---|
| ![Dashboard](docs/screenshots/dashboard.png) |

## UI design

The desktop UI is built with **PySide6** (Qt for Python), styled with a
custom stylesheet rather than any default widget theme: strict light
mode, an off-white canvas, white "card" surfaces separated by hairline
1px borders (never heavy drop shadows), one deliberate accent color used
only for primary actions and active states, muted (not neon) semantic
status colors, a 4px spacing grid, the system UI font for chrome and a
monospace font for paths/hashes/Event IDs/logs, and a small
hand-authored set of uniform 1.75px-stroke line icons (no emoji, no
external icon fonts, no CDN).

PySide6 was chosen over a local-web-view approach (`pywebview` +
WebView2) deliberately: WebView2 is **not** guaranteed present on locked-
down or server-class analyst workstations (confirmed absent on the
Windows Server 2019 box this was built on), and bundling/installing it
would require either internet access or an admin-elevated install step -
exactly what this tool is trying to avoid. PySide6 bundles its own
renderer entirely inside the `.exe`, so it runs anywhere, offline, with
no system dependency.

The UI is a thin presentation layer only (`dfir_tool/ui/`) - every button
calls into plain-Python backend modules (`dfir_tool/*.py`) that have no
knowledge of Qt and can be used/tested headlessly on their own.

## Requirements

- Windows (uses the Win32 API for drive enumeration and `ntdll.dll` for
  Prefetch decompression).
- Python 3.9+ and `pip install -r requirements.txt` (PySide6, and
  `python-evtx` for the `.evtx` Deep Search feature only) - or just run
  the standalone `.exe` from Releases, which needs neither.
- Optional: a local copy of the Sysinternals Suite dropped into the
  `Sysinternals/` folder next to the app (see below).

## Running

```
pip install -r requirements.txt
python main.py
```

Run as the same (or higher) privilege level you'd normally use to read
the attached target disk. Administrator rights are typically required to
read `SAM`/`SECURITY` hives and some protected files even on an
attached, not-currently-booted volume.

---

## Everything this tool can do

### 1. Attached target disk discovery
- Enumerates every currently visible local volume (drive letter, type,
  label, filesystem, total/free size) and flags whichever one is the
  **host OS drive** (`%SystemDrive%`), warning before you triage the
  machine the tool itself is running on.
- "Browse Custom Path / Mounted Image..." for targets without their own
  drive letter (E01 mounted via a forensic imaging tool, a VHD, etc).
- Validates the target looks like a Windows OS volume by checking for
  `Windows`, `Users`, `ProgramData`, `Program Files` (3 of 4 required).
- 100% read-only: never writes into the target disk, never loads a
  hive into the live Windows registry (no `REG LOAD`) - the one
  documented exception being Autoruns' own `-z` offline mechanism (see
  Sysinternals section below), which is Autoruns' own established way of
  analyzing an offline Windows installation, not something this tool
  implements itself.

### 2. Automatic AV / EDR detection
Filesystem-marker based (so it never needs elevated hive access just to
identify what's installed). Every marker below is checked under both
`Program Files` and `Program Files (x86)` automatically, so a vendor
installed to the 32-bit path isn't missed. For each of the 9 vendors
below, the exact quarantine/log path is also collected whenever it
exists on disk - even if the product has since been partially
uninstalled:

| Vendor | Quarantine / log paths collected |
|---|---|
| Microsoft Defender | `Quarantine`, `Scans\History`, `Support` under `ProgramData\Microsoft\Windows Defender` |
| CrowdStrike Falcon | `Program Files\CrowdStrike\Quarantine`, `Windows\System32\drivers\CrowdStrike` |
| SentinelOne | `Program Files\SentinelOne\Quarantine`, `ProgramData\Sentinel` |
| ESET | `ProgramData\ESET\ESET Security\Quarantine` and `\Logs` |
| Kaspersky | `ProgramData\Kaspersky Lab` |
| Trend Micro | `ProgramData\Trend Micro` |
| Sophos | `ProgramData\Sophos\Sophos Anti-Virus\INFECTED` and `\Logs` |
| McAfee / Trellix | `ProgramData\McAfee\Quarantine`, `ProgramData\McAfee\Endpoint Security\Logs` |
| Bitdefender | `ProgramData\Bitdefender\Endpoint Security\Quarantine` and `\Logs` |

### 3. Eight incident collection profiles

Each profile collects a tailored set of artifacts into numbered case
subfolders. Registry hives are always copied as raw files (never loaded
into the registry).

**`Malware / Virus`**
- Execution & Process History: Prefetch (`*.pf`), `Amcache.hve`,
  `RecentFileCache.bcf`, PowerShell console history
  (`ConsoleHost_history.txt`), the SRUM database (`Windows\System32\sru`
  - survives app uninstall), Windows Error Reporting reports + crash
  dumps, 12 event logs (Sysmon, Security, System, Defender, PowerShell
  x2, TaskScheduler, DNS-Client, SMBClient, TerminalServices
  LocalSessionManager/RDPClient, Application).
- Persistence & Autoruns Locations: `SOFTWARE`/`SYSTEM`/`SAM`/`SECURITY`/
  `DEFAULT` hives, per-user `NTUSER.DAT`/`UsrClass.dat`, Scheduled Tasks
  (`System32\Tasks` + legacy `Windows\Tasks`), WMI Repository, Startup
  folders (all-users + per-user).
- Suspicious Staging & Web Artifacts: `Windows\Temp`, per-user Temp,
  per-user Downloads, Chrome/Edge/Brave History+Downloads DB, Firefox
  `places.sqlite`/`cookies.sqlite` (per profile, wildcard-resolved profile
  folder), the Recycle Bin (`$Recycle.Bin`).

**`Unauthorized Device Connection`**
- Hardware & Driver Install Logs: `setupapi.dev.log`,
  `setupapi.setup.log`, 9 event logs (DriverFrameworks-UserMode,
  Kernel-PnP Configuration + Driver Watchdog, Security, System, Firewall,
  DNS-Client, SMBServer, SMBClient).
- USB/Hardware Registry Hives: all 5 system hives + per-user hives.
- Execution Traces Around Connection Window: Prefetch, `Amcache.hve`.
- Newly Added User Files (inventory): per-user Desktop/Documents/
  Downloads, the Recycle Bin.

**`Network & Domain Cross-Check`**
- Network & Domain Configuration: all 5 system hives, `hosts`,
  `lmhosts.sam`, `networks`.
- Network & Domain Event Logs: 11 event logs (DNS-Client,
  NetworkProfile, Netlogon, Directory Service, Security, System,
  SMBServer, SMBClient, TerminalServices-RDPClient, Wired-AutoConfig,
  WLAN-AutoConfig).
- Browser & UNC References: Chrome/Edge/Brave History+Downloads DB,
  Firefox `places.sqlite`/`cookies.sqlite`, per-user `Recent` (jump
  lists/shortcuts/UNC references), `Default.rdp`.
- Plus GUI inputs for Expected Domain / Rogue Domain / additional IPs,
  subnets, DNS/SMB/UNC references, cross-correlated against everything
  collected (see Search & Filter Engine below).

**`Persistence / Autoruns`**
- Persistence Registry Hives (Run/RunOnce/Winlogon/AppInit/IFEO/
  Services): all 5 system hives + per-user hives.
- Scheduled Tasks & Startup Folders: `System32\Tasks`, legacy
  `Windows\Tasks`, all-users + per-user Startup folders.
- WMI Repository & Execution Traces: WMI Repository, Prefetch,
  `Amcache.hve`, PowerShell console history, 4 event logs (Sysmon,
  TaskScheduler, WMI-Activity, System).

**`Credential & Lateral Movement`**
- Logon & Authentication Event Logs: 8 event logs (Security, System,
  TerminalServices-LocalSessionManager/RDPClient,
  RemoteDesktopServices-RdpCoreTS, WinRM, PowerShell x2).
- Network Share / Firewall Logs: SMBClient, SMBServer, Windows Firewall.
- Credential & SAM/Security Hives: all 5 system hives + per-user hives.
- Execution Traces of Remote-Access/Admin Tools: Prefetch, `Amcache.hve`,
  PowerShell console history, the SRUM database.
- RDP Connection Artifacts: `Default.rdp` (the RDP MRU itself lives
  inside `NTUSER.DAT`, already collected above).

**`Data Staging & Exfiltration`**
- Staging & User Profile Folders: per-user Desktop/Documents/Downloads/
  Temp, `Windows\Temp`, the Recycle Bin, and cloud-sync folders/metadata
  (OneDrive, Dropbox, Google Drive/DriveFS) - filterable by a customizable
  extension list (default
  `.7z,.rar,.zip,.cab,.pst,.kdbx,.xlsx,.pdf,.sql,.bak`) and time window
  via the Search & Filter Engine.
- Removable/Network/Cloud Transfer Indicators: all 5 system hives,
  Chrome/Edge/Brave History+Downloads DB, Firefox artifacts, the SRUM
  database, 4 event logs (DNS-Client, Firewall, SMBClient, SMBServer).
- USB/Device Transfer Indicators: `setupapi.dev.log`.

**`Software / Config Change`**
- Install/Uninstall Registry Evidence: all 5 system hives + per-user
  hives (Uninstall keys, `WOW6432Node`, per-user Uninstall).
- Program Directories & Driver Install Logs: `setupapi.dev.log`,
  `setupapi.setup.log`.
- Security Control / Policy Tampering Event Logs: Security, System,
  Windows Defender, Windows Firewall.

**`Custom Hunt`**
- The union of every category above, nothing pre-selected - analyst picks
  exactly what to collect, with the full Search & Filter Engine applied
  freeform.

### 4. Offline, deterministic Search & Filter Engine
Runs after collection, against what was actually collected:
- **Time window**: Start/End Date + Time, a target-machine timezone
  offset (-12:00 to +14:00), and a +/- buffer (minutes/hours), compared
  against each file's preserved modified-time.
- **Suspect/Threat Name**, **Related IOCs** (hashes, IPs, domains,
  mutexes, registry keys, task names, CLSIDs, usernames), **Target
  Paths/Folders** - comma or newline separated, each becomes a search
  term matched against both file paths and byte-level file content
  (ASCII + a NUL-stripped UTF-16LE approximation, so it finds strings
  inside binary hives/evtx files too).
- **Pattern Matching Mode**: Exact/Substring, Wildcard (`*`, `?`), or
  Regex - applies uniformly to every term.
- **Network & Domain Cross-Check**: Expected Domain / Rogue Domain /
  additional IPs-subnets-UNC; any single file referencing both Expected
  and Rogue is flagged as a **cross-correlation alert**.
- **Profile-specific extra fields**: C2 IP:Port/Domain (Malware/Virus);
  Device/Vendor/Serial keyword, Target User, Transferred File Extensions
  (Unauthorized Device Connection); Source/Destination Host or IP,
  Username (Credential & Lateral Movement); Archive/Sensitive File
  Extensions (Data Staging & Exfiltration); Tool/Publisher Name keyword
  (Software/Config Change).
- Matches are exported into `Matched_Findings/` and summarized with hit
  counts per term and the top matching paths.
- **Deduplication**: if more than one category wants the same underlying
  file (common once profiles overlap, or with Custom Hunt), it's only
  actually read/hashed once.

### 5. Bundled Sysinternals Suite integration (optional, local-only)
Resolves a `Sysinternals/` folder next to the app (64-bit binaries
preferred, 32-bit fallback), reports FOUND/NOT FOUND per tool, and
degrades gracefully if any are missing:
- **autorunsc** - runs in offline (`-z`) mode against the target disk's
  `Windows` directory and each discovered user profile (up to 5), for
  full autostart enumeration (Run/RunOnce, Services, Scheduled Tasks,
  Startup, WMI, Drivers, Explorer/Winlogon/AppInit, etc.) beyond raw hive
  collection alone. CSV output goes to `08_Sysinternals/`.
- **sigcheck** - digital signature/publisher/hash on up to 10 matched
  `.exe`/`.dll`/`.sys`/`.scr`/`.ocx` files.
- **strings** - ASCII + Unicode string extraction from up to 10 matched
  files (<= 5 MB each) - inspects without ever executing a suspicious
  binary.
- This tool never downloads these binaries - bring your own copy of the
  official Sysinternals Suite.

### 6. Post-Collection Deep Search (expand & query after the fact)
Available any time a target disk + an existing case folder are selected
(defaults to the last completed run, or browse to an older case):

**Export More Logs / Artifacts** - 22 additional `.evtx` presets not
always pulled in by a minimal profile (Security, System, Application,
Sysmon, PowerShell x2, TaskScheduler, TerminalServices
LocalSessionManager/RemoteConnectionManager, SMBClient Security/
Operational, SMBServer, DNS-Client, WMI-Activity, Bits-Client,
CodeIntegrity, AppLocker EXE+DLL/MSI+Script, SmartScreen, Kernel-PnP,
Windows Defender, Windows Firewall), browse-your-own extra `.evtx`
files, 10 quick-add artifacts (Prefetch folder, both setupapi logs,
`drivers\etc`, SOFTWARE/SYSTEM/SAM hives, `Amcache.hve`, WMI Repository,
Scheduled Tasks), a custom relative/absolute path, or the two **NTFS raw
metadata items** below - every export is hashed and appended to the
manifest and report without disturbing what was already collected.

**NTFS raw metadata ($MFT / $UsnJrnl:$J)** - experimental, requires the
host account to have Administrator privileges:
- **$MFT** (Master File Table): opened directly via `CreateFileW` with
  `FILE_FLAG_BACKUP_SEMANTICS` - the same mechanism backup software and
  tools like RawCopy use to read NTFS metadata files that aren't visible
  through a normal directory listing or `open()`.
- **$UsnJrnl:$J** (USN Change Journal): read via the documented
  `FSCTL_QUERY_USN_JOURNAL`/`FSCTL_READ_USN_JOURNAL` control codes (a
  circular journal that can be many GB, so this is capped at a 256 MB
  best-effort recent sample, not a guaranteed-complete extraction).
- Both raw-dump undecoded bytes for a dedicated parser (e.g. MFTECmd) to
  read later - same philosophy as every other raw hive/file this tool
  collects. Any failure (most commonly: not running as Administrator) is
  caught and reported as a manifest `ERROR` row with a clear cause, never
  a crash.

**Deep Offline Search & Filter**, with AND semantics across whatever you
set:
- **Prefetch (`.pf`)**: decompresses Windows 10/11's MAM/XPRESS_HUFF
  container via `ntdll.dll` (Windows' own decompressor - no third-party
  dependency), extracts the executable name (header field, high
  confidence) and embedded volume/file/DLL path strings, and a
  best-effort run-count/last-run-time (clearly labeled as such - verify
  with PECmd/Prefetch Explorer before relying on it for a timeline).
  Filter by process/executable name, a referenced path/DLL substring,
  and/or a time window.
- **Event Viewer (`.evtx`)**: real record parsing via `python-evtx` into
  standard Event XML, extracting Event ID, Provider, Channel, Computer,
  TimeCreated, and every `EventData`/`UserData` field by name. Filter by
  process/exe/command-line/image path, a general keyword/IOC/user/IP/
  domain/service/share term, specific Event ID(s), and/or a time window -
  optionally also scanning the target disk's *live* `.evtx` files
  directly, not just exported copies.
- **Other artifacts**: the same term matching applied to already-exported
  plain text: `setupapi.dev.log`/`setupapi.setup.log`, `autorunsc`/
  `sigcheck`/`strings` outputs, the `hosts` file, and the manifest
  itself.
- **Search Across All Exported Artifacts**: one unified term folded into
  all three searches above at once.
- Runs in a background thread with a live hit counter, progress log, and
  a **Cancel** button that stops after the current file/record.
- **`Timeline.csv`**: every Prefetch hit's (best-effort) last-run-time and
  every `.evtx` hit's `TimeCreated` are merged into one chronologically
  sorted CSV (`timestamp_utc, source_type, event, detail, matched_terms,
  reference`) - triage is normally about building a timeline, and without
  this the two hit sets would otherwise sit in separate, unrelated files.
- Results land in `09_Deep_Search_Results/Run_<timestamp>/`
  (`prefetch_matches/`, `evtx_matches/`, `other_artifact_matches/`,
  `Timeline.csv`, plus a `deep_search_criteria.txt` snapshot), and a new
  "POST-COLLECTION LOGS & DEEP SEARCH FINDINGS" section is appended to
  the report.

### 7. Results Dashboard
A pretty, scannable view of a case's findings, **in addition to** (never
instead of) the plain-text report:
- Case header (ID, Examiner/Analyst Name, profile, target, case folder,
  timestamps, duration) with a one-click **Copy Case Info** - the
  Examiner field exists for chain-of-custody record-keeping and is
  entered on the Target & Case page.
- Stat tiles: Files Collected, Errors, Duplicates Skipped, Total Data,
  Matched Findings.
- Detected AV/EDR vendor badges with their quarantine paths.
- Match & Hit Summary: a sortable hit-count-per-term table, top matching
  paths each with its own **Copy** button, and a cross-correlation alert
  banner when Expected + Rogue domain (or any two cross-tagged terms)
  land in the same file.
- Sysinternals tool status.
- The full `Investigation_Summary.txt` text embedded in a monospace,
  read-only, scrollable, fully copyable panel, with **Copy Full Report**,
  **Open in Notepad**, and **Open Case Folder** buttons.
- **Open Existing Case...** re-populates the dashboard from any past
  case's `Collection_Manifest.csv` + `Investigation_Summary.txt`, even in
  a brand-new session.

### 8. Structured, hashed output + Notepad-ready report
```
Case_<ID>_<timestamp>/
  01_AV_Quarantine/<Vendor>/...
  02_Event_Logs/...
  03_Registry_Hives/...
  04_Execution_Persistence/...
  05_Hardware_USB_Files/...
  06_Network_Domain/...
  07_Reports/
    Collection_Manifest.csv       (category, source, destination, size,
                                    MD5, SHA-1, SHA-256, status,
                                    preserved mtime)
    Collection_Manifest.json
    Investigation_Summary.txt     (plain ASCII, CRLF - opens cleanly in
                                    Notepad, no markdown/smart quotes)
  08_Sysinternals/
    autorunsc_<user>.csv, Sigcheck/*.sigcheck.txt, Strings/*.strings.txt
  09_Deep_Search_Results/
    Run_<timestamp>/deep_search_criteria.txt, Timeline.csv,
    prefetch_matches/, evtx_matches/, other_artifact_matches/
  Matched_Findings/                (mirrors the structure above, for
                                     files matching the filter criteria)
  04_Execution_Persistence/NTFS_Raw/
    $MFT.bin, UsnJrnl_J.bin         (if collected - requires Administrator)
  Post_Collection_Extras/          (custom quick-add exports)
```
`Investigation_Summary.txt` includes: Case Info, Collection Summary (by
category, with OK/ERROR/DUPLICATE counts), Detected AV/EDR, Offline
Filter Criteria, Match & Hit Summary (with any cross-correlation alert),
Sysinternals Tool Status, Recommended Next Steps tailored to the
selected profile, an Errors appendix, and - appended by Deep Search/
Export More without disturbing earlier sections - Additional Logs &
Artifacts Exported / Post-Collection Deep Search Findings.

---

## Building the standalone `.exe`

```
pip install pyinstaller
pyinstaller --onefile --windowed --name DFIR-Triage-Tool ^
  --icon "dfir_tool\ui\assets\icon.ico" ^
  --add-data "dfir_tool\ui\assets\icon.png;dfir_tool\ui\assets" ^
  --collect-submodules Evtx ^
  main.py
```

(`--add-data` source paths are resolved relative to the `.spec` file, not
the working directory, if you pass `--specpath` - use an absolute path
there if so.) The `--exclude-module` flags for `PySide6.QtWebEngine*`,
`QtPdf*`, `QtQml`/`QtQuick*`, `QtNetwork`, `QtMultimedia*`, etc. are
optional but keep the `.exe` down to ~45 MB instead of ~150+ MB, since
this app never uses any of them.

The resulting `dist\DFIR-Triage-Tool.exe` needs no Python installation on
the target machine, has the app icon embedded, and shows it in its
title bar/taskbar entry at runtime (`dfir_tool/ui/resources.py` resolves
the bundled icon correctly whether running from source or frozen). The
Sysinternals folder lookup is a separate, intentional case: it resolves
relative to the actual `.exe` location (via `sys.executable`) when
frozen, not the one-shot PyInstaller temp extraction directory, so drop
a `Sysinternals` folder next to the `.exe` exactly as you would when
running from source.

To regenerate the icon itself (a disk + magnifying glass mark in the
app's accent color): `python scripts/generate_icon.py` (requires
PySide6 + Pillow) - writes `dfir_tool/ui/assets/icon.png` and
`icon.ico`.

## Design notes / safety

- **Read-only by design.** Never writes into the target disk; never
  loads a registry hive into the live Windows registry itself. Copies
  use `shutil.copy2`, which only opens the source for reading. The one
  exception is the optional Autoruns `-z` step, which is Autoruns' own
  established offline mechanism, not a file write performed by this
  tool.
- **Error handling.** Every individual file copy is isolated in its own
  try/except; a locked/permission-denied/missing file is logged and the
  run continues. Missing event logs (not every Windows build/SKU ships
  the same `.evtx` files) are silently skipped, not treated as failures.
  Sysinternals tool failures (missing binary, wrong architecture,
  timeout) degrade gracefully and are logged as caveats in the report.
- **Large files** (>200 MB) are excluded from content-matching for
  performance and listed separately for manual follow-up. `strings` only
  runs on matched files <= 5 MB.
- **Prefetch parsing is best-effort** for run-count/last-run-time
  specifically (version-dependent offsets) - always labeled as such
  everywhere it's shown. Executable name, MAM decompression, and
  embedded path/DLL strings are high-confidence.
- **`.evtx` deep search** degrades to a clear, single caveat (not a
  crash, not N duplicate errors) if `python-evtx` isn't installed; a
  corrupt record or locked file never aborts the rest of a scan.
- **Every file is hashed with MD5, SHA-1, and SHA-256** (computed in a
  single read pass), so the manifest can be cross-referenced against
  whichever algorithm a given threat-intel feed, blocklist, or
  known-file set happens to use.
- **Only one background job at a time.** Collection, Export More, and
  Deep Search can all write to the same case folder's manifest/report
  via a read-modify-write; the UI refuses to start a second one while
  any of the three is already running, to avoid a lost-update race on
  those files.
- **$MFT/$UsnJrnl raw reads are the one place this tool needs elevation.**
  Everything else works at whatever privilege level can read the target
  disk; these two specifically require the host account to be an
  Administrator (a Win32/NTFS requirement, not a choice this tool makes).

## Testing

```
pip install -r requirements.txt pytest
pytest
```

The suite (`tests/`) covers filter parsing/validation, the matching
engine (including cross-correlation and hash-reuse-on-export), the
collector (dedup, the wildcard-directory resolver used for Firefox
profiles, missing-file handling), the Prefetch parser (a real MAM/
XPRESS_HUFF round-trip via `ntdll.dll`, plus legacy/corrupt/missing-file
cases), AV/EDR detection (including the `Program Files (x86)` fallback),
report generation (ASCII/CRLF, repeated `append_section` calls staying
idempotent on the footer), and Deep Search's timeline merge/sort. CI
(`.github/workflows/ci.yml`) runs this on every push via GitHub Actions
on `windows-latest`.

## Extending

- Artifact lists per profile, AV/EDR signatures, Deep Search presets:
  `dfir_tool/constants.py`.
- The matching engine (`dfir_tool/search_engine.py`), filter parsing
  (`dfir_tool/filters.py`), Prefetch parser (`dfir_tool/prefetch.py`),
  `.evtx` parser (`dfir_tool/evtx_search.py`), Deep Search orchestration
  (`dfir_tool/deep_search.py`), and the $MFT/$UsnJrnl raw reader
  (`dfir_tool/ntfs_raw.py`) are all independent of the UI and can be
  reused or unit-tested directly.
- UI layer: `dfir_tool/ui/theme.py` (design tokens + stylesheet),
  `dfir_tool/ui/icons.py` (the SVG icon set), `dfir_tool/ui/widgets.py`
  (reusable components), `dfir_tool/ui/main_window.py` (pages),
  `dfir_tool/ui/dashboard.py` (Results Dashboard), `dfir_tool/ui/tasks.py`
  + `workers.py` (background-thread wiring to the backend).

## License

[MIT](LICENSE).
