# DFIR Dead-Box / Attached-Disk Triage Tool

A light-mode, high-contrast desktop GUI for triaging an attached/mounted
target disk (dead-box HDD/SSD, mounted VHD, or mounted forensic image) in a
DFIR / incident-response context. It discovers volumes, auto-detects
AV/EDR products, runs an incident-specific collection profile into a
structured, hashed, reportable case folder, applies 100% offline
deterministic search/filter criteria against what was collected, and can
optionally call out to a locally bundled Sysinternals Suite for deeper
persistence/signature/string analysis.

**No AI/ML/LLM involvement and no network calls anywhere in this tool.**
All matching is exact/substring, wildcard (`*`, `?`), or regex string
matching plus arithmetic time-window comparisons.

## Requirements

- Windows (uses the Win32 API for drive enumeration and `ntdll.dll` for
  Prefetch decompression - see Deep Search below).
- Python 3.9+ with Tkinter (included in the standard CPython installer).
- Optional: `pip install python-evtx` for the Tab 5 `.evtx` deep search
  feature only - see `requirements.txt`. Everything else uses only the
  standard library.
- Optional: a local copy of the Sysinternals Suite dropped into the
  `Sysinternals/` folder next to `main.py` (see below).

## Running

```
python main.py
```

Run as the same (or higher) privilege level you'd normally use to read the
attached target disk. Administrator rights are typically required to read
`SAM`/`SECURITY` hives and some protected files even on an attached,
not-currently-booted volume.

## Using the tool

The GUI is organized into five tabs:

### 1. Target & Case
- **Target Disk / Drive** - lists currently visible volumes and flags the
  host OS drive (`%SystemDrive%`) so you don't accidentally triage the
  machine the tool itself is running on. Select the attached/target
  volume, or use "Browse Custom Path / Mounted Image..." for a target
  mounted as a folder (E01, VHD, etc. without its own drive letter). The
  tool checks for `Windows`, `Users`, `ProgramData`, `Program Files` to
  confirm it looks like a Windows OS volume.
- **Output Case Folder** - pick a base folder; the tool creates a new
  `Case_<CaseID>_<timestamp>` subfolder there for every run.
- **Incident Type** - one of 7 tailored profiles, or `Custom Hunt`:
  - `Malware / Virus`
  - `Unauthorized Device Connection`
  - `Network & Domain Cross-Check`
  - `Persistence / Autoruns`
  - `Credential & Lateral Movement`
  - `Data Staging & Exfiltration`
  - `Software / Config Change`
  - `Custom Hunt` - union of every category above, nothing pre-selected,
    for an analyst-defined ad-hoc hunt.

### 2. Search & Filters (offline, deterministic)
- **Time Window & Temporal Filtering** - Start/End Date + Time, a target
  machine timezone offset, and a +/- buffer (minutes or hours). Any
  collected file whose preserved modified-time falls inside the window is
  tagged `time_window` in the match results.
- **Threat / Suspect / Related Entities** - Suspect/Threat Name, Related
  IOCs (hashes, IPs, domains, mutexes, registry keys, task names, CLSIDs,
  usernames - comma or newline separated), and Target Paths/Folders.
- **Pattern Matching Mode** - Exact/Substring, Wildcard (`*`, `?`), or
  Regex; applies uniformly to every term above.
- **Network & Domain Cross-Check inputs** - Expected domain, Rogue domain,
  and additional IPs/subnets/UNC paths. If both Expected and Rogue are
  filled in, any single collected file referencing both is flagged as a
  cross-correlation alert.
- **Profile-Specific Inputs** - fields that change with the selected
  profile (e.g. C2 endpoint for Malware/Virus; device/vendor/serial
  keyword, target user, and transferred-file extensions for Unauthorized
  Device Connection; archive/sensitive extensions for Data Staging, etc).

Matching runs after collection, against the files actually collected (not
the whole disk). Matches are exported into `Matched_Findings/` and
summarized in `Investigation_Summary.txt` with hit counts per term and the
top matching paths.

### 3. Categories & Sysinternals
- **Artifact Categories** - toggle which categories to actually collect;
  defaults to "all" for a built-in profile, "none" for `Custom Hunt`.
- **Sysinternals status** - shows which of `autorunsc`, `sigcheck`,
  `strings` were found in the bundled `Sysinternals/` folder (64-bit
  preferred, 32-bit fallback), with checkboxes to enable each:
  - **autorunsc** runs in offline (`-z`) mode against the target disk's
    `Windows` directory and each discovered user profile (up to 5), for
    full autostart enumeration (Run/RunOnce, Services, Scheduled Tasks,
    Startup, WMI, Drivers, etc.) beyond what raw hive collection alone
    gives you. Output CSV goes to `08_Sysinternals/`.
  - **sigcheck** checks digital signature/publisher/hash on up to 10
    matched `.exe`/`.dll`/`.sys`/`.scr`/`.ocx` files.
  - **strings** extracts ASCII + Unicode strings from up to 10 matched
    files (<= 5 MB each) without executing them.

  Any tool that's missing is simply skipped (checkbox disabled) - nothing
  else in the run depends on it.

### 4. Run & Results
Click **Start Collection**; progress streams into the log panel. When
finished, use **Open Summary in Notepad** / **Open Output Folder**.

### 5. Deep Search (Post-Collection)
Available at any time once a target disk and an existing case folder are
selected (defaults to the case just completed, or browse to an older
one) - lets you expand a case and query inside what's already been
collected, without re-running or disturbing the original collection.

**Export More Logs / Artifacts** - check off any additional `.evtx`
presets (PowerShell, TaskScheduler, SMBClient, DNS-Client, WMI-Activity,
CodeIntegrity, AppLocker, SmartScreen, etc. - not always pulled in by a
minimal profile), browse to specific extra `.evtx` files, check off
quick-add artifacts (Prefetch folder, setupapi logs, `drivers\etc`,
registry hives, Amcache, WMI Repository, Scheduled Tasks), or type a
custom relative/absolute path - then **Export Selected Logs / Artifacts**.
Every exported file is hashed and appended to `Collection_Manifest.csv`
(it never overwrites prior manifest rows), and a new
"ADDITIONAL LOGS & ARTIFACTS EXPORTED" section is appended to
`Investigation_Summary.txt`.

**Deep Offline Search & Filter** - queries *inside* what's been
collected:
- **Prefetch (`.pf`)** - filter by process/executable name (filename and
  the stable executable-name header field) and/or a referenced path/DLL
  substring, with an optional time window matched against the best-effort
  parsed last-run-time (falling back to the file's own modified time).
- **Event Viewer (`.evtx`)** - filter by process/exe/command-line/image
  path, a general keyword/IOC/user/IP/domain/service/share term, specific
  Event ID(s) (comma-separated, e.g. `4624,4688,4104`), and/or a time
  window - all combined with AND semantics (each filter you set must
  match). Optionally also search the target disk's *live* `.evtx` files
  directly, in addition to whatever was already exported into the case.
- **Other artifacts** - the same term matching applied to already-exported
  plain-text artifacts: `setupapi.dev.log`/`setupapi.setup.log`,
  `autorunsc`/`sigcheck`/`strings` outputs, the `hosts` file, and the
  manifest itself.
- **Search Across All Exported Artifacts** - one unified term box that's
  folded into all three searches above at once, so a single process name
  or IOC is traced across Prefetch, Event Viewer, and everything else in
  one pass.
- Pattern mode (Exact/Substring, Wildcard, Regex) and case sensitivity are
  independent of tab 2's settings. Runs in a background thread with a live
  hit counter, progress log, and a **Cancel** button that stops after the
  current file/record.

Results are written to `09_Deep_Search_Results/Run_<timestamp>/`
(`prefetch_matches/`, `evtx_matches/`, `other_artifact_matches/`, plus a
`deep_search_criteria.txt` snapshot of exactly what was searched), matched
files are hashed and appended to the manifest, and a
"POST-COLLECTION LOGS & DEEP SEARCH FINDINGS" section is appended to
`Investigation_Summary.txt` with hit counts per source, top matches, and
the results folder path.

## Bundled Sysinternals Suite

Drop the official Sysinternals Suite executables directly into the
`Sysinternals/` folder next to `main.py` (see
`Sysinternals/PLACE_SYSINTERNALS_BINARIES_HERE.txt`). At minimum:

```
Sysinternals/
  autorunsc64.exe   (or autorunsc.exe)
  sigcheck64.exe    (or sigcheck.exe)
  strings64.exe     (or strings.exe)
```

This tool does not download or bundle these binaries itself - get them
directly from Microsoft's Sysinternals site. Every invocation passes
`-accepteula` and enforces a timeout; if a 64-bit binary fails to launch
(e.g. wrong host architecture), the 32-bit fallback is tried automatically.

**Autoruns caveat:** Autoruns' own offline (`-z`) analysis mode works by
briefly loading the target disk's hives through the standard Win32
registry API and unloading them when done - this is Autoruns' documented
mechanism for analyzing an offline/dead-box Windows installation, not
something this tool implements itself. It is a brief, tool-managed
registry interaction on the host, not a modification of the target disk.
If it fails for any reason (missing tool, bad target path, locked hive),
the run falls back to the raw hive files already collected under
`03_Registry_Hives` and logs the caveat into `Investigation_Summary.txt`.

## Output structure

```
Case_<ID>_<timestamp>/
  01_AV_Quarantine/<Vendor>/...
  02_Event_Logs/...
  03_Registry_Hives/...
  04_Execution_Persistence/...
  05_Hardware_USB_Files/...
  06_Network_Domain/...
  07_Reports/
    Collection_Manifest.csv
    Collection_Manifest.json
    Investigation_Summary.txt
  08_Sysinternals/
    autorunsc_<user>.csv
    Sigcheck/<file>.sigcheck.txt
    Strings/<file>.strings.txt
  09_Deep_Search_Results/
    Run_<timestamp>/
      deep_search_criteria.txt
      prefetch_matches/  (prefetch_summary.csv/.txt + copied .pf files)
      evtx_matches/       (evtx_hits.jsonl/.csv/.txt)
      other_artifact_matches/  (other_matches.csv/.txt)
  Matched_Findings/
    <mirrors the structure above, for files matching the filter criteria>
  Post_Collection_Extras/
    <custom quick-add paths exported from the Deep Search tab>
```

`Collection_Manifest.csv`/`.json` record every file the tool touched:
category, source path, destination path, size, SHA-256, status
(`OK`/`ERROR`/`SKIPPED`/`DUPLICATE`), and the preserved source
modified-time used for time-window filtering.

`Investigation_Summary.txt` is plain ASCII with CRLF line endings so it
always opens cleanly in Notepad - no markdown, no smart quotes, no
box-drawing characters. It includes Case Info, Collection Summary,
Detected AV/EDR, Offline Filter Criteria, Match & Hit Summary (with any
cross-correlation alert), Sysinternals Tool Status, and Recommended Next
Steps tailored to the selected profile.

## Design notes / safety

- **Read-only by design.** The tool never writes into the target disk and
  never loads a registry hive into the live Windows registry itself (no
  `REG LOAD`); hives are collected as raw files and should be parsed
  offline afterwards (e.g. with Registry Explorer, RECmd, or
  `python-registry`). Copies use `shutil.copy2`, which only opens the
  source for reading. The one exception is the optional Autoruns `-z`
  step described above, which is Autoruns' own established offline
  mechanism, not a file write performed by this tool.
- **AV/EDR detection** is filesystem-marker based (install folders under
  `Program Files` / `ProgramData`) rather than registry-based, so it never
  needs elevated hive access just to identify what's installed. Detected
  or not, any known quarantine/log folder that actually exists on disk is
  still collected - this catches partially-uninstalled products.
- **Deduplication.** If more than one selected category references the
  same underlying file (common with overlapping profiles or `Custom
  Hunt`), it is only actually read/hashed once; later references are
  recorded as `DUPLICATE` rows pointing at the first copy, so match counts
  and hashing time aren't inflated.
- **Error handling.** Every individual file copy is isolated in its own
  try/except; a single locked, permission-denied, or missing file is
  logged as an `ERROR`/`SKIPPED` row in the manifest and the run
  continues. Missing event logs (older/newer Windows builds don't all ship
  the same `.evtx` files) are silently skipped as "not found", not
  treated as failures. Sysinternals tool failures (missing binary, bad
  architecture, timeout) degrade gracefully and are logged as caveats in
  the report rather than aborting the run.
- **Large files** (>200 MB) are excluded from the content-matching step
  for performance and listed separately in the report for manual
  follow-up. `strings` is only run on matched files <= 5 MB.
- **Offline matching is a triage aid, not a full parser.** Tab 2's content
  matching reads collected files' raw bytes directly (ASCII and a
  NUL-stripped approximation of UTF-16LE) rather than parsing `.evtx`
  records or registry key structures - fast and dependency-free, intended
  to flag which collected files deserve closer review in dedicated tools.
- **Prefetch parsing (Tab 5) is best-effort.** The executable-name field
  (offset `0x10`) and MAM/XPRESS_HUFF decompression (via `ntdll.dll`,
  Windows' own decompressor - no third-party code) are extracted with
  high confidence. Run count and last-run-time(s) use documented but
  version-specific offsets and are always labeled "best-effort" wherever
  shown - verify with PECmd/Prefetch Explorer before relying on them for
  a timeline. A single malformed/truncated `.pf` file degrades to
  filename-only data rather than crashing the scan.
- **`.evtx` deep search (Tab 5) parses real records**, via `python-evtx`,
  into standard Event XML and extracts Event ID/Provider/Channel/Computer/
  TimeCreated plus every `EventData`/`UserData` field by name. A single
  corrupt record, a locked file, or `python-evtx` not being installed is
  reported as a caveat for that file/run and never aborts the rest of the
  scan.

## Extending

- Artifact lists per profile live in `dfir_tool/constants.py`
  (`ArtifactSpec` entries, `ALL_PROFILES`) - add/remove paths there.
- Profile-specific filter fields live in `dfir_tool/constants.py`
  (`PROFILE_EXTRA_FIELDS`).
- AV/EDR vendor signatures also live in `dfir_tool/constants.py`
  (`AV_SIGNATURES`) - add new vendors by listing install-marker folders and
  quarantine/log paths relative to the target disk root.
- The matching engine (`dfir_tool/search_engine.py`) and filter parsing
  (`dfir_tool/filters.py`) are independent of the GUI and can be reused or
  unit-tested directly.
- Deep Search presets (`DEEP_SEARCH_EVTX_PRESETS`, `QUICK_ADD_PRESETS`)
  live in `dfir_tool/constants.py`. The Prefetch parser is
  `dfir_tool/prefetch.py`, `.evtx` parsing/matching is
  `dfir_tool/evtx_search.py`, and the orchestration/export layer tying
  both together (plus the "other artifacts" text search) is
  `dfir_tool/deep_search.py` - all independent of the GUI.
