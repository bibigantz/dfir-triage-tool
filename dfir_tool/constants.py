"""
Static reference data for the DFIR triage tool: artifact collection specs
per incident profile, and AV/EDR vendor signatures used for detection.

All paths below are stored RELATIVE to the root of the target disk/volume
(e.g. "Windows\\Prefetch" means "<target_root>\\Windows\\Prefetch"), because
the target disk may be mounted at any drive letter or folder mount point.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass(frozen=True)
class ArtifactSpec:
    """Describes one artifact location to collect from the target disk."""

    # Human-readable label shown in the GUI and the manifest/report.
    label: str
    # Output case subfolder this artifact belongs in (e.g. "02_Event_Logs").
    subfolder: str
    # Path relative to the target disk root, OR relative to a user profile
    # directory when per_user=True (e.g. "AppData\\Local\\Temp").
    rel_path: str
    # "dir"  -> copy an entire directory tree
    # "file" -> copy a single file
    # "glob" -> copy files matching `pattern` inside rel_path (non-recursive
    #           unless recursive=True)
    kind: str = "dir"
    pattern: Optional[str] = None
    recursive: bool = False
    # If True, rel_path is evaluated once per discovered user profile under
    # \Users\<username>\<rel_path>.
    per_user: bool = False
    # Purely informational - not enforced, but shown in the report so the
    # analyst knows an artifact may legitimately be absent.
    optional: bool = True


# ---------------------------------------------------------------------------
# Windows Event Logs commonly relevant to DFIR triage (relative to
# Windows\System32\winevt\Logs). Not every log exists on every Windows
# build/SKU - missing logs are skipped gracefully, not treated as errors.
# ---------------------------------------------------------------------------
EVENT_LOG_DIR = r"Windows\System32\winevt\Logs"

EVENT_LOGS_MALWARE = [
    "Microsoft-Windows-Sysmon%4Operational.evtx",
    "Security.evtx",
    "System.evtx",
    "Microsoft-Windows-Windows Defender%4Operational.evtx",
    "Microsoft-Windows-PowerShell%4Operational.evtx",
    "Windows PowerShell.evtx",
    "Microsoft-Windows-TaskScheduler%4Operational.evtx",
    "Microsoft-Windows-DNS-Client%4Operational.evtx",
    "Microsoft-Windows-SMBClient%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx",
    "Application.evtx",
]

EVENT_LOGS_USB_DEVICE = [
    "Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx",
    "Microsoft-Windows-Kernel-PnP%4Configuration.evtx",
    "Microsoft-Windows-Kernel-PnP%4Driver Watchdog.evtx",
    "Security.evtx",
    "System.evtx",
    "Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx",
    "Microsoft-Windows-DNS-Client%4Operational.evtx",
    "Microsoft-Windows-SMBServer%4Operational.evtx",
    "Microsoft-Windows-SMBClient%4Operational.evtx",
]

EVENT_LOGS_NETWORK_DOMAIN = [
    "Microsoft-Windows-DNS-Client%4Operational.evtx",
    "Microsoft-Windows-NetworkProfile%4Operational.evtx",
    "Microsoft-Windows-Netlogon.evtx",
    "Directory Service.evtx",
    "Security.evtx",
    "System.evtx",
    "Microsoft-Windows-SMBServer%4Operational.evtx",
    "Microsoft-Windows-SMBClient%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx",
    "Microsoft-Windows-Wired-AutoConfig%4Operational.evtx",
    "Microsoft-Windows-WLAN-AutoConfig%4Operational.evtx",
]


def _evtx_specs(names, subfolder):
    return [
        ArtifactSpec(
            label=f"Event Log: {name}",
            subfolder=subfolder,
            rel_path=rf"{EVENT_LOG_DIR}\{name}",
            kind="file",
        )
        for name in names
    ]


# ---------------------------------------------------------------------------
# Registry hives - always copied as raw files (read-only, no REG LOAD),
# so collection never touches the live Windows registry.
# ---------------------------------------------------------------------------
SYSTEM_HIVES = [
    ArtifactSpec("Registry Hive: SOFTWARE", "03_Registry_Hives", r"Windows\System32\config\SOFTWARE", "file"),
    ArtifactSpec("Registry Hive: SYSTEM", "03_Registry_Hives", r"Windows\System32\config\SYSTEM", "file"),
    ArtifactSpec("Registry Hive: SAM", "03_Registry_Hives", r"Windows\System32\config\SAM", "file"),
    ArtifactSpec("Registry Hive: SECURITY", "03_Registry_Hives", r"Windows\System32\config\SECURITY", "file"),
    ArtifactSpec("Registry Hive: DEFAULT", "03_Registry_Hives", r"Windows\System32\config\DEFAULT", "file"),
]

PER_USER_HIVES = [
    ArtifactSpec("Per-User Hive: NTUSER.DAT", "03_Registry_Hives", "NTUSER.DAT", "file", per_user=True),
    ArtifactSpec(
        "Per-User Hive: UsrClass.dat",
        "03_Registry_Hives",
        r"AppData\Local\Microsoft\Windows\UsrClass.dat",
        "file",
        per_user=True,
    ),
]

# ---------------------------------------------------------------------------
# Additional high-value artifacts (added after a review pass) - deleted-file
# evidence, command history, app/network usage survival-past-uninstall data,
# crash forensics, and broader browser coverage than just Chrome/Edge.
# ---------------------------------------------------------------------------
RECYCLE_BIN = ArtifactSpec("Recycle Bin ($Recycle.Bin)", "04_Execution_Persistence", r"$Recycle.Bin", "dir")

POWERSHELL_CONSOLE_HISTORY = ArtifactSpec(
    "PowerShell Console History (ConsoleHost_history.txt)",
    "04_Execution_Persistence",
    r"AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt",
    "file",
    per_user=True,
)

SRUM_DATABASE = ArtifactSpec(
    "SRUM Database (System Resource Usage - survives app uninstall)",
    "04_Execution_Persistence",
    r"Windows\System32\sru",
    "dir",
)

WER_ARTIFACTS = [
    ArtifactSpec("WER Report Archive", "04_Execution_Persistence", r"ProgramData\Microsoft\Windows\WER\ReportArchive", "dir"),
    ArtifactSpec("WER Report Queue", "04_Execution_Persistence", r"ProgramData\Microsoft\Windows\WER\ReportQueue", "dir"),
    ArtifactSpec("User Crash Dumps", "04_Execution_Persistence", r"AppData\Local\CrashDumps", "dir", per_user=True),
]

# Firefox's profile folder name is randomized per install
# (<random>.default-release) - the wildcard directory component is resolved
# at collection time against however many profiles actually exist.
FIREFOX_ARTIFACTS = [
    ArtifactSpec(
        "Firefox History/Bookmarks (places.sqlite)",
        "06_Network_Domain",
        r"AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite",
        "file",
        per_user=True,
    ),
    ArtifactSpec(
        "Firefox Cookies (cookies.sqlite)",
        "06_Network_Domain",
        r"AppData\Roaming\Mozilla\Firefox\Profiles\*\cookies.sqlite",
        "file",
        per_user=True,
    ),
    ArtifactSpec(
        "Firefox Downloads (places.sqlite moz_annos; same file as History)",
        "06_Network_Domain",
        r"AppData\Roaming\Mozilla\Firefox\Profiles\*\downloads.sqlite",
        "file",
        per_user=True,
        optional=True,
    ),
]

# Brave uses the same Chromium profile layout as Chrome, under its own
# install directory.
BRAVE_ARTIFACT = ArtifactSpec(
    "Brave History/Downloads DB",
    "06_Network_Domain",
    r"AppData\Local\BraveSoftware\Brave-Browser\User Data\Default",
    "glob",
    pattern="History*",
    per_user=True,
)

CLOUD_SYNC_ARTIFACTS = [
    ArtifactSpec("OneDrive sync folder", "05_Hardware_USB_Files", "OneDrive", "dir", per_user=True),
    ArtifactSpec("OneDrive client logs", "05_Hardware_USB_Files", r"AppData\Local\Microsoft\OneDrive\logs", "dir", per_user=True),
    ArtifactSpec("Dropbox sync folder", "05_Hardware_USB_Files", "Dropbox", "dir", per_user=True),
    ArtifactSpec("Dropbox client metadata", "05_Hardware_USB_Files", r"AppData\Local\Dropbox", "dir", per_user=True),
    ArtifactSpec("Google Drive sync folder", "05_Hardware_USB_Files", "Google Drive", "dir", per_user=True),
    ArtifactSpec("Google Drive (DriveFS) metadata", "05_Hardware_USB_Files", r"AppData\Local\Google\DriveFS", "dir", per_user=True),
]

RDP_CONNECTION_ARTIFACT = ArtifactSpec(
    "Default RDP connection file (Default.rdp)",
    "06_Network_Domain",
    r"Documents\Default.rdp",
    "file",
    per_user=True,
)

# ---------------------------------------------------------------------------
# Profile 1: Malware / Virus Incident
# ---------------------------------------------------------------------------
MALWARE_ARTIFACTS = {
    "Execution & Process History": [
        ArtifactSpec("Prefetch files", "04_Execution_Persistence", r"Windows\Prefetch", "glob", pattern="*.pf"),
        ArtifactSpec("Amcache.hve", "04_Execution_Persistence", r"Windows\appcompat\Programs\Amcache.hve", "file"),
        ArtifactSpec(
            "RecentFileCache.bcf",
            "04_Execution_Persistence",
            r"Windows\appcompat\Programs\RecentFileCache.bcf",
            "file",
        ),
        POWERSHELL_CONSOLE_HISTORY,
        SRUM_DATABASE,
        *WER_ARTIFACTS,
        *_evtx_specs(EVENT_LOGS_MALWARE, "02_Event_Logs"),
    ],
    "Persistence & Autoruns Locations": [
        *SYSTEM_HIVES,
        *PER_USER_HIVES,
        ArtifactSpec("Scheduled Tasks (System32)", "04_Execution_Persistence", r"Windows\System32\Tasks", "dir"),
        ArtifactSpec("Scheduled Tasks (legacy)", "04_Execution_Persistence", r"Windows\Tasks", "dir"),
        ArtifactSpec("WMI Repository", "04_Execution_Persistence", r"Windows\System32\wbem\Repository", "dir"),
        ArtifactSpec(
            "Startup Folder (All Users)",
            "04_Execution_Persistence",
            r"ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
            "dir",
        ),
        ArtifactSpec(
            "Startup Folder (per user)",
            "04_Execution_Persistence",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            "dir",
            per_user=True,
        ),
    ],
    "Suspicious Staging & Web Artifacts": [
        ArtifactSpec("Windows Temp", "04_Execution_Persistence", r"Windows\Temp", "dir"),
        ArtifactSpec("User Temp", "04_Execution_Persistence", r"AppData\Local\Temp", "dir", per_user=True),
        ArtifactSpec("User Downloads", "04_Execution_Persistence", "Downloads", "dir", per_user=True),
        ArtifactSpec(
            "Chrome History/Downloads DB",
            "04_Execution_Persistence",
            r"AppData\Local\Google\Chrome\User Data\Default",
            "glob",
            pattern="History*",
            per_user=True,
        ),
        ArtifactSpec(
            "Edge History/Downloads DB",
            "04_Execution_Persistence",
            r"AppData\Local\Microsoft\Edge\User Data\Default",
            "glob",
            pattern="History*",
            per_user=True,
        ),
        BRAVE_ARTIFACT,
        *FIREFOX_ARTIFACTS,
        RECYCLE_BIN,
    ],
}

# ---------------------------------------------------------------------------
# Profile 2: Unauthorized Device / Hardware Connection
# ---------------------------------------------------------------------------
USB_DEVICE_ARTIFACTS = {
    "Hardware & Driver Install Logs": [
        ArtifactSpec("setupapi.dev.log", "05_Hardware_USB_Files", r"Windows\inf\setupapi.dev.log", "file"),
        ArtifactSpec("setupapi.setup.log", "05_Hardware_USB_Files", r"Windows\inf\setupapi.setup.log", "file"),
        *_evtx_specs(EVENT_LOGS_USB_DEVICE, "02_Event_Logs"),
    ],
    "USB/Hardware Registry Hives": [
        *SYSTEM_HIVES,
        *PER_USER_HIVES,
    ],
    "Execution Traces Around Connection Window": [
        ArtifactSpec("Prefetch files", "04_Execution_Persistence", r"Windows\Prefetch", "glob", pattern="*.pf"),
        ArtifactSpec("Amcache.hve", "04_Execution_Persistence", r"Windows\appcompat\Programs\Amcache.hve", "file"),
    ],
    "Newly Added User Files (inventory only)": [
        ArtifactSpec("Desktop", "05_Hardware_USB_Files", "Desktop", "dir", per_user=True),
        ArtifactSpec("Documents", "05_Hardware_USB_Files", "Documents", "dir", per_user=True),
        ArtifactSpec("Downloads", "05_Hardware_USB_Files", "Downloads", "dir", per_user=True),
        RECYCLE_BIN,
    ],
}

# ---------------------------------------------------------------------------
# Profile 3: Network & Domain Cross-Check
# ---------------------------------------------------------------------------
NETWORK_DOMAIN_ARTIFACTS = {
    "Network & Domain Configuration": [
        *SYSTEM_HIVES,
        ArtifactSpec("hosts file", "06_Network_Domain", r"Windows\System32\drivers\etc\hosts", "file"),
        ArtifactSpec("lmhosts.sam", "06_Network_Domain", r"Windows\System32\drivers\etc\lmhosts.sam", "file"),
        ArtifactSpec("networks file", "06_Network_Domain", r"Windows\System32\drivers\etc\networks", "file"),
    ],
    "Network & Domain Event Logs": _evtx_specs(EVENT_LOGS_NETWORK_DOMAIN, "02_Event_Logs"),
    "Browser & UNC References": [
        ArtifactSpec(
            "Chrome History/Downloads DB",
            "06_Network_Domain",
            r"AppData\Local\Google\Chrome\User Data\Default",
            "glob",
            pattern="History*",
            per_user=True,
        ),
        ArtifactSpec(
            "Edge History/Downloads DB",
            "06_Network_Domain",
            r"AppData\Local\Microsoft\Edge\User Data\Default",
            "glob",
            pattern="History*",
            per_user=True,
        ),
        ArtifactSpec(
            "Recent (jump lists/shortcuts, UNC refs)",
            "06_Network_Domain",
            "Recent",
            "dir",
            per_user=True,
        ),
        BRAVE_ARTIFACT,
        *FIREFOX_ARTIFACTS,
        RDP_CONNECTION_ARTIFACT,
    ],
}

# ---------------------------------------------------------------------------
# Profile 4: Persistence & Autoruns Audit
# ---------------------------------------------------------------------------
PERSISTENCE_ARTIFACTS = {
    "Persistence Registry Hives (Run/RunOnce/Winlogon/AppInit/IFEO/Services)": [
        *SYSTEM_HIVES,
        *PER_USER_HIVES,
    ],
    "Scheduled Tasks & Startup Folders": [
        ArtifactSpec("Scheduled Tasks (System32, XML/jobs)", "04_Execution_Persistence", r"Windows\System32\Tasks", "dir"),
        ArtifactSpec("Scheduled Tasks (legacy)", "04_Execution_Persistence", r"Windows\Tasks", "dir"),
        ArtifactSpec(
            "Startup Folder (All Users)",
            "04_Execution_Persistence",
            r"ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
            "dir",
        ),
        ArtifactSpec(
            "Startup Folder (per user)",
            "04_Execution_Persistence",
            r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
            "dir",
            per_user=True,
        ),
    ],
    "WMI Repository & Execution Traces": [
        ArtifactSpec("WMI Repository", "04_Execution_Persistence", r"Windows\System32\wbem\Repository", "dir"),
        ArtifactSpec("Prefetch files", "04_Execution_Persistence", r"Windows\Prefetch", "glob", pattern="*.pf"),
        ArtifactSpec("Amcache.hve", "04_Execution_Persistence", r"Windows\appcompat\Programs\Amcache.hve", "file"),
        POWERSHELL_CONSOLE_HISTORY,
        *_evtx_specs(
            [
                "Microsoft-Windows-Sysmon%4Operational.evtx",
                "Microsoft-Windows-TaskScheduler%4Operational.evtx",
                "Microsoft-Windows-WMI-Activity%4Operational.evtx",
                "System.evtx",
            ],
            "02_Event_Logs",
        ),
    ],
}

# ---------------------------------------------------------------------------
# Profile 5: Credential Access & Lateral Movement / Remote Access
# ---------------------------------------------------------------------------
CREDENTIAL_LATERAL_ARTIFACTS = {
    "Logon & Authentication Event Logs": [
        *_evtx_specs(
            [
                "Security.evtx",
                "System.evtx",
                "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
                "Microsoft-Windows-TerminalServices-RDPClient%4Operational.evtx",
                "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS%4Operational.evtx",
                "Microsoft-Windows-WinRM%4Operational.evtx",
                "Microsoft-Windows-PowerShell%4Operational.evtx",
                "Windows PowerShell.evtx",
            ],
            "02_Event_Logs",
        ),
    ],
    "Network Share / Firewall Logs": [
        *_evtx_specs(
            [
                "Microsoft-Windows-SMBClient%4Operational.evtx",
                "Microsoft-Windows-SMBServer%4Operational.evtx",
                "Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx",
            ],
            "02_Event_Logs",
        ),
    ],
    "Credential & SAM/Security Hives": [
        *SYSTEM_HIVES,
        *PER_USER_HIVES,
    ],
    "Execution Traces of Remote-Access/Admin Tools": [
        ArtifactSpec("Prefetch files", "04_Execution_Persistence", r"Windows\Prefetch", "glob", pattern="*.pf"),
        ArtifactSpec("Amcache.hve", "04_Execution_Persistence", r"Windows\appcompat\Programs\Amcache.hve", "file"),
        POWERSHELL_CONSOLE_HISTORY,
        SRUM_DATABASE,
    ],
    "RDP Connection Artifacts": [
        RDP_CONNECTION_ARTIFACT,
    ],
}

# ---------------------------------------------------------------------------
# Profile 6: Data Exfiltration & Staging
# ---------------------------------------------------------------------------
DEFAULT_STAGING_EXTENSIONS = ".7z,.rar,.zip,.cab,.pst,.kdbx,.xlsx,.pdf,.sql,.bak"

DATA_STAGING_ARTIFACTS = {
    "Staging & User Profile Folders (filtered by extension/time)": [
        ArtifactSpec("Desktop", "05_Hardware_USB_Files", "Desktop", "dir", per_user=True),
        ArtifactSpec("Documents", "05_Hardware_USB_Files", "Documents", "dir", per_user=True),
        ArtifactSpec("Downloads", "05_Hardware_USB_Files", "Downloads", "dir", per_user=True),
        ArtifactSpec("User Temp", "04_Execution_Persistence", r"AppData\Local\Temp", "dir", per_user=True),
        ArtifactSpec("Windows Temp", "04_Execution_Persistence", r"Windows\Temp", "dir"),
        RECYCLE_BIN,
        *CLOUD_SYNC_ARTIFACTS,
    ],
    "Removable/Network/Cloud Transfer Indicators": [
        *SYSTEM_HIVES,
        ArtifactSpec(
            "Chrome History/Downloads DB",
            "06_Network_Domain",
            r"AppData\Local\Google\Chrome\User Data\Default",
            "glob",
            pattern="History*",
            per_user=True,
        ),
        ArtifactSpec(
            "Edge History/Downloads DB",
            "06_Network_Domain",
            r"AppData\Local\Microsoft\Edge\User Data\Default",
            "glob",
            pattern="History*",
            per_user=True,
        ),
        BRAVE_ARTIFACT,
        *FIREFOX_ARTIFACTS,
        SRUM_DATABASE,
        *_evtx_specs(
            [
                "Microsoft-Windows-DNS-Client%4Operational.evtx",
                "Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx",
                "Microsoft-Windows-SMBClient%4Operational.evtx",
                "Microsoft-Windows-SMBServer%4Operational.evtx",
            ],
            "02_Event_Logs",
        ),
    ],
    "USB/Device Transfer Indicators": [
        ArtifactSpec("setupapi.dev.log", "05_Hardware_USB_Files", r"Windows\inf\setupapi.dev.log", "file"),
    ],
}

# ---------------------------------------------------------------------------
# Profile 7: Software / Tool Installation & Configuration Tampering
# ---------------------------------------------------------------------------
SOFTWARE_CONFIG_ARTIFACTS = {
    "Install/Uninstall Registry Evidence": [
        *SYSTEM_HIVES,
        *PER_USER_HIVES,
    ],
    "Program Directories & Driver Install Logs": [
        ArtifactSpec("setupapi.dev.log", "05_Hardware_USB_Files", r"Windows\inf\setupapi.dev.log", "file"),
        ArtifactSpec("setupapi.setup.log", "05_Hardware_USB_Files", r"Windows\inf\setupapi.setup.log", "file"),
    ],
    "Security Control / Policy Tampering Event Logs": [
        *_evtx_specs(
            [
                "Security.evtx",
                "System.evtx",
                "Microsoft-Windows-Windows Defender%4Operational.evtx",
                "Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx",
            ],
            "02_Event_Logs",
        ),
    ],
}

ALL_PROFILES = {
    "Malware / Virus": MALWARE_ARTIFACTS,
    "Unauthorized Device Connection": USB_DEVICE_ARTIFACTS,
    "Network & Domain Cross-Check": NETWORK_DOMAIN_ARTIFACTS,
    "Persistence / Autoruns": PERSISTENCE_ARTIFACTS,
    "Credential & Lateral Movement": CREDENTIAL_LATERAL_ARTIFACTS,
    "Data Staging & Exfiltration": DATA_STAGING_ARTIFACTS,
    "Software / Config Change": SOFTWARE_CONFIG_ARTIFACTS,
}

# "Custom Hunt" is handled in the GUI as the union of every category above
# with nothing pre-selected, plus unrestricted free-form filter fields.
CUSTOM_HUNT_LABEL = "Custom Hunt"

# ---------------------------------------------------------------------------
# Profile-specific extra "Incident Search & Filter Parameters" fields.
# Each entry becomes an additional offline search term (content + path
# matching) alongside the universal Suspect Name / IOC / Target Path /
# time-window filters. key -> (gui label, default value, help text).
# ---------------------------------------------------------------------------
PROFILE_EXTRA_FIELDS = {
    "Malware / Virus": [
        ("c2_endpoints", "C2 IP:Port / Domain (comma-separated)", "", "Added as content+path search terms."),
    ],
    "Unauthorized Device Connection": [
        ("device_keyword", "Device/Vendor/Serial Keyword (VID_.../PID_.../serial)", "", "Matched against USBSTOR/USB registry hive bytes and setupapi logs."),
        ("target_user", "Target User (profile folder name)", "", "Limits per-user artifact relevance; also used as a search term."),
        ("transferred_extensions", "Suspected Transferred File Extensions (comma-separated)", "", "Matched as file-extension filter, e.g. .docx,.zip"),
    ],
    "Credential & Lateral Movement": [
        ("host_or_ip", "Source/Destination Hostname or IP", "", "Added as a content+path search term."),
        ("username", "Username", "", "Added as a content+path search term."),
    ],
    "Data Staging & Exfiltration": [
        ("staging_extensions", "Archive/Sensitive File Extensions (comma-separated)", DEFAULT_STAGING_EXTENSIONS, "Matched as a file-extension filter."),
    ],
    "Software / Config Change": [
        ("tool_publisher", "Tool / Publisher Name Keyword", "", "Added as a content+path search term."),
    ],
}

# ---------------------------------------------------------------------------
# AV / EDR vendor signatures.
# Detection relies purely on filesystem evidence on the target disk
# (install folders / leftover folders), since that works without loading
# any hive into the live registry. Quarantine/log paths are collected
# whenever they are *found on disk*, regardless of whether the matching
# install folder still exists (handles partially-uninstalled products).
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class AVSignature:
    vendor: str
    # Folders under Program Files / Program Files (x86) / ProgramData whose
    # presence indicates the product is/was installed.
    install_markers: list = field(default_factory=list)
    # Quarantine / detection-history / log locations to collect if present.
    quarantine_paths: list = field(default_factory=list)


AV_SIGNATURES = [
    AVSignature(
        vendor="Microsoft Defender",
        install_markers=[r"ProgramData\Microsoft\Windows Defender"],
        quarantine_paths=[
            r"ProgramData\Microsoft\Windows Defender\Quarantine",
            r"ProgramData\Microsoft\Windows Defender\Scans\History",
            r"ProgramData\Microsoft\Windows Defender\Support",
        ],
    ),
    AVSignature(
        vendor="CrowdStrike Falcon",
        install_markers=[r"Program Files\CrowdStrike", r"Windows\System32\drivers\CrowdStrike"],
        quarantine_paths=[r"Program Files\CrowdStrike\Quarantine", r"Windows\System32\drivers\CrowdStrike"],
    ),
    AVSignature(
        vendor="SentinelOne",
        install_markers=[r"Program Files\SentinelOne"],
        quarantine_paths=[r"Program Files\SentinelOne\Quarantine", r"ProgramData\Sentinel"],
    ),
    AVSignature(
        vendor="ESET",
        install_markers=[r"Program Files\ESET", r"ProgramData\ESET"],
        quarantine_paths=[r"ProgramData\ESET\ESET Security\Quarantine", r"ProgramData\ESET\ESET Security\Logs"],
    ),
    AVSignature(
        vendor="Kaspersky",
        install_markers=[r"Program Files\Kaspersky Lab", r"ProgramData\Kaspersky Lab"],
        quarantine_paths=[r"ProgramData\Kaspersky Lab"],
    ),
    AVSignature(
        vendor="Trend Micro",
        install_markers=[r"Program Files\Trend Micro", r"ProgramData\Trend Micro"],
        quarantine_paths=[r"ProgramData\Trend Micro"],
    ),
    AVSignature(
        vendor="Sophos",
        install_markers=[r"Program Files\Sophos", r"ProgramData\Sophos"],
        quarantine_paths=[r"ProgramData\Sophos\Sophos Anti-Virus\INFECTED", r"ProgramData\Sophos\Sophos Anti-Virus\Logs"],
    ),
    AVSignature(
        vendor="McAfee / Trellix",
        install_markers=[r"Program Files\McAfee", r"Program Files\Trellix", r"ProgramData\McAfee"],
        quarantine_paths=[r"ProgramData\McAfee\Quarantine", r"ProgramData\McAfee\Endpoint Security\Logs"],
    ),
    AVSignature(
        vendor="Bitdefender",
        install_markers=[r"Program Files\Bitdefender", r"ProgramData\Bitdefender"],
        quarantine_paths=[r"ProgramData\Bitdefender\Endpoint Security\Quarantine", r"ProgramData\Bitdefender\Endpoint Security\Logs"],
    ),
]

# Files under <root>\Users to skip when walking per-user folders.
EXCLUDED_USER_DIRS = {"Default", "Default User", "Public", "All Users"}

# ---------------------------------------------------------------------------
# Post-collection "Export More Logs / Artifacts" presets.
# ---------------------------------------------------------------------------
# Common DFIR-relevant .evtx logs not always pulled in by a minimal profile.
# Checked against <target_root>\Windows\System32\winevt\Logs; anything not
# present is simply skipped (not an error).
DEEP_SEARCH_EVTX_PRESETS = [
    "Security.evtx",
    "System.evtx",
    "Application.evtx",
    "Microsoft-Windows-Sysmon%4Operational.evtx",
    "Microsoft-Windows-PowerShell%4Operational.evtx",
    "Windows PowerShell.evtx",
    "Microsoft-Windows-TaskScheduler%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
    "Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx",
    "Microsoft-Windows-SMBClient%4Security.evtx",
    "Microsoft-Windows-SMBClient%4Operational.evtx",
    "Microsoft-Windows-SMBServer%4Operational.evtx",
    "Microsoft-Windows-DNS-Client%4Operational.evtx",
    "Microsoft-Windows-WMI-Activity%4Operational.evtx",
    "Microsoft-Windows-Bits-Client%4Operational.evtx",
    "Microsoft-Windows-CodeIntegrity%4Operational.evtx",
    "Microsoft-Windows-AppLocker%4EXE and DLL.evtx",
    "Microsoft-Windows-AppLocker%4MSI and Script.evtx",
    "Microsoft-Windows-SmartScreen%4Debug.evtx",
    "Microsoft-Windows-Kernel-PnP%4Configuration.evtx",
    "Microsoft-Windows-Windows Defender%4Operational.evtx",
    "Microsoft-Windows-Windows Firewall With Advanced Security%4Firewall.evtx",
]

# "Quick-add" extra artifact sources an analyst can append on demand after
# an initial collection, independent of the active incident profile.
# (label, rel_path, kind, pattern, subfolder, category)
QUICK_ADD_PRESETS = [
    ("Prefetch folder (Windows\\Prefetch)", r"Windows\Prefetch", "glob", "*.pf", "04_Execution_Persistence", "Post-Collection Export"),
    ("setupapi.dev.log", r"Windows\inf\setupapi.dev.log", "file", None, "05_Hardware_USB_Files", "Post-Collection Export"),
    ("setupapi.setup.log", r"Windows\inf\setupapi.setup.log", "file", None, "05_Hardware_USB_Files", "Post-Collection Export"),
    ("drivers\\etc folder (hosts, lmhosts, networks, services)", r"Windows\System32\drivers\etc", "dir", None, "06_Network_Domain", "Post-Collection Export"),
    ("SOFTWARE hive", r"Windows\System32\config\SOFTWARE", "file", None, "03_Registry_Hives", "Post-Collection Export"),
    ("SYSTEM hive", r"Windows\System32\config\SYSTEM", "file", None, "03_Registry_Hives", "Post-Collection Export"),
    ("SAM hive", r"Windows\System32\config\SAM", "file", None, "03_Registry_Hives", "Post-Collection Export"),
    ("Amcache.hve", r"Windows\appcompat\Programs\Amcache.hve", "file", None, "04_Execution_Persistence", "Post-Collection Export"),
    ("WMI Repository", r"Windows\System32\wbem\Repository", "dir", None, "04_Execution_Persistence", "Post-Collection Export"),
    ("Scheduled Tasks (System32\\Tasks)", r"Windows\System32\Tasks", "dir", None, "04_Execution_Persistence", "Post-Collection Export"),
]
