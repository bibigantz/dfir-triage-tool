"""
Tkinter/ttk GUI for the DFIR dead-box / attached-disk triage tool.

Pure standard-library UI (tkinter + ttk) styled into a clean, light,
high-contrast theme - no third-party GUI toolkit required, so the tool
runs unmodified on a bare analyst workstation. Organized as a tabbed
notebook (Target & Case / Search & Filters / Categories & Sysinternals /
Run & Results / Deep Search) so the expanded per-incident filter panel
doesn't crowd a single screen.
"""

import os
import queue
import re
import subprocess
import threading
import tkinter as tk
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, ttk

from . import av_detection, collector, deep_search, disk_utils, evtx_search, filters, report, search_engine, sysinternals
from .hashing import sha256_file
from .constants import (
    ALL_PROFILES,
    ArtifactSpec,
    CUSTOM_HUNT_LABEL,
    DEEP_SEARCH_EVTX_PRESETS,
    DEFAULT_STAGING_EXTENSIONS,
    PROFILE_EXTRA_FIELDS,
    QUICK_ADD_PRESETS,
)

# ---------------------------------------------------------------------------
# Color palette - light mode, high contrast
# ---------------------------------------------------------------------------
BG = "#f3f5f8"
PANEL_BG = "#ffffff"
BORDER = "#d4dae1"
TEXT = "#15181d"
MUTED = "#54606e"
ACCENT = "#0d4f9e"
ACCENT_DARK = "#083a78"
ACCENT_TEXT = "#ffffff"
SUCCESS = "#166534"
ERROR = "#9f1c1c"
LOG_BG = "#101418"
LOG_FG = "#d8e6f2"

FONT_FAMILY = "Segoe UI"

ALL_PROFILE_NAMES = list(ALL_PROFILES.keys()) + [CUSTOM_HUNT_LABEL]

MAX_SIGCHECK_FILES = 10
MAX_STRINGS_FILES = 10
MAX_STRINGS_FILE_SIZE = 5 * 1024 * 1024
SIGCHECK_EXTENSIONS = (".exe", ".dll", ".sys", ".scr", ".ocx")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("DFIR Dead-Box / Attached-Disk Triage Tool")
        self.geometry("1180x840")
        self.minsize(1020, 720)
        self.configure(bg=BG)

        self._build_styles()

        self.volumes = []
        self.target_root = tk.StringVar()
        self.output_base = tk.StringVar()
        self.profile_name = tk.StringVar(value=ALL_PROFILE_NAMES[0])
        self.case_id = tk.StringVar()

        # Universal filter fields
        self.start_date = tk.StringVar()
        self.end_date = tk.StringVar()
        self.start_time = tk.StringVar()
        self.end_time = tk.StringVar()
        self.tz_offset = tk.StringVar(value=filters.TZ_OFFSET_CHOICES[0])
        self.buffer_value = tk.StringVar(value="0")
        self.buffer_unit = tk.StringVar(value="Minutes")
        self.suspect_name = tk.StringVar()
        self.pattern_mode = tk.StringVar(value=filters.PATTERN_MODES[0])

        # Domain / network cross-check fields
        self.expected_domain = tk.StringVar()
        self.rogue_domain = tk.StringVar()
        self.additional_domains = tk.StringVar()

        self.category_vars = {}
        self.profile_extra_vars = {}
        self.sysinternals_status = sysinternals.discover_tools()
        self.use_autoruns = tk.BooleanVar(value=self.sysinternals_status["autoruns"].available)
        self.use_sigcheck = tk.BooleanVar(value=self.sysinternals_status["sigcheck"].available)
        self.use_strings = tk.BooleanVar(value=self.sysinternals_status["strings"].available)

        # Tab 5 - Deep Search / post-collection export state
        self.deep_case_root = tk.StringVar()
        self.ds_evtx_preset_vars = {}
        self.ds_extra_evtx_paths = []
        self.ds_extra_evtx_label = tk.StringVar(value="No additional .evtx files selected.")
        self.ds_quickadd_vars = {}
        self.ds_custom_extra_path = tk.StringVar()
        self.ds_custom_extra_kind = tk.StringVar(value="file")

        self.ds_start_date = tk.StringVar()
        self.ds_end_date = tk.StringVar()
        self.ds_start_time = tk.StringVar()
        self.ds_end_time = tk.StringVar()
        self.ds_tz_offset = tk.StringVar(value=filters.TZ_OFFSET_CHOICES[0])
        self.ds_buffer_value = tk.StringVar(value="0")
        self.ds_buffer_unit = tk.StringVar(value="Minutes")
        self.ds_pattern_mode = tk.StringVar(value=filters.PATTERN_MODES[0])
        self.ds_case_sensitive = tk.BooleanVar(value=False)
        self.ds_search_target_disk_too = tk.BooleanVar(value=False)

        self.ds_unified_term = tk.StringVar()
        self.ds_prefetch_process_term = tk.StringVar()
        self.ds_prefetch_path_term = tk.StringVar()
        self.ds_evtx_process_term = tk.StringVar()
        self.ds_evtx_keyword_term = tk.StringVar()
        self.ds_evtx_event_ids = tk.StringVar()
        self.ds_other_term = tk.StringVar()

        self.ds_cancel_event = None
        self.ds_running = False
        self.export_running = False
        self.last_deep_search_run_dir = None

        self.progress_queue = queue.Queue()
        self.worker_thread = None
        self.last_case_root = None
        self.last_summary_path = None
        self.collection_running = False

        self._build_layout()
        self.refresh_volumes()
        self._on_profile_change()
        self.after(150, self._poll_queue)

    # ------------------------------------------------------------------
    # Styling
    # ------------------------------------------------------------------
    def _build_styles(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure(".", background=BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=PANEL_BG, relief="flat")
        style.configure("TLabel", background=BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.configure("Card.TLabel", background=PANEL_BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.configure("Header.TLabel", background=BG, foreground=ACCENT_DARK, font=(FONT_FAMILY, 20, "bold"))
        style.configure("SubHeader.TLabel", background=BG, foreground=MUTED, font=(FONT_FAMILY, 10))
        style.configure("SectionTitle.TLabel", background=PANEL_BG, foreground=ACCENT_DARK, font=(FONT_FAMILY, 12, "bold"))
        style.configure("Muted.TLabel", background=PANEL_BG, foreground=MUTED, font=(FONT_FAMILY, 9))
        style.configure("Status.TLabel", background=PANEL_BG, foreground=TEXT, font=(FONT_FAMILY, 10, "bold"))

        style.configure("Accent.TButton", background=ACCENT, foreground=ACCENT_TEXT, font=(FONT_FAMILY, 10, "bold"), padding=8, borderwidth=0)
        style.map("Accent.TButton", background=[("active", ACCENT_DARK), ("disabled", "#9db7d6")])

        style.configure("Secondary.TButton", background="#e7ecf2", foreground=TEXT, font=(FONT_FAMILY, 9), padding=6, borderwidth=0)
        style.map("Secondary.TButton", background=[("active", "#d7dee8"), ("disabled", "#eef1f4")])

        style.configure("TRadiobutton", background=PANEL_BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.configure("TCheckbutton", background=PANEL_BG, foreground=TEXT, font=(FONT_FAMILY, 10))
        style.configure("TEntry", fieldbackground="#ffffff", foreground=TEXT, bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER)
        style.configure("TCombobox", fieldbackground="#ffffff", foreground=TEXT)
        style.configure("Treeview", background="#ffffff", fieldbackground="#ffffff", foreground=TEXT, rowheight=24, font=(FONT_FAMILY, 9))
        style.configure("Treeview.Heading", background="#eaeff4", foreground=ACCENT_DARK, font=(FONT_FAMILY, 9, "bold"))
        style.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", "#ffffff")])

        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor="#e7ecf2", bordercolor="#e7ecf2", lightcolor=ACCENT, darkcolor=ACCENT)

        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background="#e3e9f0", foreground=TEXT, font=(FONT_FAMILY, 10, "bold"), padding=(14, 8))
        style.map("TNotebook.Tab", background=[("selected", PANEL_BG)], foreground=[("selected", ACCENT_DARK)])

    def _card(self, parent, **kw):
        return tk.Frame(parent, bg=PANEL_BG, highlightbackground=BORDER, highlightthickness=1, bd=0, **kw)

    # ------------------------------------------------------------------
    # Top-level layout
    # ------------------------------------------------------------------
    def _build_layout(self):
        header = ttk.Frame(self)
        header.pack(fill="x", padx=20, pady=(16, 8))
        ttk.Label(header, text="DFIR Dead-Box / Attached-Disk Triage", style="Header.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Read-only collection, offline deterministic filtering, and optional local Sysinternals integration.",
            style="SubHeader.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=20, pady=(0, 16))

        tab1 = ttk.Frame(self.notebook, style="TFrame")
        tab2 = ttk.Frame(self.notebook, style="TFrame")
        tab3 = ttk.Frame(self.notebook, style="TFrame")
        tab4 = ttk.Frame(self.notebook, style="TFrame")
        tab5 = ttk.Frame(self.notebook, style="TFrame")
        self.notebook.add(tab1, text="1. Target & Case")
        self.notebook.add(tab2, text="2. Search & Filters")
        self.notebook.add(tab3, text="3. Categories & Sysinternals")
        self.notebook.add(tab4, text="4. Run & Results")
        self.notebook.add(tab5, text="5. Deep Search (Post-Collection)")

        self._build_target_case_tab(tab1)
        self._build_search_filters_tab(tab2)
        self._build_categories_sysinternals_tab(tab3)
        self._build_run_tab(tab4)
        self._build_deep_search_tab(tab5)

    # ====================================================================
    # TAB 1 - Target & Case
    # ====================================================================
    def _build_target_case_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=1)

        self._build_disk_card(parent).grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=(10, 10))
        self._build_output_card(parent).grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=(10, 10))
        self._build_profile_card(parent).grid(row=1, column=0, columnspan=2, sticky="nsew", padx=0, pady=(0, 10))

    def _build_disk_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Target Disk / Drive", style="SectionTitle.TLabel").pack(anchor="w", **pad)

        cols = ("drive", "type", "label", "fs", "size", "free", "host")
        self.tree = ttk.Treeview(card, columns=cols, show="headings", height=6)
        headings = {"drive": "Drive", "type": "Type", "label": "Label", "fs": "FS", "size": "Size", "free": "Free", "host": "Host OS?"}
        widths = {"drive": 55, "type": 100, "label": 90, "fs": 55, "size": 70, "free": 70, "host": 65}
        for c in cols:
            self.tree.heading(c, text=headings[c])
            self.tree.column(c, width=widths[c], anchor="w")
        self.tree.pack(fill="x", padx=14)
        self.tree.bind("<<TreeviewSelect>>", self._on_volume_select)

        btn_row = ttk.Frame(card, style="Card.TFrame")
        btn_row.pack(fill="x", padx=14, pady=(8, 4))
        ttk.Button(btn_row, text="Refresh", style="Secondary.TButton", command=self.refresh_volumes).pack(side="left")
        ttk.Button(btn_row, text="Browse Custom Path / Mounted Image...", style="Secondary.TButton", command=self._browse_custom_target).pack(side="left", padx=(8, 0))

        ttk.Label(card, text="Selected target root:", style="Muted.TLabel").pack(anchor="w", padx=14, pady=(8, 0))
        entry_row = ttk.Frame(card, style="Card.TFrame")
        entry_row.pack(fill="x", padx=14, pady=(2, 6))
        ttk.Entry(entry_row, textvariable=self.target_root, state="readonly").pack(fill="x", side="left", expand=True)

        self.validation_label = ttk.Label(card, text="No target selected yet.", style="Muted.TLabel", wraplength=420)
        self.validation_label.pack(anchor="w", padx=14, pady=(0, 10))
        return card

    def _browse_custom_target(self):
        path = filedialog.askdirectory(title="Select target disk root / mounted image folder")
        if path:
            self.target_root.set(path)
            self._validate_target()

    def refresh_volumes(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.volumes = disk_utils.list_volumes()
        for v in self.volumes:
            self.tree.insert(
                "",
                "end",
                iid=v.path,
                values=(
                    v.path,
                    v.drive_type,
                    v.label,
                    v.filesystem,
                    disk_utils.format_bytes(v.total_bytes),
                    disk_utils.format_bytes(v.free_bytes),
                    "YES (host)" if v.is_host_os_drive else "",
                ),
            )

    def _on_volume_select(self, _event):
        sel = self.tree.selection()
        if not sel:
            return
        path = sel[0]
        vol = next((v for v in self.volumes if v.path == path), None)
        if vol and vol.is_host_os_drive:
            if not messagebox.askyesno(
                "Host OS Drive Selected",
                "This is the HOST operating system drive the tool itself is running from, "
                "not an attached target disk. Collecting from it is unusual for dead-box triage.\n\n"
                "Continue anyway?",
            ):
                return
        self.target_root.set(path)
        self._validate_target()

    def _validate_target(self):
        path = self.target_root.get()
        if not path:
            return
        valid, found = disk_utils.looks_like_windows_root(path)
        missing = [m for m in disk_utils.WINDOWS_MARKERS if m not in found]
        if valid:
            self.validation_label.configure(
                text=f"Looks like a Windows volume. Found: {', '.join(found)}."
                + (f" Missing: {', '.join(missing)}." if missing else ""),
                foreground=SUCCESS,
            )
        else:
            self.validation_label.configure(
                text=f"Could not confirm a Windows directory structure here. Found: {', '.join(found) or 'none'}. "
                "You may still proceed if this is a partial/custom collection target.",
                foreground=ERROR,
            )

    def _build_output_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Output Case Folder", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        ttk.Label(
            card,
            text="A new case subfolder (named from the Case ID + timestamp) will be created here. "
            "Nothing is ever written to the target disk.",
            style="Muted.TLabel",
            wraplength=420,
        ).pack(anchor="w", padx=14)

        row = ttk.Frame(card, style="Card.TFrame")
        row.pack(fill="x", padx=14, pady=(8, 6))
        ttk.Entry(row, textvariable=self.output_base).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse...", style="Secondary.TButton", command=self._browse_output).pack(side="left", padx=(8, 0))

        ttk.Label(card, text="Case ID (used in folder name and report):", style="Muted.TLabel").pack(anchor="w", padx=14, pady=(8, 0))
        ttk.Entry(card, textvariable=self.case_id).pack(fill="x", padx=14, pady=(2, 8))

        ttk.Label(card, text="Investigation Notes:", style="Muted.TLabel").pack(anchor="w", padx=14)
        self.notes_text = tk.Text(card, height=5, bg="#ffffff", fg=TEXT, relief="flat", highlightbackground=BORDER, highlightthickness=1, font=(FONT_FAMILY, 9))
        self.notes_text.pack(fill="both", expand=True, padx=14, pady=(2, 14))
        return card

    def _browse_output(self):
        path = filedialog.askdirectory(title="Select output case folder (base)")
        if path:
            self.output_base.set(path)

    def _build_profile_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Incident Type (Collection Profile)", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        row = ttk.Frame(card, style="Card.TFrame")
        row.pack(fill="x", padx=14, pady=(0, 14))
        for i, name in enumerate(ALL_PROFILE_NAMES):
            col = i % 4
            ttk.Radiobutton(row, text=name, value=name, variable=self.profile_name, command=self._on_profile_change).grid(
                row=i // 4, column=col, sticky="w", padx=(0, 18), pady=3
            )
        return card

    def _on_profile_change(self):
        self._populate_categories()
        self._populate_profile_extra_fields()

    # ====================================================================
    # TAB 2 - Search & Filters
    # ====================================================================
    def _build_search_filters_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=1)
        self._build_universal_filters_card(parent).grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=(10, 10))

        right = ttk.Frame(parent, style="TFrame")
        right.grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=(10, 10))
        right.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)
        self._build_domain_card(right).grid(row=0, column=0, sticky="new", pady=(0, 10))
        self._build_profile_extra_card(right).grid(row=1, column=0, sticky="nsew")

    def _build_universal_filters_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Universal Filters (every profile)", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        ttk.Label(
            card,
            text="100% offline, deterministic matching - exact/substring, wildcard (* ?), or regex. No AI/ML, no network calls.",
            style="Muted.TLabel",
            wraplength=440,
        ).pack(anchor="w", padx=14, pady=(0, 8))

        ttk.Label(card, text="Time Window & Temporal Filtering:", style="Status.TLabel").pack(anchor="w", padx=14, pady=(4, 2))
        date_row = ttk.Frame(card, style="Card.TFrame")
        date_row.pack(fill="x", padx=14, pady=2)
        ttk.Label(date_row, text="Start Date (YYYY-MM-DD):", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(date_row, textvariable=self.start_date, width=14).grid(row=0, column=1, padx=(4, 16))
        ttk.Label(date_row, text="Start Time (HH:MM):", style="Muted.TLabel").grid(row=0, column=2, sticky="w")
        ttk.Entry(date_row, textvariable=self.start_time, width=8).grid(row=0, column=3, padx=(4, 0))

        date_row2 = ttk.Frame(card, style="Card.TFrame")
        date_row2.pack(fill="x", padx=14, pady=2)
        ttk.Label(date_row2, text="End Date (YYYY-MM-DD):", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(date_row2, textvariable=self.end_date, width=14).grid(row=0, column=1, padx=(4, 16))
        ttk.Label(date_row2, text="End Time (HH:MM):", style="Muted.TLabel").grid(row=0, column=2, sticky="w")
        ttk.Entry(date_row2, textvariable=self.end_time, width=8).grid(row=0, column=3, padx=(4, 0))

        tz_row = ttk.Frame(card, style="Card.TFrame")
        tz_row.pack(fill="x", padx=14, pady=2)
        ttk.Label(tz_row, text="Target TZ Offset:", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Combobox(tz_row, textvariable=self.tz_offset, values=filters.TZ_OFFSET_CHOICES, width=12, state="readonly").grid(row=0, column=1, padx=(4, 16))
        ttk.Label(tz_row, text="Buffer +/-:", style="Muted.TLabel").grid(row=0, column=2, sticky="w")
        ttk.Entry(tz_row, textvariable=self.buffer_value, width=6).grid(row=0, column=3, padx=(4, 4))
        ttk.Combobox(tz_row, textvariable=self.buffer_unit, values=["Minutes", "Hours"], width=8, state="readonly").grid(row=0, column=4)

        ttk.Label(card, text="Threat / Suspect / Related Entities:", style="Status.TLabel").pack(anchor="w", padx=14, pady=(12, 2))
        ttk.Label(card, text="Suspect / Threat Name (malware family, binary, process, service name):", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.suspect_name).pack(fill="x", padx=14, pady=(2, 8))

        ttk.Label(card, text="Related IOCs (file names, hashes, IPs, domains, mutexes, reg keys, task names, CLSIDs, usernames - comma or newline separated):", style="Muted.TLabel", wraplength=440).pack(anchor="w", padx=14)
        self.iocs_text = tk.Text(card, height=4, bg="#ffffff", fg=TEXT, relief="flat", highlightbackground=BORDER, highlightthickness=1, font=(FONT_FAMILY, 9))
        self.iocs_text.pack(fill="x", padx=14, pady=(2, 8))

        ttk.Label(card, text="Target Paths / Folders (comma or newline separated):", style="Muted.TLabel").pack(anchor="w", padx=14)
        self.target_paths_text = tk.Text(card, height=3, bg="#ffffff", fg=TEXT, relief="flat", highlightbackground=BORDER, highlightthickness=1, font=(FONT_FAMILY, 9))
        self.target_paths_text.pack(fill="x", padx=14, pady=(2, 8))

        mode_row = ttk.Frame(card, style="Card.TFrame")
        mode_row.pack(fill="x", padx=14, pady=(2, 14))
        ttk.Label(mode_row, text="Pattern Matching Mode:", style="Muted.TLabel").pack(side="left")
        ttk.Combobox(mode_row, textvariable=self.pattern_mode, values=filters.PATTERN_MODES, width=20, state="readonly").pack(side="left", padx=(6, 0))
        return card

    def _build_domain_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Network & Domain Cross-Check (optional, any profile)", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        ttk.Label(card, text="Expected / Legitimate Domain:", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.expected_domain).pack(fill="x", padx=14, pady=(2, 6))
        ttk.Label(card, text="Accidental / Rogue / Suspected Domain:", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.rogue_domain).pack(fill="x", padx=14, pady=(2, 6))
        ttk.Label(card, text="Additional IP/subnet/DNS/SMB/UNC to check (comma-separated):", style="Muted.TLabel", wraplength=420).pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.additional_domains).pack(fill="x", padx=14, pady=(2, 6))
        ttk.Label(
            card,
            text="If Expected/Rogue are both filled in, files referencing BOTH are flagged as a cross-correlation alert.",
            style="Muted.TLabel",
            wraplength=420,
        ).pack(anchor="w", padx=14, pady=(0, 14))
        return card

    def _build_profile_extra_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Profile-Specific Inputs", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        self.profile_extra_frame = ttk.Frame(card, style="Card.TFrame")
        self.profile_extra_frame.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self.profile_extra_placeholder = ttk.Label(self.profile_extra_frame, text="(no extra fields for this profile)", style="Muted.TLabel")
        return card

    def _populate_profile_extra_fields(self):
        for child in self.profile_extra_frame.winfo_children():
            child.destroy()
        self.profile_extra_vars = {}

        fields = PROFILE_EXTRA_FIELDS.get(self.profile_name.get(), [])
        if not fields:
            ttk.Label(self.profile_extra_frame, text="(no extra fields for this profile - universal filters apply)", style="Muted.TLabel", wraplength=420).pack(anchor="w")
            return

        for key, label, default, help_text in fields:
            var = tk.StringVar(value=default)
            self.profile_extra_vars[key] = var
            ttk.Label(self.profile_extra_frame, text=label + ":", style="Muted.TLabel", wraplength=420).pack(anchor="w", pady=(6, 0))
            ttk.Entry(self.profile_extra_frame, textvariable=var).pack(fill="x", pady=(2, 0))
            if help_text:
                ttk.Label(self.profile_extra_frame, text=help_text, style="Muted.TLabel", wraplength=420).pack(anchor="w")

    # ====================================================================
    # TAB 3 - Categories & Sysinternals
    # ====================================================================
    def _build_categories_sysinternals_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=1)
        self._build_categories_card(parent).grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=(10, 10))
        self._build_sysinternals_card(parent).grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=(10, 10))

    def _build_categories_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Artifact Categories to Collect", style="SectionTitle.TLabel").pack(anchor="w", **pad)

        canvas = tk.Canvas(card, bg=PANEL_BG, highlightthickness=0)
        scrollbar = ttk.Scrollbar(card, orient="vertical", command=canvas.yview)
        self.categories_frame = ttk.Frame(canvas, style="Card.TFrame")
        self.categories_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=self.categories_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True, padx=(14, 0), pady=(0, 14))
        scrollbar.pack(side="right", fill="y", pady=(0, 14))
        return card

    def _populate_categories(self):
        for child in self.categories_frame.winfo_children():
            child.destroy()
        self.category_vars = {}

        profile = self.profile_name.get()
        if profile == CUSTOM_HUNT_LABEL:
            merged = {}
            for p in ALL_PROFILES.values():
                merged.update(p)
            default_on = False
        else:
            merged = ALL_PROFILES[profile]
            default_on = True

        self._active_category_specs = merged
        for cat_name, specs in merged.items():
            var = tk.BooleanVar(value=default_on)
            self.category_vars[cat_name] = var
            ttk.Checkbutton(self.categories_frame, text=f"{cat_name}  ({len(specs)} item types)", variable=var).pack(anchor="w", pady=1)

    def _build_sysinternals_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Bundled Sysinternals Suite (local, offline only)", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        ttk.Label(
            card,
            text=f"Resolved folder: {sysinternals.SYSINTERNALS_DIR}",
            style="Muted.TLabel",
            wraplength=420,
        ).pack(anchor="w", padx=14, pady=(0, 8))

        for name, status in self.sysinternals_status.items():
            row = ttk.Frame(card, style="Card.TFrame")
            row.pack(fill="x", padx=14, pady=2)
            state_text = f"FOUND: {os.path.basename(status.primary)}" if status.available else "NOT FOUND"
            color = SUCCESS if status.available else ERROR
            ttk.Label(row, text=f"{name}:", style="Status.TLabel", width=12).pack(side="left")
            lbl = tk.Label(row, text=state_text, bg=PANEL_BG, fg=color, font=(FONT_FAMILY, 9, "bold"))
            lbl.pack(side="left")

        ttk.Label(card, text="", style="Card.TLabel").pack(pady=4)

        self.autoruns_check = ttk.Checkbutton(
            card,
            text="Run autorunsc (offline -z mode) against target disk for persistence enumeration",
            variable=self.use_autoruns,
            state="normal" if self.sysinternals_status["autoruns"].available else "disabled",
        )
        self.autoruns_check.pack(anchor="w", padx=14, pady=3)

        self.sigcheck_check = ttk.Checkbutton(
            card,
            text=f"Run sigcheck on up to {MAX_SIGCHECK_FILES} matched executable/DLL/driver files",
            variable=self.use_sigcheck,
            state="normal" if self.sysinternals_status["sigcheck"].available else "disabled",
        )
        self.sigcheck_check.pack(anchor="w", padx=14, pady=3)

        self.strings_check = ttk.Checkbutton(
            card,
            text=f"Extract strings from up to {MAX_STRINGS_FILES} matched files (<= 5 MB each)",
            variable=self.use_strings,
            state="normal" if self.sysinternals_status["strings"].available else "disabled",
        )
        self.strings_check.pack(anchor="w", padx=14, pady=3)

        ttk.Label(
            card,
            text="Sigcheck/Strings only run against files already flagged in Matched_Findings (Search & Filters tab) "
            "- they never execute a suspicious binary, only inspect it.",
            style="Muted.TLabel",
            wraplength=420,
        ).pack(anchor="w", padx=14, pady=(8, 14))
        return card

    # ====================================================================
    # TAB 4 - Run & Results
    # ====================================================================
    def _build_run_tab(self, parent):
        card = self._card(parent)
        card.pack(fill="both", expand=True, padx=0, pady=10)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Run Collection", style="SectionTitle.TLabel").pack(anchor="w", **pad)

        self.start_button = ttk.Button(card, text="Start Collection", style="Accent.TButton", command=self._start_collection)
        self.start_button.pack(fill="x", padx=14, pady=(0, 8))

        self.progress = ttk.Progressbar(card, mode="indeterminate")
        self.progress.pack(fill="x", padx=14, pady=(0, 8))

        self.status_label = ttk.Label(card, text="Idle.", style="Status.TLabel")
        self.status_label.pack(anchor="w", padx=14)

        self.matched_label = ttk.Label(card, text="", style="Muted.TLabel")
        self.matched_label.pack(anchor="w", padx=14)

        self.log_text = tk.Text(card, height=18, bg=LOG_BG, fg=LOG_FG, relief="flat", font=("Consolas", 9), state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=14, pady=(6, 8))

        btn_row = ttk.Frame(card, style="Card.TFrame")
        btn_row.pack(fill="x", padx=14, pady=(0, 14))
        self.open_summary_btn = ttk.Button(btn_row, text="Open Summary in Notepad", style="Secondary.TButton", command=self._open_summary, state="disabled")
        self.open_summary_btn.pack(side="left")
        self.open_folder_btn = ttk.Button(btn_row, text="Open Output Folder", style="Secondary.TButton", command=self._open_output_folder, state="disabled")
        self.open_folder_btn.pack(side="left", padx=(8, 0))

    # ------------------------------------------------------------------
    # Collection run
    # ------------------------------------------------------------------
    def _log(self, msg: str):
        self.log_text.configure(state="normal")
        self.log_text.insert("end", msg + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _validate_inputs(self):
        if not self.target_root.get():
            messagebox.showerror("Missing Target", "Select a target disk/drive or browse to a custom mount path first.")
            return False
        if not os.path.isdir(self.target_root.get()):
            messagebox.showerror("Invalid Target", "The selected target path no longer exists or is not accessible.")
            return False
        if not self.output_base.get():
            messagebox.showerror("Missing Output Folder", "Select an output case folder first.")
            return False
        if not any(v.get() for v in self.category_vars.values()):
            messagebox.showerror("Nothing Selected", "Select at least one artifact category to collect.")
            return False
        return True

    def _gather_filter_raw(self) -> dict:
        return {
            "pattern_mode": self.pattern_mode.get(),
            "start_date": self.start_date.get(),
            "end_date": self.end_date.get(),
            "start_time": self.start_time.get(),
            "end_time": self.end_time.get(),
            "tz_offset": self.tz_offset.get().split(" ")[0],
            "buffer_value": self.buffer_value.get(),
            "buffer_unit": self.buffer_unit.get(),
            "suspect_name": self.suspect_name.get(),
            "iocs_text": self.iocs_text.get("1.0", "end"),
            "target_paths_text": self.target_paths_text.get("1.0", "end"),
            "domain_expected": self.expected_domain.get(),
            "domain_rogue": self.rogue_domain.get(),
            "domain_additional": self.additional_domains.get(),
            "extra_fields": {k: v.get() for k, v in self.profile_extra_vars.items()},
        }

    def _start_collection(self):
        if self.collection_running:
            return
        if not self._validate_inputs():
            return

        criteria, filter_errors = filters.build_criteria(self._gather_filter_raw())
        if filter_errors:
            if not messagebox.askyesno(
                "Filter Input Warnings",
                "The following filter inputs had issues:\n\n" + "\n".join(f"- {e}" for e in filter_errors) + "\n\nContinue anyway?",
            ):
                return

        case_id_raw = self.case_id.get().strip() or "UNSPECIFIED"
        safe_case_id = re.sub(r"[^A-Za-z0-9_-]+", "_", case_id_raw)[:60]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        case_root = os.path.join(self.output_base.get(), f"Case_{safe_case_id}_{timestamp}")

        selected_categories = {name: specs for name, specs in self._active_category_specs.items() if self.category_vars[name].get()}

        self.collection_running = True
        self.start_button.configure(state="disabled")
        self.open_summary_btn.configure(state="disabled")
        self.open_folder_btn.configure(state="disabled")
        self.progress.start(12)
        self.status_label.configure(text="Running collection...", foreground=TEXT)
        self.matched_label.configure(text="")
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

        args = (
            self.target_root.get(),
            case_root,
            selected_categories,
            self.profile_name.get(),
            self.case_id.get().strip(),
            self.notes_text.get("1.0", "end").strip(),
            criteria,
            self.use_autoruns.get(),
            self.use_sigcheck.get(),
            self.use_strings.get(),
        )
        self.worker_thread = threading.Thread(target=self._worker, args=args, daemon=True)
        self.worker_thread.start()

    def _worker(self, target_root, case_root, selected_categories, profile_name, case_id, notes, criteria, use_autoruns, use_sigcheck, use_strings):
        def progress_cb(msg):
            self.progress_queue.put(("log", msg))

        try:
            os.makedirs(case_root, exist_ok=True)
            started_at = datetime.now(timezone.utc)

            progress_cb(f"Target: {target_root}")
            progress_cb(f"Case folder: {case_root}")
            progress_cb("Detecting installed AV/EDR products...")
            detected_av = av_detection.detect_av_products(target_root)
            for prod in detected_av:
                progress_cb(f"  Detected: {prod.vendor}")

            result = collector.run_collection(target_root, case_root, selected_categories, progress_cb)

            for prod in detected_av:
                if prod.existing_quarantine_paths:
                    rows = collector.copy_quarantine_paths(target_root, case_root, prod.vendor, prod.existing_quarantine_paths, progress_cb)
                    result.rows.extend(rows)

            sysinternals_log = []

            if use_autoruns and self.sysinternals_status["autoruns"].available:
                self._run_autoruns_step(target_root, case_root, progress_cb, sysinternals_log, criteria, result)
            elif use_autoruns:
                sysinternals_log.append("autorunsc requested but not found in Sysinternals folder - skipped.")
            else:
                sysinternals_log.append("autorunsc not requested - raw registry hives (if selected) are still collected under 03_Registry_Hives for offline parsing.")

            progress_cb("\nApplying offline search & filter criteria...")
            match_result = search_engine.evaluate(result.rows, criteria, progress_cb)
            progress_cb(f"  Scanned {match_result.scanned_count} file(s); {len(match_result.matched)} matched.")

            if match_result.matched:
                progress_cb("  Exporting matched findings...")
                matched_rows = search_engine.export_matched_findings(match_result.matched, case_root, progress_cb)
                result.rows.extend(matched_rows)

                if use_sigcheck and self.sysinternals_status["sigcheck"].available:
                    self._run_sigcheck_step(match_result, case_root, progress_cb, sysinternals_log, result)
                elif use_sigcheck:
                    sysinternals_log.append("sigcheck requested but not found in Sysinternals folder - skipped.")

                if use_strings and self.sysinternals_status["strings"].available:
                    self._run_strings_step(match_result, case_root, progress_cb, sysinternals_log, result)
                elif use_strings:
                    sysinternals_log.append("strings requested but not found in Sysinternals folder - skipped.")

            finished_at = datetime.now(timezone.utc)

            progress_cb("\nWriting manifest and summary report...")
            report.write_manifest(result, case_root)
            summary_text = report.build_summary_report(
                case_id=case_id,
                notes=notes,
                target_root=target_root,
                case_root=case_root,
                profile_name=profile_name,
                started_at=started_at,
                finished_at=finished_at,
                detected_av=detected_av,
                result=result,
                criteria=criteria,
                match_result=match_result,
                sysinternals_status=self.sysinternals_status,
                sysinternals_log=sysinternals_log,
            )
            summary_path = report.write_summary_report(summary_text, case_root)

            progress_cb(f"\nDone. {result.ok_count} file(s) collected, {result.error_count} error(s), {len(match_result.matched)} matched.")
            self.progress_queue.put(("done", (case_root, summary_path, len(match_result.matched))))
        except Exception as exc:
            self.progress_queue.put(("error", str(exc)))

    # -- Sysinternals steps (run inside worker thread) --------------------
    def _run_autoruns_step(self, target_root, case_root, progress_cb, sysinternals_log, criteria, result):
        user_profiles = collector.discover_user_profiles(target_root)
        windows_dir = os.path.join(target_root, "Windows")
        sysi_dir = os.path.join(case_root, "08_Sysinternals")
        os.makedirs(sysi_dir, exist_ok=True)

        if not user_profiles:
            sysinternals_log.append("autorunsc: no user profile directory found on target disk - offline -z mode needs one; skipped. Raw hives already collected.")
            return None

        max_users = 5
        if len(user_profiles) > max_users:
            sysinternals_log.append(f"autorunsc: {len(user_profiles)} user profiles found, only running against the first {max_users} to bound runtime.")

        for user_dir in user_profiles[:max_users]:
            username = os.path.basename(user_dir.rstrip("\\/"))
            out_csv = os.path.join(sysi_dir, f"autorunsc_{username}.csv")
            progress_cb(f"  autorunsc: analyzing offline hives for user '{username}'...")
            ok, err = sysinternals.run_autorunsc(self.sysinternals_status["autoruns"], windows_dir, user_dir, out_csv, progress_cb=progress_cb)
            ts = datetime.now(timezone.utc).isoformat()
            if ok and os.path.isfile(out_csv):
                try:
                    size = os.path.getsize(out_csv)
                    digest = sha256_file(out_csv)
                    result.rows.append(collector.ManifestRow("Sysinternals", f"autorunsc ({username})", f"<offline -z against {windows_dir}>", out_csv, size, digest, "OK", "", ts))
                    sysinternals_log.append(f"autorunsc: completed for user '{username}' -> {os.path.relpath(out_csv, case_root)}")
                    if not criteria.is_empty():
                        try:
                            with open(out_csv, "r", encoding="utf-8", errors="ignore") as f:
                                lines = f.readlines()
                            hits = search_engine.scan_text_lines(lines, criteria)
                            if hits:
                                sysinternals_log.append(f"autorunsc: {len(hits)} CSV row(s) matched filter criteria for user '{username}' (see {os.path.basename(out_csv)}).")
                        except OSError:
                            pass
                except OSError as exc:
                    sysinternals_log.append(f"autorunsc: ran for '{username}' but could not hash output - {exc}")
            else:
                sysinternals_log.append(f"autorunsc: FAILED for user '{username}' caveat: {err}. Falling back to raw hive collection only.")
        return None

    def _run_sigcheck_step(self, match_result, case_root, progress_cb, sysinternals_log, result):
        candidates = [mr for mr in match_result.matched if mr.row.destination_path.lower().endswith(SIGCHECK_EXTENSIONS)][:MAX_SIGCHECK_FILES]
        if not candidates:
            sysinternals_log.append("sigcheck: no matched executable/DLL/driver files to check.")
            return
        out_dir = os.path.join(case_root, "08_Sysinternals", "Sigcheck")
        os.makedirs(out_dir, exist_ok=True)
        processed = 0
        for mr in candidates:
            fpath = mr.row.destination_path
            progress_cb(f"  sigcheck: {fpath}")
            output, err = sysinternals.run_sigcheck(self.sysinternals_status["sigcheck"], fpath, progress_cb=progress_cb)
            if output is None:
                sysinternals_log.append(f"sigcheck: failed on {fpath} ({err}).")
                continue
            out_path = os.path.join(out_dir, os.path.basename(fpath) + ".sigcheck.txt")
            try:
                with open(out_path, "w", encoding="utf-8", errors="replace") as f:
                    f.write(output)
                processed += 1
            except OSError as exc:
                sysinternals_log.append(f"sigcheck: ran on {fpath} but could not save output ({exc}).")
        sysinternals_log.append(f"sigcheck: processed {processed} of {len(candidates)} matched binary file(s); results in 08_Sysinternals/Sigcheck/.")

    def _run_strings_step(self, match_result, case_root, progress_cb, sysinternals_log, result):
        candidates = []
        for mr in match_result.matched:
            fpath = mr.row.destination_path
            try:
                if os.path.getsize(fpath) <= MAX_STRINGS_FILE_SIZE:
                    candidates.append(mr)
            except OSError:
                continue
            if len(candidates) >= MAX_STRINGS_FILES:
                break
        if not candidates:
            sysinternals_log.append("strings: no matched files under the size limit to extract strings from.")
            return
        out_dir = os.path.join(case_root, "08_Sysinternals", "Strings")
        os.makedirs(out_dir, exist_ok=True)
        processed = 0
        for mr in candidates:
            fpath = mr.row.destination_path
            progress_cb(f"  strings: {fpath}")
            output, err = sysinternals.run_strings(self.sysinternals_status["strings"], fpath, progress_cb=progress_cb)
            if output is None:
                sysinternals_log.append(f"strings: failed on {fpath} ({err}).")
                continue
            out_path = os.path.join(out_dir, os.path.basename(fpath) + ".strings.txt")
            try:
                with open(out_path, "w", encoding="utf-8", errors="replace") as f:
                    f.write(output)
                processed += 1
            except OSError as exc:
                sysinternals_log.append(f"strings: ran on {fpath} but could not save output ({exc}).")
        sysinternals_log.append(f"strings: processed {processed} of {len(candidates)} matched file(s); results in 08_Sysinternals/Strings/.")

    def _poll_queue(self):
        try:
            while True:
                kind, payload = self.progress_queue.get_nowait()
                if kind == "log":
                    self._log(payload)
                elif kind == "done":
                    case_root, summary_path, matched_count = payload
                    self.last_case_root = case_root
                    self.last_summary_path = summary_path
                    self.matched_label.configure(text=f"{matched_count} file(s) matched the offline filter criteria and were exported to Matched_Findings/.")
                    self._finish_collection(success=True)
                elif kind == "error":
                    self._log(f"FATAL ERROR: {payload}")
                    self._finish_collection(success=False)
                elif kind == "ds_log":
                    self._ds_log(payload)
                elif kind == "ds_hitcount":
                    self.ds_hitcount_label.configure(text=f"{payload} hit(s) so far")
                elif kind == "ds_done":
                    case_root, run_dir, total_hits = payload
                    self.last_case_root = case_root
                    self.last_summary_path = os.path.join(case_root, "07_Reports", "Investigation_Summary.txt")
                    self.last_deep_search_run_dir = run_dir
                    self.ds_hitcount_label.configure(text=f"{total_hits} total hit(s)")
                    self._finish_deep_search(success=True)
                elif kind == "ds_error":
                    self._ds_log(f"FATAL ERROR: {payload}")
                    self._finish_deep_search(success=False)
                elif kind == "export_done":
                    case_root, row_count = payload
                    self.last_case_root = case_root
                    self.last_summary_path = os.path.join(case_root, "07_Reports", "Investigation_Summary.txt")
                    self._finish_export_more(success=True, row_count=row_count)
                elif kind == "export_error":
                    self._ds_log(f"FATAL ERROR: {payload}")
                    self._finish_export_more(success=False, row_count=0)
        except queue.Empty:
            pass
        self.after(150, self._poll_queue)

    def _finish_deep_search(self, success: bool):
        self.ds_running = False
        self.ds_start_button.configure(state="normal")
        self.ds_cancel_button.configure(state="disabled")
        if success:
            self.ds_status_label.configure(text="Deep search complete.", foreground=SUCCESS)
            self.ds_open_results_btn.configure(state="normal")
            self.ds_open_summary_btn2.configure(state="normal")
        else:
            self.ds_status_label.configure(text="Deep search failed - see log.", foreground=ERROR)

    def _finish_export_more(self, success: bool, row_count: int):
        self.export_running = False
        self.export_button.configure(state="normal")
        if success:
            self.ds_status_label.configure(text=f"Export complete ({row_count} item(s)).", foreground=SUCCESS)
            self.ds_open_summary_btn2.configure(state="normal")
        else:
            self.ds_status_label.configure(text="Export failed - see log.", foreground=ERROR)

    def _finish_collection(self, success: bool):
        self.collection_running = False
        self.progress.stop()
        self.start_button.configure(state="normal")
        if success:
            self.status_label.configure(text="Collection complete.", foreground=SUCCESS)
            self.open_summary_btn.configure(state="normal")
            self.open_folder_btn.configure(state="normal")
        else:
            self.status_label.configure(text="Collection failed - see log.", foreground=ERROR)

    # ------------------------------------------------------------------
    # Post-run actions
    # ------------------------------------------------------------------
    def _open_summary(self):
        if self.last_summary_path and os.path.isfile(self.last_summary_path):
            subprocess.Popen(["notepad.exe", self.last_summary_path])
        else:
            messagebox.showerror("Not Found", "Summary report not found.")

    def _open_output_folder(self):
        if self.last_case_root and os.path.isdir(self.last_case_root):
            os.startfile(self.last_case_root)
        else:
            messagebox.showerror("Not Found", "Output case folder not found.")

    # ====================================================================
    # TAB 5 - Deep Search (Post-Collection)
    # ====================================================================
    def _build_deep_search_tab(self, parent):
        parent.columnconfigure(0, weight=1)
        parent.columnconfigure(1, weight=1)
        parent.rowconfigure(0, weight=0)
        parent.rowconfigure(1, weight=1)

        self._build_export_more_card(parent).grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=(10, 10))
        self._build_deep_search_filters_card(parent).grid(row=0, column=1, sticky="nsew", padx=(10, 0), pady=(10, 10))
        self._build_deep_search_run_card(parent).grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(0, 10))

    # -- Export More Logs / Artifacts card --------------------------------
    def _build_export_more_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Export More Logs / Artifacts", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        ttk.Label(
            card,
            text="Expand an existing case without disturbing what was already collected. Uses the Target Disk from "
            "tab 1 and the case folder below (defaults to the last completed run).",
            style="Muted.TLabel",
            wraplength=420,
        ).pack(anchor="w", padx=14, pady=(0, 8))

        row = ttk.Frame(card, style="Card.TFrame")
        row.pack(fill="x", padx=14, pady=(0, 8))
        ttk.Entry(row, textvariable=self.deep_case_root).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse...", style="Secondary.TButton", command=self._browse_deep_case_root).pack(side="left", padx=(6, 0))
        ttk.Button(row, text="Use Last Case", style="Secondary.TButton", command=self._use_last_case_root).pack(side="left", padx=(6, 0))

        ttk.Label(card, text="Additional Event Viewer (.evtx) presets:", style="Status.TLabel").pack(anchor="w", padx=14, pady=(8, 2))
        canvas = tk.Canvas(card, bg=PANEL_BG, highlightthickness=0, height=140)
        scrollbar = ttk.Scrollbar(card, orient="vertical", command=canvas.yview)
        evtx_frame = ttk.Frame(canvas, style="Card.TFrame")
        evtx_frame.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=evtx_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="x", expand=True, padx=(14, 0))
        scrollbar.pack(side="right", fill="y")
        for name in DEEP_SEARCH_EVTX_PRESETS:
            var = tk.BooleanVar(value=False)
            self.ds_evtx_preset_vars[name] = var
            ttk.Checkbutton(evtx_frame, text=name, variable=var).pack(anchor="w")

        btn_row = ttk.Frame(card, style="Card.TFrame")
        btn_row.pack(fill="x", padx=14, pady=(6, 4))
        ttk.Button(btn_row, text="Select All", style="Secondary.TButton", command=lambda: [v.set(True) for v in self.ds_evtx_preset_vars.values()]).pack(side="left")
        ttk.Button(btn_row, text="Clear", style="Secondary.TButton", command=lambda: [v.set(False) for v in self.ds_evtx_preset_vars.values()]).pack(side="left", padx=(6, 0))
        ttk.Button(btn_row, text="Browse Additional .evtx...", style="Secondary.TButton", command=self._browse_extra_evtx).pack(side="left", padx=(6, 0))

        ttk.Label(card, textvariable=self.ds_extra_evtx_label, style="Muted.TLabel", wraplength=420).pack(anchor="w", padx=14, pady=(0, 8))

        ttk.Label(card, text="Quick-add artifacts:", style="Status.TLabel").pack(anchor="w", padx=14, pady=(4, 2))
        for label, rel_path, kind, pattern, subfolder, category in QUICK_ADD_PRESETS:
            var = tk.BooleanVar(value=False)
            self.ds_quickadd_vars[label] = var
            ttk.Checkbutton(card, text=label, variable=var).pack(anchor="w", padx=14, pady=1)

        ttk.Label(card, text="Custom extra path (relative to target disk root, or an absolute path):", style="Muted.TLabel", wraplength=420).pack(anchor="w", padx=14, pady=(8, 2))
        custom_row = ttk.Frame(card, style="Card.TFrame")
        custom_row.pack(fill="x", padx=14, pady=(0, 8))
        ttk.Entry(custom_row, textvariable=self.ds_custom_extra_path).pack(side="left", fill="x", expand=True)
        ttk.Combobox(custom_row, textvariable=self.ds_custom_extra_kind, values=["file", "dir"], width=6, state="readonly").pack(side="left", padx=(6, 0))

        self.export_button = ttk.Button(card, text="Export Selected Logs / Artifacts", style="Accent.TButton", command=self._start_export_more)
        self.export_button.pack(fill="x", padx=14, pady=(4, 14))
        return card

    def _browse_deep_case_root(self):
        path = filedialog.askdirectory(title="Select an existing case folder")
        if path:
            self.deep_case_root.set(path)

    def _use_last_case_root(self):
        if self.last_case_root:
            self.deep_case_root.set(self.last_case_root)
        else:
            messagebox.showinfo("No Prior Case", "No completed collection in this session yet - browse to an existing case folder instead.")

    def _browse_extra_evtx(self):
        paths = filedialog.askopenfilenames(title="Select additional .evtx file(s)", filetypes=[("Event Log files", "*.evtx")])
        if paths:
            self.ds_extra_evtx_paths = list(paths)
            self.ds_extra_evtx_label.set(f"{len(paths)} additional .evtx file(s) selected.")

    def _resolve_deep_case_root(self) -> str:
        return self.deep_case_root.get().strip() or (self.last_case_root or "")

    def _start_export_more(self):
        if self.export_running:
            return
        target_root = self.target_root.get()
        if not target_root or not os.path.isdir(target_root):
            messagebox.showerror("Missing Target", "Select a target disk on tab 1 first.")
            return
        case_root = self._resolve_deep_case_root()
        if not case_root or not os.path.isdir(case_root):
            messagebox.showerror("Missing Case Folder", "Select or browse to an existing case folder first (or complete an initial collection).")
            return

        selected_evtx = [name for name, var in self.ds_evtx_preset_vars.items() if var.get()]
        extra_evtx = list(self.ds_extra_evtx_paths)
        selected_quickadds = [p for p in QUICK_ADD_PRESETS if self.ds_quickadd_vars[p[0]].get()]
        custom_entry = self.ds_custom_extra_path.get().strip()
        custom_kind = self.ds_custom_extra_kind.get()

        if not (selected_evtx or extra_evtx or selected_quickadds or custom_entry):
            messagebox.showerror("Nothing Selected", "Select at least one .evtx preset, additional file, quick-add artifact, or custom path.")
            return

        self.export_running = True
        self.export_button.configure(state="disabled")
        self.ds_status_label.configure(text="Exporting additional logs/artifacts...", foreground=TEXT)
        self._ds_log(f"\n=== Export More Logs / Artifacts: {case_root} ===")

        args = (target_root, case_root, selected_evtx, extra_evtx, selected_quickadds, custom_entry, custom_kind)
        threading.Thread(target=self._export_more_worker, args=args, daemon=True).start()

    def _export_more_worker(self, target_root, case_root, selected_evtx, extra_evtx, selected_quickadds, custom_entry, custom_kind):
        def progress_cb(msg):
            self.progress_queue.put(("ds_log", msg))

        try:
            rows = []
            seen = {}
            for evtx_name in selected_evtx:
                spec = ArtifactSpec(label=f"Event Log: {evtx_name}", subfolder="02_Event_Logs", rel_path=os.path.join("Windows", "System32", "winevt", "Logs", evtx_name), kind="file")
                rows.extend(collector.collect_spec(spec, target_root, case_root, [], "Post-Collection Export", progress_cb, seen))

            for path in extra_evtx:
                spec = ArtifactSpec(label=f"Additional Event Log: {os.path.basename(path)}", subfolder="02_Event_Logs", rel_path=path, kind="file")
                rows.extend(collector.collect_spec(spec, target_root, case_root, [], "Post-Collection Export", progress_cb, seen))

            for label, rel_path, kind, pattern, subfolder, category in selected_quickadds:
                spec = ArtifactSpec(label=label, subfolder=subfolder, rel_path=rel_path, kind=kind, pattern=pattern)
                rows.extend(collector.collect_spec(spec, target_root, case_root, [], category, progress_cb, seen))

            if custom_entry:
                spec = ArtifactSpec(label=f"Custom: {custom_entry}", subfolder="Post_Collection_Extras", rel_path=custom_entry, kind=custom_kind)
                rows.extend(collector.collect_spec(spec, target_root, case_root, [], "Post-Collection Export", progress_cb, seen))

            if rows:
                report.append_manifest(rows, case_root)
                ok = sum(1 for r in rows if r.status == "OK")
                err = sum(1 for r in rows if r.status == "ERROR")
                section_lines = [f"Exported {ok} file(s) OK, {err} error(s)."]
                for r in rows:
                    section_lines.append(f"  [{r.status}] {r.label} -> {r.destination_path or r.source_path}")
                report.append_section(case_root, "ADDITIONAL LOGS & ARTIFACTS EXPORTED", section_lines)
                progress_cb(f"Appended {len(rows)} row(s) to the manifest and report.")
            else:
                progress_cb("Nothing was exported (no matching files found on target disk).")

            self.progress_queue.put(("export_done", (case_root, len(rows))))
        except Exception as exc:
            self.progress_queue.put(("export_error", str(exc)))

    # -- Deep Offline Search & Filter card ---------------------------------
    def _build_deep_search_filters_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Deep Offline Search & Filter", style="SectionTitle.TLabel").pack(anchor="w", **pad)
        ttk.Label(
            card,
            text="Queries inside what has already been collected (Prefetch, .evtx, setupapi/autorunsc/sigcheck/hosts "
            "text outputs). 100% offline, deterministic matching - no AI/ML, no network calls.",
            style="Muted.TLabel",
            wraplength=440,
        ).pack(anchor="w", padx=14, pady=(0, 8))

        ttk.Label(card, text="Search Across All Exported Artifacts (unified term):", style="Status.TLabel").pack(anchor="w", padx=14, pady=(2, 2))
        ttk.Entry(card, textvariable=self.ds_unified_term).pack(fill="x", padx=14, pady=(0, 8))

        mode_row = ttk.Frame(card, style="Card.TFrame")
        mode_row.pack(fill="x", padx=14, pady=(0, 8))
        ttk.Label(mode_row, text="Pattern Mode:", style="Muted.TLabel").pack(side="left")
        ttk.Combobox(mode_row, textvariable=self.ds_pattern_mode, values=filters.PATTERN_MODES, width=18, state="readonly").pack(side="left", padx=(6, 12))
        ttk.Checkbutton(mode_row, text="Case-sensitive", variable=self.ds_case_sensitive).pack(side="left")

        ttk.Label(card, text="Time Window (optional):", style="Status.TLabel").pack(anchor="w", padx=14, pady=(4, 2))
        date_row = ttk.Frame(card, style="Card.TFrame")
        date_row.pack(fill="x", padx=14, pady=2)
        ttk.Label(date_row, text="Start:", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(date_row, textvariable=self.ds_start_date, width=12).grid(row=0, column=1, padx=(4, 4))
        ttk.Entry(date_row, textvariable=self.ds_start_time, width=7).grid(row=0, column=2, padx=(0, 12))
        ttk.Label(date_row, text="End:", style="Muted.TLabel").grid(row=0, column=3, sticky="w")
        ttk.Entry(date_row, textvariable=self.ds_end_date, width=12).grid(row=0, column=4, padx=(4, 4))
        ttk.Entry(date_row, textvariable=self.ds_end_time, width=7).grid(row=0, column=5)

        tz_row = ttk.Frame(card, style="Card.TFrame")
        tz_row.pack(fill="x", padx=14, pady=2)
        ttk.Label(tz_row, text="TZ Offset:", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Combobox(tz_row, textvariable=self.ds_tz_offset, values=filters.TZ_OFFSET_CHOICES, width=12, state="readonly").grid(row=0, column=1, padx=(4, 12))
        ttk.Label(tz_row, text="Buffer +/-:", style="Muted.TLabel").grid(row=0, column=2, sticky="w")
        ttk.Entry(tz_row, textvariable=self.ds_buffer_value, width=6).grid(row=0, column=3, padx=(4, 4))
        ttk.Combobox(tz_row, textvariable=self.ds_buffer_unit, values=["Minutes", "Hours"], width=8, state="readonly").grid(row=0, column=4)

        ttk.Label(card, text="Prefetch Search:", style="Status.TLabel").pack(anchor="w", padx=14, pady=(10, 2))
        ttk.Label(card, text="Process/Executable name (e.g. powershell*, rundll32.exe):", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.ds_prefetch_process_term).pack(fill="x", padx=14, pady=(2, 6))
        ttk.Label(card, text="Referenced path/DLL substring:", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.ds_prefetch_path_term).pack(fill="x", padx=14, pady=(2, 8))

        ttk.Label(card, text="Event Viewer (.evtx) Search:", style="Status.TLabel").pack(anchor="w", padx=14, pady=(4, 2))
        ttk.Label(card, text="Process/exe/command line/image path:", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.ds_evtx_process_term).pack(fill="x", padx=14, pady=(2, 6))
        ttk.Label(card, text="Keyword / IOC / user / IP / domain / service / share:", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.ds_evtx_keyword_term).pack(fill="x", padx=14, pady=(2, 6))
        ttk.Label(card, text="Event ID(s) (comma-separated, e.g. 4624,4688,4104):", style="Muted.TLabel").pack(anchor="w", padx=14)
        ttk.Entry(card, textvariable=self.ds_evtx_event_ids).pack(fill="x", padx=14, pady=(2, 6))
        ttk.Checkbutton(card, text="Also search target disk's live .evtx logs directly (in addition to exported ones)", variable=self.ds_search_target_disk_too).pack(anchor="w", padx=14, pady=(0, 8))

        ttk.Label(card, text="Other Artifacts (setupapi, autorunsc, sigcheck, hosts, manifest):", style="Status.TLabel").pack(anchor="w", padx=14, pady=(4, 2))
        ttk.Entry(card, textvariable=self.ds_other_term).pack(fill="x", padx=14, pady=(2, 14))
        return card

    # -- Run card (shared by Export More and Deep Search) ------------------
    def _build_deep_search_run_card(self, parent):
        card = self._card(parent)
        pad = dict(padx=14, pady=8)
        ttk.Label(card, text="Run", style="SectionTitle.TLabel").pack(anchor="w", **pad)

        btn_row = ttk.Frame(card, style="Card.TFrame")
        btn_row.pack(fill="x", padx=14, pady=(0, 8))
        self.ds_start_button = ttk.Button(btn_row, text="Run Deep Search", style="Accent.TButton", command=self._start_deep_search)
        self.ds_start_button.pack(side="left", fill="x", expand=True)
        self.ds_cancel_button = ttk.Button(btn_row, text="Cancel", style="Secondary.TButton", command=self._cancel_deep_search, state="disabled")
        self.ds_cancel_button.pack(side="left", padx=(8, 0))

        self.ds_progress = ttk.Progressbar(card, mode="indeterminate")
        self.ds_progress.pack(fill="x", padx=14, pady=(0, 8))

        status_row = ttk.Frame(card, style="Card.TFrame")
        status_row.pack(fill="x", padx=14)
        self.ds_status_label = ttk.Label(status_row, text="Idle.", style="Status.TLabel")
        self.ds_status_label.pack(side="left")
        self.ds_hitcount_label = ttk.Label(status_row, text="", style="Muted.TLabel")
        self.ds_hitcount_label.pack(side="left", padx=(16, 0))

        self.ds_log_text = tk.Text(card, height=12, bg=LOG_BG, fg=LOG_FG, relief="flat", font=("Consolas", 9), state="disabled")
        self.ds_log_text.pack(fill="both", expand=True, padx=14, pady=(6, 8))

        btn_row2 = ttk.Frame(card, style="Card.TFrame")
        btn_row2.pack(fill="x", padx=14, pady=(0, 14))
        self.ds_open_results_btn = ttk.Button(btn_row2, text="Open Deep Search Results Folder", style="Secondary.TButton", command=self._open_deep_results_folder, state="disabled")
        self.ds_open_results_btn.pack(side="left")
        self.ds_open_summary_btn2 = ttk.Button(btn_row2, text="Open Summary in Notepad", style="Secondary.TButton", command=self._open_summary, state="disabled")
        self.ds_open_summary_btn2.pack(side="left", padx=(8, 0))
        return card

    def _ds_log(self, msg: str):
        self.ds_log_text.configure(state="normal")
        self.ds_log_text.insert("end", msg + "\n")
        self.ds_log_text.see("end")
        self.ds_log_text.configure(state="disabled")

    def _gather_deep_search_time_raw(self) -> dict:
        return {
            "start_date": self.ds_start_date.get(),
            "end_date": self.ds_end_date.get(),
            "start_time": self.ds_start_time.get(),
            "end_time": self.ds_end_time.get(),
            "tz_offset": self.ds_tz_offset.get().split(" ")[0],
            "buffer_value": self.ds_buffer_value.get(),
            "buffer_unit": self.ds_buffer_unit.get(),
        }

    def _start_deep_search(self):
        if self.ds_running:
            return
        target_root = self.target_root.get()
        case_root = self._resolve_deep_case_root()
        if not case_root or not os.path.isdir(case_root):
            messagebox.showerror("Missing Case Folder", "Select or browse to an existing case folder first (or complete an initial collection).")
            return

        time_criteria, time_errors = filters.build_criteria(self._gather_deep_search_time_raw())
        if time_errors:
            if not messagebox.askyesno("Time Window Warnings", "\n".join(f"- {e}" for e in time_errors) + "\n\nContinue anyway?"):
                return

        unified = self.ds_unified_term.get().strip()
        prefetch_process_terms = filters.split_tokens(self.ds_prefetch_process_term.get()) + ([unified] if unified else [])
        prefetch_path_terms = filters.split_tokens(self.ds_prefetch_path_term.get())
        evtx_process_terms = filters.split_tokens(self.ds_evtx_process_term.get()) + ([unified] if unified else [])
        evtx_keyword_terms = filters.split_tokens(self.ds_evtx_keyword_term.get())
        event_id_tokens = filters.split_tokens(self.ds_evtx_event_ids.get())
        bad_event_ids = [t for t in event_id_tokens if not t.isdigit()]
        if bad_event_ids:
            messagebox.showerror("Invalid Event ID", f"Event ID(s) must be numeric: {', '.join(bad_event_ids)}")
            return
        evtx_event_ids = [int(t) for t in event_id_tokens]
        other_terms = filters.split_tokens(self.ds_other_term.get()) + ([unified] if unified else [])

        pf_criteria = deep_search.PrefetchSearchCriteria(
            pattern_mode=filters.pattern_mode_key(self.ds_pattern_mode.get()),
            case_sensitive=self.ds_case_sensitive.get(),
            process_terms=prefetch_process_terms,
            path_terms=prefetch_path_terms,
            time_window=time_criteria.time_window,
        )
        evtx_criteria = evtx_search.EvtxSearchCriteria(
            pattern_mode=filters.pattern_mode_key(self.ds_pattern_mode.get()),
            case_sensitive=self.ds_case_sensitive.get(),
            process_terms=evtx_process_terms,
            keyword_terms=evtx_keyword_terms,
            event_ids=evtx_event_ids,
            time_window=time_criteria.time_window,
        )

        if pf_criteria.is_empty() and evtx_criteria.is_empty() and not other_terms:
            messagebox.showerror("Nothing To Search", "Enter at least one search term, time window, or Event ID before running Deep Search.")
            return

        self.ds_cancel_event = threading.Event()
        self.ds_running = True
        self.ds_start_button.configure(state="disabled")
        self.ds_cancel_button.configure(state="normal")
        self.ds_open_results_btn.configure(state="disabled")
        self.ds_open_summary_btn2.configure(state="disabled")
        self.ds_status_label.configure(text="Running deep search...", foreground=TEXT)
        self.ds_hitcount_label.configure(text="0 hit(s) so far")
        self.ds_log_text.configure(state="normal")
        self.ds_log_text.delete("1.0", "end")
        self.ds_log_text.configure(state="disabled")

        args = (
            target_root,
            case_root,
            pf_criteria,
            evtx_criteria,
            other_terms,
            self.ds_pattern_mode.get(),
            self.ds_case_sensitive.get(),
            self.ds_search_target_disk_too.get(),
            self.ds_cancel_event,
        )
        threading.Thread(target=self._deep_search_worker, args=args, daemon=True).start()

    def _cancel_deep_search(self):
        if self.ds_cancel_event:
            self.ds_cancel_event.set()
            self._ds_log("Cancellation requested - finishing current file and stopping...")

    def _deep_search_worker(self, target_root, case_root, pf_criteria, evtx_criteria, other_terms, pattern_mode_display, case_sensitive, search_target_disk_too, cancel_event):
        def progress_cb(msg):
            self.progress_queue.put(("ds_log", msg))

        def cancel_check():
            return cancel_event.is_set()

        def hit_count_cb(count):
            self.progress_queue.put(("ds_hitcount", count))

        try:
            pattern_mode = filters.pattern_mode_key(pattern_mode_display)
            pf_files = deep_search.find_prefetch_files(case_root, target_root)
            evtx_files = deep_search.find_evtx_files(case_root, target_root, include_target_disk=search_target_disk_too)
            progress_cb(f"Deep search scope: {len(pf_files)} Prefetch file(s), {len(evtx_files)} .evtx file(s).")

            pf_hits = []
            if not pf_criteria.is_empty():
                progress_cb("\n=== Prefetch Search ===")
                pf_hits = deep_search.run_prefetch_search(pf_files, pf_criteria, progress_cb, cancel_check, hit_count_cb)

            evtx_hits, evtx_errors, evtx_scanned = [], {}, 0
            if not cancel_check() and not evtx_criteria.is_empty():
                progress_cb("\n=== Event Viewer (.evtx) Search ===")
                evtx_hits, evtx_errors, evtx_scanned = deep_search.run_evtx_search(evtx_files, evtx_criteria, progress_cb, cancel_check, lambda c: hit_count_cb(len(pf_hits) + c))

            other_hits = []
            if not cancel_check() and other_terms:
                progress_cb("\n=== Other Exported Artifacts Search ===")
                other_hits = deep_search.search_other_artifacts(case_root, other_terms, pattern_mode, case_sensitive, progress_cb, cancel_check, lambda c: hit_count_cb(len(pf_hits) + len(evtx_hits) + c))

            cancelled = cancel_check()
            total_hits = len(pf_hits) + len(evtx_hits) + len(other_hits)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            run_dir = os.path.join(case_root, "09_Deep_Search_Results", f"Run_{timestamp}")

            manifest_rows = []
            if pf_hits:
                manifest_rows.extend(deep_search.export_prefetch_results(pf_hits, run_dir, progress_cb))
            deep_search.export_evtx_results(evtx_hits, run_dir, progress_cb)
            deep_search.export_other_results(other_hits, run_dir, progress_cb)

            criteria_lines = [
                f"Pattern Mode: {pattern_mode_display} (case-sensitive: {case_sensitive})",
                f"Prefetch process terms: {', '.join(pf_criteria.process_terms) or '(none)'}",
                f"Prefetch path terms: {', '.join(pf_criteria.path_terms) or '(none)'}",
                f"EVTX process terms: {', '.join(evtx_criteria.process_terms) or '(none)'}",
                f"EVTX keyword terms: {', '.join(evtx_criteria.keyword_terms) or '(none)'}",
                f"EVTX Event IDs: {', '.join(str(i) for i in evtx_criteria.event_ids) or '(none)'}",
                f"Other artifact terms: {', '.join(other_terms) or '(none)'}",
                f"Time window: {time_window_display(pf_criteria.time_window)}",
                f"Searched target disk .evtx directly: {search_target_disk_too}",
                f"Cancelled early by analyst: {cancelled}",
            ]
            if evtx_errors:
                criteria_lines.append("EVTX file caveats:")
                for path, err in evtx_errors.items():
                    criteria_lines.append(f"  - {os.path.basename(path)}: {err}")
            deep_search.write_criteria_snapshot(run_dir, criteria_lines)

            if manifest_rows:
                report.append_manifest(manifest_rows, case_root)

            section_lines = [
                f"Prefetch matches: {len(pf_hits)} (of {len(pf_files)} file(s) scanned)",
                f"EVTX matches: {len(evtx_hits)} (of {evtx_scanned} record(s) scanned across {len(evtx_files)} file(s))",
                f"Other artifact matches: {len(other_hits)}",
                f"Cancelled early: {cancelled}",
                f"Results folder: {run_dir}",
            ]
            section_lines.extend(criteria_lines)
            report.append_section(case_root, f"POST-COLLECTION LOGS & DEEP SEARCH FINDINGS (Run {timestamp})", section_lines)

            progress_cb(f"\nDone. {total_hits} total hit(s). Results in {run_dir}")
            self.progress_queue.put(("ds_done", (case_root, run_dir, total_hits)))
        except Exception as exc:
            self.progress_queue.put(("ds_error", str(exc)))

    def _open_deep_results_folder(self):
        if self.last_deep_search_run_dir and os.path.isdir(self.last_deep_search_run_dir):
            os.startfile(self.last_deep_search_run_dir)
        else:
            messagebox.showerror("Not Found", "Deep search results folder not found.")


def time_window_display(tw):
    return tw.display if tw else "(none)"


def main():
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
