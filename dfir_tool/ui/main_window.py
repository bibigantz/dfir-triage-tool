"""
Main application window: a left sidebar nav + stacked pages, replacing
the previous Tkinter tab strip with a calmer, Apple-influenced layout.
All DFIR logic stays in the backend modules; this file only wires widgets
to the task functions in tasks.py via Qt threads (workers.py).
"""

import os
import re
import subprocess
import threading
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .. import av_detection, collector, disk_utils, filters, sysinternals
from ..constants import ALL_PROFILES, CUSTOM_HUNT_LABEL, DEEP_SEARCH_EVTX_PRESETS, PROFILE_EXTRA_FIELDS, QUICK_ADD_PRESETS
from .. import evtx_search, deep_search as deep_search_mod
from . import icons as icon_mod
from . import theme, widgets
from .dashboard import DashboardPage
from .tasks import run_collection_task, run_deep_search_task, run_export_more_task
from .workers import FunctionThread

ALL_PROFILE_NAMES = list(ALL_PROFILES.keys()) + [CUSTOM_HUNT_LABEL]

NAV_ITEMS = [
    ("target_case", "Target & Case", "drive"),
    ("search_filters", "Search & Filters", "filter"),
    ("categories", "Categories & Sysinternals", "sliders"),
    ("run_results", "Run & Results", "play"),
    ("deep_search", "Deep Search", "search"),
    ("dashboard", "Dashboard", "grid"),
]


def _scroll_wrap(inner: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setWidget(inner)
    return scroll


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("DFIR Dead-Box / Attached-Disk Triage Tool")
        self.resize(1320, 900)
        self.setMinimumSize(1120, 760)

        self.volumes = []
        self.profile_name = ALL_PROFILE_NAMES[0]
        self.category_checks = {}
        self._active_category_specs = {}
        self.profile_extra_edits = {}
        self.sysinternals_status = sysinternals.discover_tools()

        self.last_case_root = None
        self.last_summary_path = None
        self.collection_running = False
        self.export_running = False
        self.ds_running = False
        self.ds_cancel_event = None
        self.ds_extra_evtx_paths = []
        self.ds_evtx_preset_checks = {}
        self.ds_quickadd_checks = {}

        central = QWidget()
        central.setObjectName("Canvas")
        root_layout = QHBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)
        self.setCentralWidget(central)

        root_layout.addWidget(self._build_sidebar())

        self.stack = QStackedWidget()
        root_layout.addWidget(self.stack, 1)

        self.pages = {}
        self.pages["target_case"] = _scroll_wrap(self._build_target_case_page())
        self.pages["search_filters"] = _scroll_wrap(self._build_search_filters_page())
        self.pages["categories"] = _scroll_wrap(self._build_categories_page())
        self.pages["run_results"] = self._build_run_results_page()
        self.pages["deep_search"] = _scroll_wrap(self._build_deep_search_page())
        self.dashboard = DashboardPage()
        self.pages["dashboard"] = self.dashboard

        for key, _, _ in NAV_ITEMS:
            self.stack.addWidget(self.pages[key])

        self._select_nav("target_case")
        self.refresh_volumes()
        self._on_profile_change()

    # ------------------------------------------------------------------
    # Sidebar
    # ------------------------------------------------------------------
    def _build_sidebar(self) -> QWidget:
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(272)
        lay = QVBoxLayout(sidebar)
        lay.setContentsMargins(0, 16, 0, 16)
        lay.setSpacing(0)

        title = QLabel("DFIR Triage")
        title.setObjectName("SidebarTitle")
        lay.addWidget(title)
        subtitle = QLabel("Dead-box / attached-disk")
        subtitle.setObjectName("SidebarSubtitle")
        lay.addWidget(subtitle)
        lay.addWidget(widgets.hairline())
        lay.addSpacing(8)

        self.nav_group = QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons = {}
        for key, label, icon_name in NAV_ITEMS:
            btn = QPushButton(f"  {widgets.esc(label)}")
            btn.setObjectName("NavButton")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setIcon(icon_mod.icon(icon_name, theme.TEXT_SECONDARY, 16))
            btn.setIconSize(btn.iconSize())
            btn.clicked.connect(lambda _checked, k=key: self._select_nav(k))
            self.nav_group.addButton(btn)
            self.nav_buttons[key] = btn
            lay.addWidget(btn)

        lay.addStretch(1)
        offline_badge = widgets.badge("100% Offline - No AI/LLM", "neutral")
        offline_badge.setWordWrap(True)
        offline_wrap = QHBoxLayout()
        offline_wrap.setContentsMargins(16, 0, 16, 0)
        offline_wrap.addWidget(offline_badge)
        lay.addLayout(offline_wrap)
        lay.addSpacing(8)
        return sidebar

    def _select_nav(self, key: str):
        self.nav_buttons[key].setChecked(True)
        self.stack.setCurrentWidget(self.pages[key])

    # ====================================================================
    # PAGE: Target & Case
    # ====================================================================
    def _build_target_case_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(16)
        outer.addWidget(widgets.page_title("Target & Case"))
        outer.addWidget(widgets.page_subtitle("Select the attached target disk, where to write the case folder, and the incident profile."))

        row = QHBoxLayout()
        row.setSpacing(16)
        row.addWidget(self._build_disk_card(), 1)
        row.addWidget(self._build_output_card(), 1)
        outer.addLayout(row)
        outer.addWidget(self._build_profile_card())
        outer.addStretch(1)
        return page

    def _build_disk_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)
        lay.addWidget(widgets.section_title("Target Disk / Drive", "drive"))

        self.volume_table = QTableWidget(0, 7)
        self.volume_table.setHorizontalHeaderLabels(["Drive", "Type", "Label", "FS", "Size", "Free", "Host OS?"])
        self.volume_table.verticalHeader().setVisible(False)
        self.volume_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.volume_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.volume_table.setMaximumHeight(170)
        self.volume_table.itemSelectionChanged.connect(self._on_volume_select)
        lay.addWidget(self.volume_table)

        btn_row = QHBoxLayout()
        refresh_btn = widgets.secondary_button("Refresh", "refresh")
        refresh_btn.clicked.connect(self.refresh_volumes)
        btn_row.addWidget(refresh_btn)
        browse_btn = widgets.secondary_button("Browse Custom Path / Mounted Image...", "folder")
        browse_btn.clicked.connect(self._browse_custom_target)
        btn_row.addWidget(browse_btn)
        btn_row.addStretch(1)
        lay.addLayout(btn_row)

        lay.addWidget(widgets.field_label("SELECTED TARGET ROOT"))
        self.target_root_edit = QLineEdit()
        self.target_root_edit.setReadOnly(True)
        lay.addWidget(self.target_root_edit)

        self.validation_label = widgets.muted("No target selected yet.")
        lay.addWidget(self.validation_label)
        return c

    @property
    def target_root(self) -> str:
        return self.target_root_edit.text()

    def refresh_volumes(self):
        self.volume_table.setRowCount(0)
        self.volumes = disk_utils.list_volumes()
        self.volume_table.setRowCount(len(self.volumes))
        for i, v in enumerate(self.volumes):
            values = [v.path, v.drive_type, v.label, v.filesystem, disk_utils.format_bytes(v.total_bytes), disk_utils.format_bytes(v.free_bytes), "YES (host)" if v.is_host_os_drive else ""]
            for col, val in enumerate(values):
                self.volume_table.setItem(i, col, QTableWidgetItem(val))

    def _on_volume_select(self):
        rows = self.volume_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        vol = self.volumes[idx]
        if vol.is_host_os_drive:
            resp = QMessageBox.question(
                self,
                "Host OS Drive Selected",
                "This is the HOST operating system drive the tool itself is running from, not an attached "
                "target disk. Collecting from it is unusual for dead-box triage.\n\nContinue anyway?",
            )
            if resp != QMessageBox.StandardButton.Yes:
                return
        self.target_root_edit.setText(vol.path)
        self._validate_target()

    def _browse_custom_target(self):
        path = QFileDialog.getExistingDirectory(self, "Select target disk root / mounted image folder")
        if path:
            self.target_root_edit.setText(path)
            self._validate_target()

    def _validate_target(self):
        path = self.target_root
        if not path:
            return
        valid, found = disk_utils.looks_like_windows_root(path)
        missing = [m for m in disk_utils.WINDOWS_MARKERS if m not in found]
        if valid:
            self.validation_label.setText(f"Looks like a Windows volume. Found: {', '.join(found)}." + (f" Missing: {', '.join(missing)}." if missing else ""))
            self.validation_label.setStyleSheet(f"color: {theme.SUCCESS};")
        else:
            self.validation_label.setText(f"Could not confirm a Windows directory structure here. Found: {', '.join(found) or 'none'}. You may still proceed if this is a partial/custom collection target.")
            self.validation_label.setStyleSheet(f"color: {theme.ERROR};")

    def _build_output_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)
        lay.addWidget(widgets.section_title("Output Case Folder", "folder"))
        lay.addWidget(widgets.muted("A new case subfolder (Case_<ID>_<timestamp>) is created here every run. Nothing is ever written to the target disk."))

        row = QHBoxLayout()
        self.output_base_edit = QLineEdit()
        row.addWidget(self.output_base_edit, 1)
        browse_btn = widgets.secondary_button("Browse...")
        browse_btn.clicked.connect(self._browse_output)
        row.addWidget(browse_btn)
        lay.addLayout(row)

        id_row = QHBoxLayout()
        id_col = QVBoxLayout()
        id_col.addWidget(widgets.field_label("CASE ID"))
        self.case_id_edit = QLineEdit()
        id_col.addWidget(self.case_id_edit)
        id_row.addLayout(id_col, 1)
        examiner_col = QVBoxLayout()
        examiner_col.addWidget(widgets.field_label("EXAMINER / ANALYST NAME"))
        self.examiner_edit = QLineEdit()
        examiner_col.addWidget(self.examiner_edit)
        id_row.addLayout(examiner_col, 1)
        lay.addLayout(id_row)

        lay.addWidget(widgets.field_label("INVESTIGATION NOTES"))
        self.notes_edit = QPlainTextEdit()
        self.notes_edit.setFixedHeight(90)
        lay.addWidget(self.notes_edit)
        return c

    def _browse_output(self):
        path = QFileDialog.getExistingDirectory(self, "Select output case folder (base)")
        if path:
            self.output_base_edit.setText(path)

    def _build_profile_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)
        lay.addWidget(widgets.section_title("Incident Type (Collection Profile)", "shield"))

        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(6)
        self.profile_group = QButtonGroup(self)
        self.profile_group.setExclusive(True)
        for i, name in enumerate(ALL_PROFILE_NAMES):
            rb = QRadioButton(widgets.esc(name))
            rb.setChecked(i == 0)
            rb.toggled.connect(lambda checked, n=name: self._on_profile_toggled(checked, n))
            self.profile_group.addButton(rb)
            grid.addWidget(rb, i // 4, i % 4)
        lay.addLayout(grid)
        return c

    def _on_profile_toggled(self, checked: bool, name: str):
        if checked:
            self.profile_name = name
            self._on_profile_change()

    def _on_profile_change(self):
        self._populate_categories()
        self._populate_profile_extra_fields()

    # ====================================================================
    # PAGE: Search & Filters
    # ====================================================================
    def _build_search_filters_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(16)
        outer.addWidget(widgets.page_title("Search & Filters"))
        outer.addWidget(widgets.page_subtitle("100% offline, deterministic matching - exact/substring, wildcard, or regex. No AI/ML, no network calls."))

        row = QHBoxLayout()
        row.setSpacing(16)
        row.addWidget(self._build_universal_filters_card(), 1)

        right = QWidget()
        right_lay = QVBoxLayout(right)
        right_lay.setContentsMargins(0, 0, 0, 0)
        right_lay.setSpacing(16)
        right_lay.addWidget(self._build_domain_card())
        right_lay.addWidget(self._build_profile_extra_card())
        right_lay.addStretch(1)
        row.addWidget(right, 1)
        outer.addLayout(row)
        outer.addStretch(1)
        return page

    def _build_universal_filters_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Universal Filters (every profile)", "filter"))

        lay.addWidget(widgets.field_label("TIME WINDOW & TEMPORAL FILTERING"))
        date_row = QGridLayout()
        date_row.addWidget(widgets.inline_muted("Start Date"), 0, 0)
        self.start_date_edit = QLineEdit()
        self.start_date_edit.setPlaceholderText("YYYY-MM-DD")
        date_row.addWidget(self.start_date_edit, 1, 0)
        date_row.addWidget(widgets.inline_muted("Start Time"), 0, 1)
        self.start_time_edit = QLineEdit()
        self.start_time_edit.setPlaceholderText("HH:MM")
        date_row.addWidget(self.start_time_edit, 1, 1)
        date_row.addWidget(widgets.inline_muted("End Date"), 0, 2)
        self.end_date_edit = QLineEdit()
        self.end_date_edit.setPlaceholderText("YYYY-MM-DD")
        date_row.addWidget(self.end_date_edit, 1, 2)
        date_row.addWidget(widgets.inline_muted("End Time"), 0, 3)
        self.end_time_edit = QLineEdit()
        self.end_time_edit.setPlaceholderText("HH:MM")
        date_row.addWidget(self.end_time_edit, 1, 3)
        date_row.setColumnStretch(0, 2)
        date_row.setColumnStretch(1, 1)
        date_row.setColumnStretch(2, 2)
        date_row.setColumnStretch(3, 1)
        lay.addLayout(date_row)

        tz_row = QHBoxLayout()
        tz_row.addWidget(widgets.inline_muted("TZ Offset:"))
        self.tz_combo = QComboBox()
        self.tz_combo.addItems(filters.TZ_OFFSET_CHOICES)
        tz_row.addWidget(self.tz_combo)
        tz_row.addWidget(widgets.inline_muted("Buffer +/-:"))
        self.buffer_value_edit = QLineEdit("0")
        self.buffer_value_edit.setFixedWidth(50)
        tz_row.addWidget(self.buffer_value_edit)
        self.buffer_unit_combo = QComboBox()
        self.buffer_unit_combo.addItems(["Minutes", "Hours"])
        tz_row.addWidget(self.buffer_unit_combo)
        tz_row.addStretch(1)
        lay.addLayout(tz_row)

        lay.addWidget(widgets.field_label("SUSPECT / THREAT NAME"))
        self.suspect_name_edit = QLineEdit()
        lay.addWidget(self.suspect_name_edit)

        lay.addWidget(widgets.field_label("RELATED IOCs (comma or newline separated)"))
        self.iocs_edit = QPlainTextEdit()
        self.iocs_edit.setFixedHeight(70)
        lay.addWidget(self.iocs_edit)

        lay.addWidget(widgets.field_label("TARGET PATHS / FOLDERS"))
        self.target_paths_edit = QPlainTextEdit()
        self.target_paths_edit.setFixedHeight(55)
        lay.addWidget(self.target_paths_edit)

        mode_row = QHBoxLayout()
        mode_row.addWidget(widgets.inline_muted("Pattern Matching Mode:"))
        self.pattern_mode_combo = QComboBox()
        self.pattern_mode_combo.addItems(filters.PATTERN_MODES)
        mode_row.addWidget(self.pattern_mode_combo)
        mode_row.addStretch(1)
        lay.addLayout(mode_row)
        return c

    def _build_domain_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Network & Domain Cross-Check", "link"))
        lay.addWidget(widgets.muted("Optional, works with any profile. If Expected and Rogue are both filled in, files referencing both are flagged as a cross-correlation alert."))
        lay.addWidget(widgets.field_label("EXPECTED / LEGITIMATE DOMAIN"))
        self.expected_domain_edit = QLineEdit()
        lay.addWidget(self.expected_domain_edit)
        lay.addWidget(widgets.field_label("ACCIDENTAL / ROGUE DOMAIN"))
        self.rogue_domain_edit = QLineEdit()
        lay.addWidget(self.rogue_domain_edit)
        lay.addWidget(widgets.field_label("ADDITIONAL IP/SUBNET/DNS/SMB/UNC"))
        self.additional_domains_edit = QLineEdit()
        lay.addWidget(self.additional_domains_edit)
        return c

    def _build_profile_extra_card(self) -> QWidget:
        c = widgets.card()
        self._profile_extra_card = c
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Profile-Specific Inputs", "sliders"))
        self.profile_extra_container = QVBoxLayout()
        self.profile_extra_container.setSpacing(6)
        lay.addLayout(self.profile_extra_container)
        return c

    def _clear_layout(self, layout):
        while layout.count():
            item = layout.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()
            elif item.layout():
                self._clear_layout(item.layout())

    def _populate_profile_extra_fields(self):
        self._clear_layout(self.profile_extra_container)
        self.profile_extra_edits = {}

        fields = PROFILE_EXTRA_FIELDS.get(self.profile_name, [])
        if not fields:
            self.profile_extra_container.addWidget(widgets.muted("(no extra fields for this profile - universal filters apply)"))
            return

        for key, label, default, help_text in fields:
            self.profile_extra_container.addWidget(widgets.field_label(label.upper()))
            edit = QLineEdit(default)
            self.profile_extra_edits[key] = edit
            self.profile_extra_container.addWidget(edit)
            if help_text:
                self.profile_extra_container.addWidget(widgets.muted(help_text))

    # ====================================================================
    # PAGE: Categories & Sysinternals
    # ====================================================================
    def _build_categories_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(16)
        outer.addWidget(widgets.page_title("Categories & Sysinternals"))
        outer.addWidget(widgets.page_subtitle("Choose what to collect for the selected profile, and which bundled Sysinternals tools to use."))

        row = QHBoxLayout()
        row.setSpacing(16)
        row.addWidget(self._build_categories_card(), 1)
        row.addWidget(self._build_sysinternals_card(), 1)
        outer.addLayout(row)
        outer.addStretch(1)
        return page

    def _build_categories_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Artifact Categories to Collect", "database"))
        self.categories_container = QVBoxLayout()
        self.categories_container.setSpacing(4)
        lay.addLayout(self.categories_container)
        lay.addStretch(1)
        return c

    def _populate_categories(self):
        self._clear_layout(self.categories_container)
        self.category_checks = {}

        if self.profile_name == CUSTOM_HUNT_LABEL:
            merged = {}
            for p in ALL_PROFILES.values():
                merged.update(p)
            default_on = False
        else:
            merged = ALL_PROFILES[self.profile_name]
            default_on = True

        self._active_category_specs = merged
        for cat_name, specs in merged.items():
            cb = QCheckBox(widgets.esc(f"{cat_name}  ({len(specs)} item types)"))
            cb.setChecked(default_on)
            self.category_checks[cat_name] = cb
            self.categories_container.addWidget(cb)

    def _build_sysinternals_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Bundled Sysinternals Suite", "terminal"))
        lay.addWidget(widgets.muted(f"Resolved folder: {sysinternals.SYSINTERNALS_DIR}"))

        for name, status in self.sysinternals_status.items():
            row = QHBoxLayout()
            row.addWidget(QLabel(name))
            if status.available:
                row.addWidget(widgets.badge(f"FOUND: {os.path.basename(status.primary)}", "success"))
            else:
                row.addWidget(widgets.badge("NOT FOUND", "error"))
            row.addStretch(1)
            lay.addLayout(row)

        lay.addWidget(widgets.hairline())
        self.use_autoruns_check = QCheckBox("Run autorunsc (offline -z mode) for persistence enumeration")
        self.use_autoruns_check.setChecked(self.sysinternals_status["autoruns"].available)
        self.use_autoruns_check.setEnabled(self.sysinternals_status["autoruns"].available)
        lay.addWidget(self.use_autoruns_check)

        self.use_sigcheck_check = QCheckBox("Run sigcheck on up to 10 matched executable/DLL/driver files")
        self.use_sigcheck_check.setChecked(self.sysinternals_status["sigcheck"].available)
        self.use_sigcheck_check.setEnabled(self.sysinternals_status["sigcheck"].available)
        lay.addWidget(self.use_sigcheck_check)

        self.use_strings_check = QCheckBox("Extract strings from up to 10 matched files (<= 5 MB each)")
        self.use_strings_check.setChecked(self.sysinternals_status["strings"].available)
        self.use_strings_check.setEnabled(self.sysinternals_status["strings"].available)
        lay.addWidget(self.use_strings_check)

        lay.addWidget(widgets.muted("Sigcheck/Strings only run against files already flagged as matched - they never execute a suspicious binary, only inspect it."))
        lay.addStretch(1)
        return c

    # ====================================================================
    # PAGE: Run & Results
    # ====================================================================
    def _build_run_results_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(16)
        outer.addWidget(widgets.page_title("Run & Results"))
        outer.addWidget(widgets.page_subtitle("Starts the collection with everything configured in the previous tabs."))

        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.start_button = widgets.primary_button("Start Collection", "play")
        self.start_button.clicked.connect(self._start_collection)
        lay.addWidget(self.start_button)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        lay.addWidget(self.progress)

        status_row = QHBoxLayout()
        self.status_label = QLabel("Idle.")
        self.status_label.setObjectName("SectionTitle")
        status_row.addWidget(self.status_label)
        self.matched_label = widgets.muted("")
        status_row.addWidget(self.matched_label)
        status_row.addStretch(1)
        lay.addLayout(status_row)

        self.log_console = QPlainTextEdit()
        self.log_console.setObjectName("Console")
        self.log_console.setReadOnly(True)
        self.log_console.setMinimumHeight(360)
        lay.addWidget(self.log_console, 1)

        btn_row = QHBoxLayout()
        self.open_summary_btn = widgets.secondary_button("Open Summary in Notepad", "file-text")
        self.open_summary_btn.setEnabled(False)
        self.open_summary_btn.clicked.connect(self._open_summary)
        btn_row.addWidget(self.open_summary_btn)
        self.open_folder_btn = widgets.secondary_button("Open Output Folder", "folder")
        self.open_folder_btn.setEnabled(False)
        self.open_folder_btn.clicked.connect(self._open_output_folder)
        btn_row.addWidget(self.open_folder_btn)
        self.goto_dashboard_btn = widgets.primary_button("View Dashboard", "grid")
        self.goto_dashboard_btn.setEnabled(False)
        self.goto_dashboard_btn.clicked.connect(lambda: self._select_nav("dashboard"))
        btn_row.addWidget(self.goto_dashboard_btn)
        btn_row.addStretch(1)
        lay.addLayout(btn_row)

        outer.addWidget(c, 1)
        return page

    def _log(self, msg: str):
        self.log_console.appendPlainText(msg)

    def _validate_inputs(self) -> bool:
        if not self.target_root:
            QMessageBox.critical(self, "Missing Target", "Select a target disk/drive or browse to a custom mount path first.")
            return False
        if not os.path.isdir(self.target_root):
            QMessageBox.critical(self, "Invalid Target", "The selected target path no longer exists or is not accessible.")
            return False
        if not self.output_base_edit.text():
            QMessageBox.critical(self, "Missing Output Folder", "Select an output case folder first.")
            return False
        if not any(cb.isChecked() for cb in self.category_checks.values()):
            QMessageBox.critical(self, "Nothing Selected", "Select at least one artifact category to collect.")
            return False
        return True

    def _gather_filter_raw(self) -> dict:
        return {
            "pattern_mode": self.pattern_mode_combo.currentText(),
            "start_date": self.start_date_edit.text(),
            "end_date": self.end_date_edit.text(),
            "start_time": self.start_time_edit.text(),
            "end_time": self.end_time_edit.text(),
            "tz_offset": self.tz_combo.currentText().split(" ")[0],
            "buffer_value": self.buffer_value_edit.text(),
            "buffer_unit": self.buffer_unit_combo.currentText(),
            "suspect_name": self.suspect_name_edit.text(),
            "iocs_text": self.iocs_edit.toPlainText(),
            "target_paths_text": self.target_paths_edit.toPlainText(),
            "domain_expected": self.expected_domain_edit.text(),
            "domain_rogue": self.rogue_domain_edit.text(),
            "domain_additional": self.additional_domains_edit.text(),
            "extra_fields": {k: e.text() for k, e in self.profile_extra_edits.items()},
        }

    def _any_job_running(self) -> bool:
        """
        Collection, Export More, and Deep Search can all target the same
        case folder's manifest/report, which are updated with a
        read-modify-write (report.append_manifest/append_section). Running
        two of them at once would race on those files, so only one
        background job is ever allowed to run at a time, whichever page
        it was started from.
        """
        return self.collection_running or self.export_running or self.ds_running

    def _start_collection(self):
        if self._any_job_running():
            QMessageBox.warning(self, "Busy", "Another collection/export/deep-search job is already running. Wait for it to finish first.")
            return
        if not self._validate_inputs():
            return

        criteria, filter_errors = filters.build_criteria(self._gather_filter_raw())
        if filter_errors:
            resp = QMessageBox.question(self, "Filter Input Warnings", "The following filter inputs had issues:\n\n" + "\n".join(f"- {e}" for e in filter_errors) + "\n\nContinue anyway?")
            if resp != QMessageBox.StandardButton.Yes:
                return

        case_id_raw = self.case_id_edit.text().strip() or "UNSPECIFIED"
        safe_case_id = re.sub(r"[^A-Za-z0-9_-]+", "_", case_id_raw)[:60]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        case_root = os.path.join(self.output_base_edit.text(), f"Case_{safe_case_id}_{timestamp}")

        selected_categories = {name: specs for name, specs in self._active_category_specs.items() if self.category_checks[name].isChecked()}

        self.collection_running = True
        self.start_button.setEnabled(False)
        self.open_summary_btn.setEnabled(False)
        self.open_folder_btn.setEnabled(False)
        self.goto_dashboard_btn.setEnabled(False)
        self.progress.setVisible(True)
        self.status_label.setText("Running collection...")
        self.matched_label.setText("")
        self.log_console.clear()

        self._collection_thread = FunctionThread(
            run_collection_task,
            self.target_root,
            case_root,
            selected_categories,
            self.profile_name,
            self.case_id_edit.text().strip(),
            self.notes_edit.toPlainText().strip(),
            criteria,
            self.use_autoruns_check.isChecked(),
            self.use_sigcheck_check.isChecked(),
            self.use_strings_check.isChecked(),
            self.sysinternals_status,
            self.examiner_edit.text().strip(),
        )
        self._collection_thread.signals.log.connect(self._log)
        self._collection_thread.signals.finished.connect(self._on_collection_done)
        self._collection_thread.signals.error.connect(self._on_collection_error)
        self._collection_thread.start()

    def _on_collection_done(self, data: dict):
        self.last_case_root = data["case_root"]
        self.last_summary_path = data["summary_path"]
        matched_count = len(data["match_result"].matched) if data.get("match_result") else 0
        self.matched_label.setText(f"{matched_count} file(s) matched the offline filter criteria and were exported to Matched_Findings/.")
        self._finish_collection(success=True)
        self.dashboard.populate_from_run(data)
        self.goto_dashboard_btn.setEnabled(True)

    def _on_collection_error(self, message: str):
        self._log(f"FATAL ERROR: {message}")
        self._finish_collection(success=False)

    def _finish_collection(self, success: bool):
        self.collection_running = False
        self.progress.setVisible(False)
        self.start_button.setEnabled(True)
        if success:
            self.status_label.setText("Collection complete.")
            self.status_label.setStyleSheet(f"color: {theme.SUCCESS};")
            self.open_summary_btn.setEnabled(True)
            self.open_folder_btn.setEnabled(True)
        else:
            self.status_label.setText("Collection failed - see log.")
            self.status_label.setStyleSheet(f"color: {theme.ERROR};")

    def _open_summary(self):
        if self.last_summary_path and os.path.isfile(self.last_summary_path):
            subprocess.Popen(["notepad.exe", self.last_summary_path])
        else:
            QMessageBox.critical(self, "Not Found", "Summary report not found.")

    def _open_output_folder(self):
        if self.last_case_root and os.path.isdir(self.last_case_root):
            os.startfile(self.last_case_root)
        else:
            QMessageBox.critical(self, "Not Found", "Output case folder not found.")

    # ====================================================================
    # PAGE: Deep Search
    # ====================================================================
    def _build_deep_search_page(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(16)
        outer.addWidget(widgets.page_title("Deep Search (Post-Collection)"))
        outer.addWidget(widgets.page_subtitle("Expand an existing case, then query inside what's already been collected (Prefetch, .evtx, exported text artifacts)."))

        row = QHBoxLayout()
        row.setSpacing(16)
        row.addWidget(self._build_export_more_card(), 1)
        row.addWidget(self._build_deep_filters_card(), 1)
        outer.addLayout(row)
        outer.addWidget(self._build_deep_search_run_card(), 1)
        return page

    def _build_export_more_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Export More Logs / Artifacts", "download"))
        lay.addWidget(widgets.muted("Uses the Target Disk from tab 1 and the case folder below (defaults to the last completed run)."))

        row = QHBoxLayout()
        self.deep_case_root_edit = QLineEdit()
        row.addWidget(self.deep_case_root_edit, 1)
        browse_btn = widgets.secondary_button("Browse...")
        browse_btn.clicked.connect(self._browse_deep_case_root)
        row.addWidget(browse_btn)
        use_last_btn = widgets.secondary_button("Use Last Case")
        use_last_btn.clicked.connect(self._use_last_case_root)
        row.addWidget(use_last_btn)
        lay.addLayout(row)

        lay.addWidget(widgets.field_label("ADDITIONAL .EVTX PRESETS"))
        evtx_scroll = QScrollArea()
        evtx_scroll.setWidgetResizable(True)
        evtx_scroll.setFixedHeight(140)
        evtx_inner = QWidget()
        evtx_inner_lay = QVBoxLayout(evtx_inner)
        evtx_inner_lay.setSpacing(2)
        for name in DEEP_SEARCH_EVTX_PRESETS:
            cb = QCheckBox(widgets.esc(name))
            self.ds_evtx_preset_checks[name] = cb
            evtx_inner_lay.addWidget(cb)
        evtx_inner_lay.addStretch(1)
        evtx_scroll.setWidget(evtx_inner)
        lay.addWidget(evtx_scroll)

        preset_btn_row = QHBoxLayout()
        select_all_btn = widgets.ghost_button("Select All")
        select_all_btn.clicked.connect(lambda: [cb.setChecked(True) for cb in self.ds_evtx_preset_checks.values()])
        preset_btn_row.addWidget(select_all_btn)
        clear_btn = widgets.ghost_button("Clear")
        clear_btn.clicked.connect(lambda: [cb.setChecked(False) for cb in self.ds_evtx_preset_checks.values()])
        preset_btn_row.addWidget(clear_btn)
        preset_btn_row.addStretch(1)
        lay.addLayout(preset_btn_row)

        browse_evtx_btn = widgets.secondary_button("Browse Additional .evtx...", "upload")
        browse_evtx_btn.clicked.connect(self._browse_extra_evtx)
        lay.addWidget(browse_evtx_btn)
        self.ds_extra_evtx_label = widgets.muted("No additional .evtx files selected.")
        lay.addWidget(self.ds_extra_evtx_label)

        lay.addWidget(widgets.field_label("QUICK-ADD ARTIFACTS"))
        for label, rel_path, kind, pattern, subfolder, category in QUICK_ADD_PRESETS:
            cb = QCheckBox(widgets.esc(label))
            self.ds_quickadd_checks[label] = cb
            lay.addWidget(cb)

        lay.addWidget(widgets.field_label("CUSTOM EXTRA PATH (relative to target root, or absolute)"))
        custom_row = QHBoxLayout()
        self.ds_custom_extra_edit = QLineEdit()
        custom_row.addWidget(self.ds_custom_extra_edit, 1)
        self.ds_custom_extra_kind_combo = QComboBox()
        self.ds_custom_extra_kind_combo.addItems(["file", "dir"])
        custom_row.addWidget(self.ds_custom_extra_kind_combo)
        lay.addLayout(custom_row)

        lay.addWidget(widgets.field_label("NTFS RAW METADATA (EXPERIMENTAL, REQUIRES ADMINISTRATOR)"))
        self.collect_mft_check = QCheckBox("Collect $MFT (Master File Table)")
        lay.addWidget(self.collect_mft_check)
        self.collect_usnjrnl_check = QCheckBox("Collect $UsnJrnl:$J sample (up to 256 MB, most recent activity)")
        lay.addWidget(self.collect_usnjrnl_check)
        lay.addWidget(widgets.muted("Read directly via the Win32 API (FILE_FLAG_BACKUP_SEMANTICS / FSCTL_READ_USN_JOURNAL) - no third-party tool, but the host account running this app must have Administrator rights to open these. Any failure is reported as a caveat, not a crash."))

        self.export_button = widgets.primary_button("Export Selected Logs / Artifacts", "download")
        self.export_button.clicked.connect(self._start_export_more)
        lay.addWidget(self.export_button)
        return c

    def _browse_deep_case_root(self):
        path = QFileDialog.getExistingDirectory(self, "Select an existing case folder")
        if path:
            self.deep_case_root_edit.setText(path)

    def _use_last_case_root(self):
        if self.last_case_root:
            self.deep_case_root_edit.setText(self.last_case_root)
        else:
            QMessageBox.information(self, "No Prior Case", "No completed collection in this session yet - browse to an existing case folder instead.")

    def _browse_extra_evtx(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Select additional .evtx file(s)", "", "Event Log files (*.evtx)")
        if paths:
            self.ds_extra_evtx_paths = list(paths)
            self.ds_extra_evtx_label.setText(f"{len(paths)} additional .evtx file(s) selected.")

    def _resolve_deep_case_root(self) -> str:
        return self.deep_case_root_edit.text().strip() or (self.last_case_root or "")

    def _start_export_more(self):
        if self._any_job_running():
            QMessageBox.warning(self, "Busy", "Another collection/export/deep-search job is already running. Wait for it to finish first.")
            return
        target_root = self.target_root
        if not target_root or not os.path.isdir(target_root):
            QMessageBox.critical(self, "Missing Target", "Select a target disk on tab 1 first.")
            return
        case_root = self._resolve_deep_case_root()
        if not case_root or not os.path.isdir(case_root):
            QMessageBox.critical(self, "Missing Case Folder", "Select or browse to an existing case folder first (or complete an initial collection).")
            return

        selected_evtx = [name for name, cb in self.ds_evtx_preset_checks.items() if cb.isChecked()]
        extra_evtx = list(self.ds_extra_evtx_paths)
        selected_quickadds = [p for p in QUICK_ADD_PRESETS if self.ds_quickadd_checks[p[0]].isChecked()]
        custom_entry = self.ds_custom_extra_edit.text().strip()
        custom_kind = self.ds_custom_extra_kind_combo.currentText()
        collect_mft = self.collect_mft_check.isChecked()
        collect_usnjrnl = self.collect_usnjrnl_check.isChecked()

        if not (selected_evtx or extra_evtx or selected_quickadds or custom_entry or collect_mft or collect_usnjrnl):
            QMessageBox.critical(self, "Nothing Selected", "Select at least one .evtx preset, additional file, quick-add artifact, custom path, or NTFS raw metadata item.")
            return

        self.export_running = True
        self.export_button.setEnabled(False)
        self.ds_status_label.setText("Exporting additional logs/artifacts...")
        self._ds_log(f"\n=== Export More Logs / Artifacts: {case_root} ===")

        self._export_thread = FunctionThread(run_export_more_task, target_root, case_root, selected_evtx, extra_evtx, selected_quickadds, custom_entry, custom_kind, collect_mft, collect_usnjrnl)
        self._export_thread.signals.log.connect(self._ds_log)
        self._export_thread.signals.finished.connect(self._on_export_done)
        self._export_thread.signals.error.connect(self._on_export_error)
        self._export_thread.start()

    def _on_export_done(self, data: dict):
        self.last_case_root = data["case_root"]
        self.last_summary_path = os.path.join(data["case_root"], "07_Reports", "Investigation_Summary.txt")
        self.export_running = False
        self.export_button.setEnabled(True)
        self.ds_status_label.setText(f"Export complete ({data['row_count']} item(s)).")
        self.ds_status_label.setStyleSheet(f"color: {theme.SUCCESS};")
        self.ds_open_summary_btn.setEnabled(True)

    def _on_export_error(self, message: str):
        self._ds_log(f"FATAL ERROR: {message}")
        self.export_running = False
        self.export_button.setEnabled(True)
        self.ds_status_label.setText("Export failed - see log.")
        self.ds_status_label.setStyleSheet(f"color: {theme.ERROR};")

    def _build_deep_filters_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Deep Offline Search & Filter", "search"))
        lay.addWidget(widgets.muted("Queries inside what's already collected. 100% offline, deterministic - no AI/ML, no network calls."))

        lay.addWidget(widgets.field_label("SEARCH ACROSS ALL EXPORTED ARTIFACTS (unified term)"))
        self.ds_unified_term_edit = QLineEdit()
        lay.addWidget(self.ds_unified_term_edit)

        mode_row = QHBoxLayout()
        mode_row.addWidget(widgets.inline_muted("Pattern Mode:"))
        self.ds_pattern_mode_combo = QComboBox()
        self.ds_pattern_mode_combo.addItems(filters.PATTERN_MODES)
        mode_row.addWidget(self.ds_pattern_mode_combo)
        self.ds_case_sensitive_check = QCheckBox("Case-sensitive")
        mode_row.addWidget(self.ds_case_sensitive_check)
        mode_row.addStretch(1)
        lay.addLayout(mode_row)

        lay.addWidget(widgets.field_label("TIME WINDOW (optional)"))
        time_row = QGridLayout()
        time_row.addWidget(widgets.inline_muted("Start"), 0, 0)
        self.ds_start_date_edit = QLineEdit()
        self.ds_start_date_edit.setPlaceholderText("YYYY-MM-DD")
        time_row.addWidget(self.ds_start_date_edit, 1, 0)
        self.ds_start_time_edit = QLineEdit()
        self.ds_start_time_edit.setPlaceholderText("HH:MM")
        time_row.addWidget(self.ds_start_time_edit, 1, 1)
        time_row.addWidget(widgets.inline_muted("End"), 0, 2)
        self.ds_end_date_edit = QLineEdit()
        self.ds_end_date_edit.setPlaceholderText("YYYY-MM-DD")
        time_row.addWidget(self.ds_end_date_edit, 1, 2)
        self.ds_end_time_edit = QLineEdit()
        self.ds_end_time_edit.setPlaceholderText("HH:MM")
        time_row.addWidget(self.ds_end_time_edit, 1, 3)
        time_row.setColumnStretch(0, 2)
        time_row.setColumnStretch(1, 1)
        time_row.setColumnStretch(2, 2)
        time_row.setColumnStretch(3, 1)
        lay.addLayout(time_row)

        tz_row = QHBoxLayout()
        tz_row.addWidget(widgets.inline_muted("TZ Offset:"))
        self.ds_tz_combo = QComboBox()
        self.ds_tz_combo.addItems(filters.TZ_OFFSET_CHOICES)
        tz_row.addWidget(self.ds_tz_combo)
        tz_row.addWidget(widgets.inline_muted("Buffer +/-:"))
        self.ds_buffer_value_edit = QLineEdit("0")
        self.ds_buffer_value_edit.setFixedWidth(50)
        tz_row.addWidget(self.ds_buffer_value_edit)
        self.ds_buffer_unit_combo = QComboBox()
        self.ds_buffer_unit_combo.addItems(["Minutes", "Hours"])
        tz_row.addWidget(self.ds_buffer_unit_combo)
        tz_row.addStretch(1)
        lay.addLayout(tz_row)

        lay.addWidget(widgets.field_label("PREFETCH SEARCH"))
        lay.addWidget(widgets.muted("Process/Executable name (e.g. powershell*, rundll32.exe):"))
        self.ds_prefetch_process_edit = QLineEdit()
        lay.addWidget(self.ds_prefetch_process_edit)
        lay.addWidget(widgets.muted("Referenced path/DLL substring:"))
        self.ds_prefetch_path_edit = QLineEdit()
        lay.addWidget(self.ds_prefetch_path_edit)

        lay.addWidget(widgets.field_label("EVENT VIEWER (.EVTX) SEARCH"))
        lay.addWidget(widgets.muted("Process/exe/command line/image path:"))
        self.ds_evtx_process_edit = QLineEdit()
        lay.addWidget(self.ds_evtx_process_edit)
        lay.addWidget(widgets.muted("Keyword / IOC / user / IP / domain / service / share:"))
        self.ds_evtx_keyword_edit = QLineEdit()
        lay.addWidget(self.ds_evtx_keyword_edit)
        lay.addWidget(widgets.muted("Event ID(s) (comma-separated, e.g. 4624,4688,4104):"))
        self.ds_evtx_event_ids_edit = QLineEdit()
        lay.addWidget(self.ds_evtx_event_ids_edit)
        self.ds_search_target_disk_check = QCheckBox("Also search target disk's live .evtx logs directly")
        lay.addWidget(self.ds_search_target_disk_check)

        lay.addWidget(widgets.field_label("OTHER ARTIFACTS (setupapi, autorunsc, sigcheck, hosts, manifest)"))
        self.ds_other_term_edit = QLineEdit()
        lay.addWidget(self.ds_other_term_edit)
        return c

    def _build_deep_search_run_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)
        lay.addWidget(widgets.section_title("Run", "play"))

        btn_row = QHBoxLayout()
        self.ds_start_button = widgets.primary_button("Run Deep Search", "search")
        self.ds_start_button.clicked.connect(self._start_deep_search)
        btn_row.addWidget(self.ds_start_button, 1)
        self.ds_cancel_button = widgets.danger_button("Cancel", "cancel")
        self.ds_cancel_button.setEnabled(False)
        self.ds_cancel_button.clicked.connect(self._cancel_deep_search)
        btn_row.addWidget(self.ds_cancel_button)
        lay.addLayout(btn_row)

        self.ds_progress = QProgressBar()
        self.ds_progress.setRange(0, 0)
        self.ds_progress.setVisible(False)
        lay.addWidget(self.ds_progress)

        status_row = QHBoxLayout()
        self.ds_status_label = QLabel("Idle.")
        self.ds_status_label.setObjectName("SectionTitle")
        status_row.addWidget(self.ds_status_label)
        self.ds_hitcount_label = widgets.muted("")
        status_row.addWidget(self.ds_hitcount_label)
        status_row.addStretch(1)
        lay.addLayout(status_row)

        self.ds_log_console = QPlainTextEdit()
        self.ds_log_console.setObjectName("Console")
        self.ds_log_console.setReadOnly(True)
        self.ds_log_console.setMinimumHeight(220)
        lay.addWidget(self.ds_log_console, 1)

        btn_row2 = QHBoxLayout()
        self.ds_open_results_btn = widgets.secondary_button("Open Deep Search Results Folder", "folder")
        self.ds_open_results_btn.setEnabled(False)
        self.ds_open_results_btn.clicked.connect(self._open_deep_results_folder)
        btn_row2.addWidget(self.ds_open_results_btn)
        self.ds_open_summary_btn = widgets.secondary_button("Open Summary in Notepad", "file-text")
        self.ds_open_summary_btn.setEnabled(False)
        self.ds_open_summary_btn.clicked.connect(self._open_summary)
        btn_row2.addWidget(self.ds_open_summary_btn)
        btn_row2.addStretch(1)
        lay.addLayout(btn_row2)
        return c

    def _ds_log(self, msg: str):
        self.ds_log_console.appendPlainText(msg)

    def _gather_deep_search_time_raw(self) -> dict:
        return {
            "start_date": self.ds_start_date_edit.text(),
            "end_date": self.ds_end_date_edit.text(),
            "start_time": self.ds_start_time_edit.text(),
            "end_time": self.ds_end_time_edit.text(),
            "tz_offset": self.ds_tz_combo.currentText().split(" ")[0],
            "buffer_value": self.ds_buffer_value_edit.text(),
            "buffer_unit": self.ds_buffer_unit_combo.currentText(),
        }

    def _start_deep_search(self):
        if self._any_job_running():
            QMessageBox.warning(self, "Busy", "Another collection/export/deep-search job is already running. Wait for it to finish first.")
            return
        target_root = self.target_root
        case_root = self._resolve_deep_case_root()
        if not case_root or not os.path.isdir(case_root):
            QMessageBox.critical(self, "Missing Case Folder", "Select or browse to an existing case folder first (or complete an initial collection).")
            return

        time_criteria, time_errors = filters.build_criteria(self._gather_deep_search_time_raw())
        if time_errors:
            resp = QMessageBox.question(self, "Time Window Warnings", "\n".join(f"- {e}" for e in time_errors) + "\n\nContinue anyway?")
            if resp != QMessageBox.StandardButton.Yes:
                return

        unified = self.ds_unified_term_edit.text().strip()
        prefetch_process_terms = filters.split_tokens(self.ds_prefetch_process_edit.text()) + ([unified] if unified else [])
        prefetch_path_terms = filters.split_tokens(self.ds_prefetch_path_edit.text())
        evtx_process_terms = filters.split_tokens(self.ds_evtx_process_edit.text()) + ([unified] if unified else [])
        evtx_keyword_terms = filters.split_tokens(self.ds_evtx_keyword_edit.text())
        event_id_tokens = filters.split_tokens(self.ds_evtx_event_ids_edit.text())
        bad_event_ids = [t for t in event_id_tokens if not t.isdigit()]
        if bad_event_ids:
            QMessageBox.critical(self, "Invalid Event ID", f"Event ID(s) must be numeric: {', '.join(bad_event_ids)}")
            return
        evtx_event_ids = [int(t) for t in event_id_tokens]
        other_terms = filters.split_tokens(self.ds_other_term_edit.text()) + ([unified] if unified else [])

        pattern_mode_key = filters.pattern_mode_key(self.ds_pattern_mode_combo.currentText())
        case_sensitive = self.ds_case_sensitive_check.isChecked()

        pf_criteria = deep_search_mod.PrefetchSearchCriteria(
            pattern_mode=pattern_mode_key, case_sensitive=case_sensitive,
            process_terms=prefetch_process_terms, path_terms=prefetch_path_terms,
            time_window=time_criteria.time_window,
        )
        evtx_criteria = evtx_search.EvtxSearchCriteria(
            pattern_mode=pattern_mode_key, case_sensitive=case_sensitive,
            process_terms=evtx_process_terms, keyword_terms=evtx_keyword_terms,
            event_ids=evtx_event_ids, time_window=time_criteria.time_window,
        )

        if pf_criteria.is_empty() and evtx_criteria.is_empty() and not other_terms:
            QMessageBox.critical(self, "Nothing To Search", "Enter at least one search term, time window, or Event ID before running Deep Search.")
            return

        self.ds_cancel_event = threading.Event()
        self.ds_running = True
        self.ds_start_button.setEnabled(False)
        self.ds_cancel_button.setEnabled(True)
        self.ds_open_results_btn.setEnabled(False)
        self.ds_progress.setVisible(True)
        self.ds_status_label.setText("Running deep search...")
        self.ds_status_label.setStyleSheet("")
        self.ds_hitcount_label.setText("0 hit(s) so far")
        self.ds_log_console.clear()

        self._deep_search_thread = FunctionThread(
            run_deep_search_task, target_root, case_root, pf_criteria, evtx_criteria, other_terms,
            pattern_mode_key, case_sensitive, self.ds_search_target_disk_check.isChecked(), self.ds_cancel_event,
        )
        self._deep_search_thread.signals.log.connect(self._ds_log)
        self._deep_search_thread.signals.hitcount.connect(lambda n: self.ds_hitcount_label.setText(f"{n} hit(s) so far"))
        self._deep_search_thread.signals.finished.connect(self._on_deep_search_done)
        self._deep_search_thread.signals.error.connect(self._on_deep_search_error)
        self._deep_search_thread.start()

    def _cancel_deep_search(self):
        if self.ds_cancel_event:
            self.ds_cancel_event.set()
            self._ds_log("Cancellation requested - finishing current file and stopping...")

    def _on_deep_search_done(self, data: dict):
        self.last_case_root = data["case_root"]
        self.last_summary_path = os.path.join(data["case_root"], "07_Reports", "Investigation_Summary.txt")
        self.last_deep_search_run_dir = data["run_dir"]
        self.ds_hitcount_label.setText(f"{data['total_hits']} total hit(s)")
        self.ds_running = False
        self.ds_progress.setVisible(False)
        self.ds_start_button.setEnabled(True)
        self.ds_cancel_button.setEnabled(False)
        self.ds_status_label.setText("Deep search complete.")
        self.ds_status_label.setStyleSheet(f"color: {theme.SUCCESS};")
        self.ds_open_results_btn.setEnabled(True)
        self.ds_open_summary_btn.setEnabled(True)

    def _on_deep_search_error(self, message: str):
        self._ds_log(f"FATAL ERROR: {message}")
        self.ds_running = False
        self.ds_progress.setVisible(False)
        self.ds_start_button.setEnabled(True)
        self.ds_cancel_button.setEnabled(False)
        self.ds_status_label.setText("Deep search failed - see log.")
        self.ds_status_label.setStyleSheet(f"color: {theme.ERROR};")

    def _open_deep_results_folder(self):
        run_dir = getattr(self, "last_deep_search_run_dir", None)
        if run_dir and os.path.isdir(run_dir):
            os.startfile(run_dir)
        else:
            QMessageBox.critical(self, "Not Found", "Deep search results folder not found.")
