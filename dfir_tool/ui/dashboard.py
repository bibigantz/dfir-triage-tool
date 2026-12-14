"""
Results Dashboard - a scannable, copy-friendly view of a case's findings,
in addition to (never instead of) the plain-text Investigation_Summary.txt
report that every run still produces. Populated either straight from a
run that just finished (richest view) or by re-reading an existing case's
Collection_Manifest.csv / Investigation_Summary.txt from disk.
"""

import csv
import os
import subprocess

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from . import theme, widgets
from ..disk_utils import format_bytes


class DashboardPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.case_root = None
        self.summary_path = None
        self.summary_text = ""

        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(16)

        header_row = QHBoxLayout()
        header_row.addWidget(widgets.page_title("Results Dashboard"))
        header_row.addStretch(1)
        self.open_case_btn = widgets.secondary_button("Open Existing Case...", "folder")
        self.open_case_btn.clicked.connect(self._browse_existing_case)
        header_row.addWidget(self.open_case_btn)
        outer.addLayout(header_row)
        outer.addWidget(widgets.page_subtitle("A pretty, scannable view of the latest run - everything here also lives in Investigation_Summary.txt."))

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll, 1)

        self.content = QWidget()
        self.content_layout = QVBoxLayout(self.content)
        self.content_layout.setContentsMargins(0, 0, 4, 0)
        self.content_layout.setSpacing(16)
        scroll.setWidget(self.content)

        self.empty_label = widgets.muted("No case loaded yet. Run a collection (tab 4) or click \"Open Existing Case...\" above.")
        self.content_layout.addWidget(self.empty_label)
        self.content_layout.addStretch(1)

    # ------------------------------------------------------------------
    def _clear(self):
        while self.content_layout.count():
            item = self.content_layout.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()

    def _copy(self, text: str, what: str):
        QApplication.clipboard().setText(text)
        QMessageBox.information(self, "Copied", f"{what} copied to clipboard.")

    # ------------------------------------------------------------------
    def populate_from_run(self, data: dict):
        self.case_root = data["case_root"]
        self.summary_path = data["summary_path"]
        self.summary_text = data["summary_text"]

        result = data["result"]
        match_result = data.get("match_result")
        detected_av = data.get("detected_av") or []
        criteria = data.get("criteria")
        duration = data["finished_at"] - data["started_at"]

        self._clear()

        self.content_layout.addWidget(self._build_header_card(
            case_id=data.get("case_id") or "(not specified)",
            examiner=data.get("examiner") or "(not specified)",
            profile=data.get("profile_name", ""),
            target=data.get("target_root", ""),
            case_root=self.case_root,
            started=data["started_at"].strftime("%Y-%m-%d %H:%M:%S UTC"),
            finished=data["finished_at"].strftime("%Y-%m-%d %H:%M:%S UTC"),
            duration=str(duration).split(".")[0],
        ))

        matched_count = len(match_result.matched) if match_result else 0
        self.content_layout.addWidget(self._build_stats_row(result, matched_count))

        if detected_av:
            self.content_layout.addWidget(self._build_av_card(detected_av))

        if match_result and criteria and not criteria.is_empty():
            self.content_layout.addWidget(self._build_match_card(match_result))

        self.content_layout.addWidget(self._build_report_card())
        self.content_layout.addStretch(1)

    def populate_from_disk(self, case_root: str):
        reports_dir = os.path.join(case_root, "07_Reports")
        summary_path = os.path.join(reports_dir, "Investigation_Summary.txt")
        manifest_path = os.path.join(reports_dir, "Collection_Manifest.csv")

        if not os.path.isfile(summary_path):
            QMessageBox.warning(self, "Not Found", "No Investigation_Summary.txt found in that case folder's 07_Reports\\ subfolder.")
            return

        self.case_root = case_root
        self.summary_path = summary_path
        with open(summary_path, "r", encoding="ascii", errors="replace") as f:
            self.summary_text = f.read()

        rows = []
        if os.path.isfile(manifest_path):
            with open(manifest_path, newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))

        self._clear()
        self.content_layout.addWidget(self._build_header_card(
            case_id="(loaded from disk)",
            examiner="(see Investigation_Summary.txt)",
            profile="(see Investigation_Summary.txt)",
            target="(see Investigation_Summary.txt)",
            case_root=case_root,
            started="-",
            finished="-",
            duration="-",
        ))
        if rows:
            self.content_layout.addWidget(self._build_stats_row_from_rows(rows))
        self.content_layout.addWidget(self._build_report_card())
        self.content_layout.addStretch(1)

    def _browse_existing_case(self):
        path = QFileDialog.getExistingDirectory(self, "Select an existing case folder")
        if path:
            self.populate_from_disk(path)

    # ------------------------------------------------------------------
    def _kv_row(self, label: str, value: str) -> QWidget:
        row = QWidget()
        lay = QHBoxLayout(row)
        lay.setContentsMargins(0, 0, 0, 0)
        lbl = QLabel(label)
        lbl.setObjectName("FieldLabel")
        lbl.setFixedWidth(130)
        lay.addWidget(lbl)
        val = QLabel(value)
        val.setWordWrap(True)
        val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        lay.addWidget(val, 1)
        return row

    def _build_header_card(self, case_id, profile, target, case_root, started, finished, duration, examiner="(not specified)") -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)

        top = QHBoxLayout()
        top.addWidget(widgets.section_title(f"Case: {case_id}", "file-text"))
        top.addStretch(1)
        copy_btn = widgets.ghost_button("Copy Case Info")
        copy_text = f"Case ID: {case_id}\nExaminer: {examiner}\nProfile: {profile}\nTarget: {target}\nCase Folder: {case_root}\nStarted: {started}\nFinished: {finished}\nDuration: {duration}"
        copy_btn.clicked.connect(lambda: self._copy(copy_text, "Case info"))
        top.addWidget(copy_btn)
        lay.addLayout(top)
        lay.addWidget(widgets.hairline())
        lay.addWidget(self._kv_row("Examiner / Analyst", examiner))

        lay.addWidget(self._kv_row("Incident Profile", profile))
        lay.addWidget(self._kv_row("Target Disk", target))
        lay.addWidget(self._kv_row("Case Folder", case_root))
        lay.addWidget(self._kv_row("Started", started))
        lay.addWidget(self._kv_row("Finished", finished))
        lay.addWidget(self._kv_row("Duration", duration))
        return c

    def _build_stats_row(self, result, matched_count) -> QWidget:
        wrap = QWidget()
        row = QHBoxLayout(wrap)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)
        tiles = [
            widgets.StatTile("Files Collected", str(result.ok_count), "download"),
            widgets.StatTile("Errors", str(result.error_count), "alert-triangle"),
            widgets.StatTile("Duplicates Skipped", str(result.duplicate_count), "copy"),
            widgets.StatTile("Total Data", format_bytes(result.total_bytes), "database"),
            widgets.StatTile("Matched Findings", str(matched_count), "search"),
        ]
        if result.error_count:
            tiles[1].set_value(str(result.error_count), theme.ERROR)
        if matched_count:
            tiles[4].set_value(str(matched_count), theme.ACCENT)
        for t in tiles:
            row.addWidget(t)
        return wrap

    def _build_stats_row_from_rows(self, rows) -> QWidget:
        ok = sum(1 for r in rows if r.get("status") == "OK")
        err = sum(1 for r in rows if r.get("status") == "ERROR")
        dup = sum(1 for r in rows if r.get("status") == "DUPLICATE")
        total_bytes = sum(int(r["size_bytes"]) for r in rows if r.get("size_bytes", "").isdigit())
        wrap = QWidget()
        row = QHBoxLayout(wrap)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)
        for tile in (
            widgets.StatTile("Files Collected", str(ok), "download"),
            widgets.StatTile("Errors", str(err), "alert-triangle"),
            widgets.StatTile("Duplicates Skipped", str(dup), "copy"),
            widgets.StatTile("Total Data", format_bytes(total_bytes), "database"),
        ):
            row.addWidget(tile)
        return wrap

    def _build_av_card(self, detected_av) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(8)
        lay.addWidget(widgets.section_title("Detected AV / EDR Products", "shield-check"))
        lay.addWidget(widgets.hairline())
        for prod in detected_av:
            row = QHBoxLayout()
            row.addWidget(widgets.badge(prod.vendor, "success"))
            if prod.existing_quarantine_paths:
                row.addWidget(widgets.muted(f"Quarantine collected: {', '.join(prod.existing_quarantine_paths)}"))
            row.addStretch(1)
            lay.addLayout(row)
        return c

    def _build_match_card(self, match_result) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        top = QHBoxLayout()
        top.addWidget(widgets.section_title("Match & Hit Summary", "filter"))
        top.addStretch(1)
        if match_result.correlated_files:
            top.addWidget(widgets.badge(f"{len(match_result.correlated_files)} cross-correlation alert(s)", "error"))
        lay.addLayout(top)
        lay.addWidget(widgets.hairline())

        if match_result.term_hit_counts:
            table = QTableWidget(len(match_result.term_hit_counts), 2)
            table.setHorizontalHeaderLabels(["Term", "Hits"])
            table.horizontalHeader().setStretchLastSection(False)
            table.horizontalHeader().setSectionResizeMode(0, table.horizontalHeader().ResizeMode.Stretch)
            table.verticalHeader().setVisible(False)
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setMaximumHeight(28 * min(len(match_result.term_hit_counts), 6) + 36)
            for i, (term, count) in enumerate(sorted(match_result.term_hit_counts.items(), key=lambda kv: -kv[1])):
                table.setItem(i, 0, QTableWidgetItem(term))
                count_item = QTableWidgetItem(str(count))
                count_item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                table.setItem(i, 1, count_item)
            lay.addWidget(table)

        if match_result.matched:
            lay.addWidget(widgets.field_label(f"TOP MATCHING PATHS (of {len(match_result.matched)})"))
            shown = match_result.matched[:15]
            for mr in shown:
                row = QHBoxLayout()
                path_lbl = widgets.mono_label(mr.row.source_path)
                row.addWidget(path_lbl, 1)
                copy_btn = widgets.ghost_button("Copy")
                copy_btn.clicked.connect(lambda _=False, p=mr.row.source_path: self._copy(p, "Path"))
                row.addWidget(copy_btn)
                lay.addLayout(row)
            if len(match_result.matched) > len(shown):
                lay.addWidget(widgets.muted(f"...and {len(match_result.matched) - len(shown)} more. See Matched_Findings/ and the manifest."))

        if match_result.correlated_files:
            lay.addWidget(widgets.field_label("CROSS-CORRELATION ALERT"))
            for p in match_result.correlated_files:
                lay.addWidget(widgets.mono_label(p))

        return c

    def _build_report_card(self) -> QWidget:
        c = widgets.card()
        lay = QVBoxLayout(c)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        top = QHBoxLayout()
        top.addWidget(widgets.section_title("Full Report (Investigation_Summary.txt)", "file-text"))
        top.addStretch(1)
        copy_btn = widgets.secondary_button("Copy Full Report", "copy")
        copy_btn.clicked.connect(lambda: self._copy(self.summary_text, "Full report"))
        top.addWidget(copy_btn)
        notepad_btn = widgets.secondary_button("Open in Notepad", "file-text")
        notepad_btn.clicked.connect(self._open_in_notepad)
        top.addWidget(notepad_btn)
        folder_btn = widgets.secondary_button("Open Case Folder", "folder")
        folder_btn.clicked.connect(self._open_case_folder)
        top.addWidget(folder_btn)
        lay.addLayout(top)

        text_box = QPlainTextEdit()
        text_box.setObjectName("Console")
        text_box.setStyleSheet(f"QPlainTextEdit#Console {{ background-color: {theme.SURFACE_SUNKEN}; color: {theme.TEXT_PRIMARY}; border: 1px solid {theme.BORDER}; }}")
        text_box.setPlainText(self.summary_text)
        text_box.setReadOnly(True)
        text_box.setMinimumHeight(360)
        lay.addWidget(text_box)
        return c

    def _open_in_notepad(self):
        if self.summary_path and os.path.isfile(self.summary_path):
            subprocess.Popen(["notepad.exe", self.summary_path])
        else:
            QMessageBox.warning(self, "Not Found", "Summary report not found.")

    def _open_case_folder(self):
        if self.case_root and os.path.isdir(self.case_root):
            os.startfile(self.case_root)
        else:
            QMessageBox.warning(self, "Not Found", "Case folder not found.")
