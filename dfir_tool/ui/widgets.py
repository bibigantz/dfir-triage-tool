"""Small, reusable presentation widgets shared across every page."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from . import icons as icon_mod
from . import theme


def esc(text: str) -> str:
    """Escapes '&' for any clickable widget (QPushButton/QRadioButton/QCheckBox
    etc.) - Qt otherwise treats a single '&' as a mnemonic marker and eats it,
    e.g. "Target & Case" would render as "Target Case" with a mangled underline."""
    return text.replace("&", "&&")


def card(parent=None) -> QFrame:
    f = QFrame(parent)
    f.setObjectName("Card")
    return f


def hairline() -> QFrame:
    f = QFrame()
    f.setObjectName("HairlineSeparator")
    f.setFrameShape(QFrame.Shape.NoFrame)
    return f


def page_title(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("PageTitle")
    return lbl


def page_subtitle(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("PageSubtitle")
    lbl.setWordWrap(True)
    return lbl


def section_title(text: str, icon_name: str = None) -> QWidget:
    wrap = QWidget()
    row = QHBoxLayout(wrap)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(8)
    if icon_name:
        ic = QLabel()
        ic.setPixmap(icon_mod.pixmap(icon_name, theme.ACCENT, 16))
        row.addWidget(ic)
    lbl = QLabel(text)
    lbl.setObjectName("SectionTitle")
    row.addWidget(lbl)
    row.addStretch(1)
    return wrap


def field_label(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("FieldLabel")
    return lbl


def muted(text: str) -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("Muted")
    lbl.setWordWrap(True)
    return lbl


def inline_muted(text: str) -> QLabel:
    """Short, single-line caption meant to sit inline in a horizontal row
    (e.g. 'TZ Offset:') - no word-wrap, since wrapping a short label inside
    a tight QHBoxLayout can make Qt shrink it to one word per line."""
    lbl = QLabel(text)
    lbl.setObjectName("Muted")
    lbl.setWordWrap(False)
    return lbl


def mono_label(text: str = "") -> QLabel:
    lbl = QLabel(text)
    lbl.setObjectName("Mono")
    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    lbl.setWordWrap(True)
    return lbl


def badge(text: str, kind: str = "neutral") -> QLabel:
    lbl = QLabel(text)
    lbl.setProperty("badge", kind)
    return lbl


def primary_button(text: str, icon_name: str = None) -> QPushButton:
    btn = QPushButton(esc(text))
    btn.setObjectName("Primary")
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        btn.setIcon(icon_mod.icon(icon_name, theme.TEXT_ON_ACCENT, 16))
    return btn


def secondary_button(text: str, icon_name: str = None) -> QPushButton:
    btn = QPushButton(esc(text))
    btn.setObjectName("Secondary")
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        btn.setIcon(icon_mod.icon(icon_name, theme.TEXT_PRIMARY, 16))
    return btn


def danger_button(text: str, icon_name: str = None) -> QPushButton:
    btn = QPushButton(esc(text))
    btn.setObjectName("Danger")
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if icon_name:
        btn.setIcon(icon_mod.icon(icon_name, theme.ERROR, 16))
    return btn


def ghost_button(text: str) -> QPushButton:
    btn = QPushButton(esc(text))
    btn.setObjectName("Ghost")
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    return btn


class StatTile(QFrame):
    """A small KPI card: big number + muted caption, optional status color."""

    def __init__(self, caption: str, value: str = "0", icon_name: str = None, parent=None):
        super().__init__(parent)
        self.setObjectName("StatTile")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(2)

        top = QHBoxLayout()
        top.setContentsMargins(0, 0, 0, 0)
        if icon_name:
            ic = QLabel()
            ic.setPixmap(icon_mod.pixmap(icon_name, theme.TEXT_SECONDARY, 15))
            top.addWidget(ic)
        top.addStretch(1)
        outer.addLayout(top)

        self.value_label = QLabel(value)
        self.value_label.setObjectName("StatValue")
        self.value_label.setProperty("tabularNums", True)
        outer.addWidget(self.value_label)

        caption_label = QLabel(caption)
        caption_label.setObjectName("StatLabel")
        outer.addWidget(caption_label)

    def set_value(self, value: str, color: str = None):
        self.value_label.setText(value)
        if color:
            self.value_label.setStyleSheet(f"color: {color};")
        else:
            self.value_label.setStyleSheet("")


def icon_label(icon_name: str, color: str, size: int = 15) -> QLabel:
    lbl = QLabel()
    lbl.setPixmap(icon_mod.pixmap(icon_name, color, size))
    return lbl
