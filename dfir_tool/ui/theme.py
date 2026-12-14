"""
Design tokens and the single global stylesheet for the triage tool's UI.

Strict light mode, Apple-influenced: an off-white canvas, pure-white
elevated "card" surfaces, hairline 1px borders instead of drop shadows,
one deliberate accent color, and muted (not neon) semantic status colors.
Spacing follows a 4px grid. No CDN assets, no dark mode - everything here
is local Qt stylesheet text and a handful of hand-authored SVG icons.
"""

from PySide6.QtGui import QFont

# ---------------------------------------------------------------------------
# Color tokens
# ---------------------------------------------------------------------------
CANVAS = "#F5F5F7"
SURFACE = "#FFFFFF"
SURFACE_SUNKEN = "#FAFAFB"
BORDER = "#E3E3E7"
BORDER_STRONG = "#D4D4D9"

TEXT_PRIMARY = "#1D1D1F"
TEXT_SECONDARY = "#6E6E73"
TEXT_TERTIARY = "#A1A1A6"
TEXT_ON_ACCENT = "#FFFFFF"

ACCENT = "#3451B2"
ACCENT_HOVER = "#2B4291"
ACCENT_PRESSED = "#233670"
ACCENT_SOFT = "#EEF1FB"
ACCENT_SOFT_BORDER = "#D6DDF5"

SUCCESS = "#1E8E5A"
SUCCESS_BG = "#EAF7F0"
SUCCESS_BORDER = "#CFEBDC"

WARNING = "#9A6A00"
WARNING_BG = "#FBF3E0"
WARNING_BORDER = "#F0E0B8"

ERROR = "#C23B3B"
ERROR_BG = "#FCECEC"
ERROR_BORDER = "#F4D2D2"

# ---------------------------------------------------------------------------
# Typography
# ---------------------------------------------------------------------------
FONT_FAMILY = "Segoe UI"
MONO_FONT_FAMILY = "Consolas"

FONT_SIZE_TITLE = 20
FONT_SIZE_SECTION = 13
FONT_SIZE_BODY = 10.5
FONT_SIZE_SMALL = 9
FONT_SIZE_MONO = 9.5

# ---------------------------------------------------------------------------
# Spacing / radius (4px grid)
# ---------------------------------------------------------------------------
SP_1 = 4
SP_2 = 8
SP_3 = 12
SP_4 = 16
SP_5 = 20
SP_6 = 24
SP_8 = 32

RADIUS_CARD = 12
RADIUS_CONTROL = 7
RADIUS_PILL = 999


def base_font() -> QFont:
    f = QFont(FONT_FAMILY, int(FONT_SIZE_BODY))
    return f


def mono_font(size: float = FONT_SIZE_MONO) -> QFont:
    f = QFont(MONO_FONT_FAMILY, int(size))
    f.setStyleHint(QFont.StyleHint.Monospace)
    return f


def build_stylesheet() -> str:
    return f"""
QWidget {{
    background-color: {CANVAS};
    color: {TEXT_PRIMARY};
    font-family: "{FONT_FAMILY}";
    font-size: {FONT_SIZE_BODY}pt;
}}

QMainWindow, #Canvas {{
    background-color: {CANVAS};
}}

/* ---- Sidebar ---- */
#Sidebar {{
    background-color: {SURFACE};
    border-right: 1px solid {BORDER};
}}
#SidebarTitle {{
    color: {TEXT_PRIMARY};
    font-size: 14pt;
    font-weight: 600;
    padding: {SP_4}px {SP_4}px 0px {SP_4}px;
}}
#SidebarSubtitle {{
    color: {TEXT_SECONDARY};
    font-size: {FONT_SIZE_SMALL}pt;
    padding: 0px {SP_4}px {SP_4}px {SP_4}px;
}}
QPushButton#NavButton {{
    background-color: transparent;
    color: {TEXT_SECONDARY};
    border: none;
    border-radius: {RADIUS_CONTROL}px;
    text-align: left;
    padding: 9px {SP_3}px;
    margin: 2px {SP_2}px;
    font-size: {FONT_SIZE_SECTION}pt;
    font-weight: 500;
}}
QPushButton#NavButton:hover {{
    background-color: {SURFACE_SUNKEN};
    color: {TEXT_PRIMARY};
}}
QPushButton#NavButton:checked {{
    background-color: {ACCENT_SOFT};
    color: {ACCENT};
    font-weight: 600;
}}

/* ---- Cards ---- */
QFrame#Card {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: {RADIUS_CARD}px;
}}
QFrame#StatTile {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: {RADIUS_CARD}px;
}}

/* ---- Labels ---- */
QLabel#PageTitle {{
    color: {TEXT_PRIMARY};
    font-size: {FONT_SIZE_TITLE}pt;
    font-weight: 600;
}}
QLabel#PageSubtitle {{
    color: {TEXT_SECONDARY};
    font-size: {FONT_SIZE_BODY}pt;
}}
QLabel#SectionTitle {{
    color: {TEXT_PRIMARY};
    font-size: {FONT_SIZE_SECTION}pt;
    font-weight: 600;
}}
QLabel#Muted {{
    color: {TEXT_SECONDARY};
    font-size: {FONT_SIZE_SMALL}pt;
}}
QLabel#FieldLabel {{
    color: {TEXT_SECONDARY};
    font-size: {FONT_SIZE_SMALL}pt;
    font-weight: 600;
}}
QLabel#StatValue {{
    color: {TEXT_PRIMARY};
    font-size: 19pt;
    font-weight: 600;
}}
QLabel#StatLabel {{
    color: {TEXT_SECONDARY};
    font-size: {FONT_SIZE_SMALL}pt;
    font-weight: 600;
}}
QLabel#Mono {{
    font-family: "{MONO_FONT_FAMILY}";
    font-size: {FONT_SIZE_MONO}pt;
    color: {TEXT_PRIMARY};
    background-color: {SURFACE_SUNKEN};
    border: 1px solid {BORDER};
    border-radius: {RADIUS_CONTROL}px;
    padding: 4px 8px;
}}

/* ---- Badges ---- */
QLabel[badge="success"] {{
    color: {SUCCESS}; background-color: {SUCCESS_BG};
    border: 1px solid {SUCCESS_BORDER}; border-radius: {RADIUS_PILL}px;
    padding: 2px 10px; font-size: {FONT_SIZE_SMALL}pt; font-weight: 600;
}}
QLabel[badge="warning"] {{
    color: {WARNING}; background-color: {WARNING_BG};
    border: 1px solid {WARNING_BORDER}; border-radius: {RADIUS_PILL}px;
    padding: 2px 10px; font-size: {FONT_SIZE_SMALL}pt; font-weight: 600;
}}
QLabel[badge="error"] {{
    color: {ERROR}; background-color: {ERROR_BG};
    border: 1px solid {ERROR_BORDER}; border-radius: {RADIUS_PILL}px;
    padding: 2px 10px; font-size: {FONT_SIZE_SMALL}pt; font-weight: 600;
}}
QLabel[badge="neutral"] {{
    color: {TEXT_SECONDARY}; background-color: {SURFACE_SUNKEN};
    border: 1px solid {BORDER}; border-radius: {RADIUS_PILL}px;
    padding: 2px 10px; font-size: {FONT_SIZE_SMALL}pt; font-weight: 600;
}}

/* ---- Buttons ---- */
QPushButton {{
    border-radius: {RADIUS_CONTROL}px;
    padding: 7px 14px;
    font-size: {FONT_SIZE_BODY}pt;
    font-weight: 600;
}}
QPushButton#Primary {{
    background-color: {ACCENT};
    color: {TEXT_ON_ACCENT};
    border: 1px solid {ACCENT};
}}
QPushButton#Primary:hover {{ background-color: {ACCENT_HOVER}; }}
QPushButton#Primary:pressed {{ background-color: {ACCENT_PRESSED}; }}
QPushButton#Primary:disabled {{ background-color: #B9C2E8; border-color: #B9C2E8; color: #F2F4FC; }}

QPushButton#Secondary {{
    background-color: {SURFACE};
    color: {TEXT_PRIMARY};
    border: 1px solid {BORDER_STRONG};
}}
QPushButton#Secondary:hover {{ background-color: {SURFACE_SUNKEN}; }}
QPushButton#Secondary:pressed {{ background-color: {BORDER}; }}
QPushButton#Secondary:disabled {{ color: {TEXT_TERTIARY}; border-color: {BORDER}; }}

QPushButton#Danger {{
    background-color: {SURFACE};
    color: {ERROR};
    border: 1px solid {ERROR_BORDER};
}}
QPushButton#Danger:hover {{ background-color: {ERROR_BG}; }}
QPushButton#Danger:disabled {{ color: {TEXT_TERTIARY}; border-color: {BORDER}; }}

QPushButton#Ghost {{
    background-color: transparent;
    color: {ACCENT};
    border: none;
    padding: 4px 6px;
    font-weight: 600;
    font-size: {FONT_SIZE_SMALL}pt;
}}
QPushButton#Ghost:hover {{ color: {ACCENT_HOVER}; text-decoration: underline; }}

/* ---- Inputs ---- */
QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QDateEdit, QTimeEdit, QSpinBox, QDoubleSpinBox {{
    background-color: {SURFACE};
    border: 1px solid {BORDER_STRONG};
    border-radius: {RADIUS_CONTROL}px;
    padding: 6px 8px;
    selection-background-color: {ACCENT_SOFT};
    selection-color: {TEXT_PRIMARY};
}}
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QDateEdit:focus, QTimeEdit:focus {{
    border: 1px solid {ACCENT};
}}
QLineEdit:disabled, QTextEdit:disabled {{
    background-color: {SURFACE_SUNKEN};
    color: {TEXT_TERTIARY};
}}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{
    background-color: {SURFACE};
    border: 1px solid {BORDER_STRONG};
    selection-background-color: {ACCENT_SOFT};
    selection-color: {TEXT_PRIMARY};
    outline: none;
}}

/* ---- Checkboxes / radio ---- */
QCheckBox, QRadioButton {{
    spacing: 8px;
    font-size: {FONT_SIZE_BODY}pt;
}}
QCheckBox::indicator, QRadioButton::indicator {{
    width: 16px; height: 16px;
    border: 1px solid {BORDER_STRONG};
    background-color: {SURFACE};
}}
QCheckBox::indicator {{ border-radius: 4px; }}
QRadioButton::indicator {{ border-radius: 8px; }}
QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
    background-color: {ACCENT};
    border: 1px solid {ACCENT};
}}
QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {ACCENT}; }}

/* ---- Lists / trees / tables ---- */
QTreeWidget, QTableWidget, QListWidget {{
    background-color: {SURFACE};
    border: 1px solid {BORDER};
    border-radius: {RADIUS_CONTROL}px;
    gridline-color: {BORDER};
    alternate-background-color: {SURFACE_SUNKEN};
    outline: none;
}}
QHeaderView::section {{
    background-color: {SURFACE_SUNKEN};
    color: {TEXT_SECONDARY};
    border: none;
    border-bottom: 1px solid {BORDER};
    padding: 6px 8px;
    font-size: {FONT_SIZE_SMALL}pt;
    font-weight: 600;
}}
QTreeWidget::item, QTableWidget::item {{ padding: 4px; }}
QTreeWidget::item:selected, QTableWidget::item:selected {{
    background-color: {ACCENT_SOFT};
    color: {TEXT_PRIMARY};
}}

/* ---- Progress bar ---- */
QProgressBar {{
    background-color: {SURFACE_SUNKEN};
    border: 1px solid {BORDER};
    border-radius: {RADIUS_CONTROL}px;
    text-align: center;
    color: {TEXT_SECONDARY};
    font-size: {FONT_SIZE_SMALL}pt;
    height: 10px;
}}
QProgressBar::chunk {{
    background-color: {ACCENT};
    border-radius: {RADIUS_CONTROL}px;
}}

/* ---- Scrollbars ---- */
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 0px;
}}
QScrollBar::handle:vertical {{
    background: {BORDER_STRONG};
    border-radius: 5px;
    min-height: 24px;
}}
QScrollBar::handle:vertical:hover {{ background: {TEXT_TERTIARY}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; }}
QScrollBar::handle:horizontal {{ background: {BORDER_STRONG}; border-radius: 5px; min-width: 24px; }}

/* ---- Group separators ---- */
QFrame#HairlineSeparator {{
    background-color: {BORDER};
    max-height: 1px;
    min-height: 1px;
    border: none;
}}

/* ---- Log console ---- */
QPlainTextEdit#Console {{
    background-color: #1A1B1E;
    color: #D7E1EE;
    border: 1px solid #2B2D33;
    border-radius: {RADIUS_CONTROL}px;
    font-family: "{MONO_FONT_FAMILY}";
    font-size: {FONT_SIZE_MONO}pt;
}}

QScrollArea {{ border: none; background: transparent; }}
"""
