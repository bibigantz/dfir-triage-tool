"""
A small, hand-authored set of uniform line icons (24x24, 1.75px stroke,
round caps/joins - no fills, no gradients) rendered locally with QtSvg.
No external icon fonts, no CDN, no emoji-as-icon. Every icon shares the
same stroke weight and optical size so the UI reads as one system.
"""

from PySide6.QtCore import QByteArray, QSize, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_STROKE = 1.75

# Inner SVG markup only (no outer <svg> tag - that's added at render time so
# the stroke color can be swapped per use without redefining every icon).
_ICONS = {
    "drive": '<rect x="3" y="6" width="18" height="13" rx="2.2"/><line x1="3" y1="12.2" x2="21" y2="12.2"/><circle cx="7.2" cy="16.1" r="0.35" fill="{c}"/>',
    "folder": '<path d="M3 7.5a1.5 1.5 0 0 1 1.5-1.5h4.1l1.6 2H19a1.5 1.5 0 0 1 1.5 1.5v8A1.5 1.5 0 0 1 19 19H4.5A1.5 1.5 0 0 1 3 17.5Z"/>',
    "search": '<circle cx="10.5" cy="10.5" r="6.5"/><line x1="15.3" y1="15.3" x2="20.5" y2="20.5"/>',
    "filter": '<path d="M4 5h16l-6 7.2V18l-4 2v-7.8Z"/>',
    "clock": '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    "shield": '<path d="M12 3.5 19 6v5.3c0 4.3-3 7-7 9.2-4-2.2-7-4.9-7-9.2V6Z"/>',
    "shield-check": '<path d="M12 3.5 19 6v5.3c0 4.3-3 7-7 9.2-4-2.2-7-4.9-7-9.2V6Z"/><path d="M9 12l2 2 4-4.3"/>',
    "alert-triangle": '<path d="M12 4 21.5 20h-19Z"/><line x1="12" y1="10" x2="12" y2="14.5"/><circle cx="12" cy="17.2" r="0.4" fill="{c}"/>',
    "check-circle": '<circle cx="12" cy="12" r="8.5"/><path d="M8.2 12.3l2.6 2.6 5-5.6"/>',
    "x-circle": '<circle cx="12" cy="12" r="8.5"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/>',
    "info": '<circle cx="12" cy="12" r="8.5"/><line x1="12" y1="11" x2="12" y2="16"/><circle cx="12" cy="8" r="0.4" fill="{c}"/>',
    "download": '<path d="M12 4v10.5"/><path d="M8 11.5 12 15.5 16 11.5"/><path d="M5 18.5h14"/>',
    "upload": '<path d="M12 15.5V5"/><path d="M8 8.5 12 4.5 16 8.5"/><path d="M5 18.5h14"/>',
    "terminal": '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M7 9.5 10.5 12 7 14.5"/><line x1="12.5" y1="14.5" x2="17" y2="14.5"/>',
    "file-text": '<path d="M7 3.5h7l4 4V20a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1Z"/><line x1="9" y1="12" x2="15" y2="12"/><line x1="9" y1="15.5" x2="15" y2="15.5"/>',
    "copy": '<rect x="4.5" y="4.5" width="12" height="12" rx="1.8"/><path d="M8.5 19.5h11v-11"/>',
    "refresh": '<path d="M5 12a7 7 0 0 1 11.6-5.2M19 12a7 7 0 0 1-11.6 5.2"/><path d="M16.2 4.8V8h-3.2"/><path d="M7.8 19.2V16H11"/>',
    "play": '<path d="M7 5.5v13l11-6.5Z"/>',
    "stop": '<rect x="6" y="6" width="12" height="12" rx="2"/>',
    "chevron-right": '<path d="M9 5.5 15.5 12 9 18.5"/>',
    "sliders": '<line x1="5" y1="6" x2="19" y2="6"/><line x1="5" y1="12" x2="19" y2="12"/><line x1="5" y1="18" x2="19" y2="18"/><circle cx="9" cy="6" r="1.6" fill="{c}"/><circle cx="15" cy="12" r="1.6" fill="{c}"/><circle cx="11" cy="18" r="1.6" fill="{c}"/>',
    "database": '<ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6"/><path d="M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>',
    "activity": '<path d="M3.5 12h4l2-6 5 12 2-6h4"/>',
    "usb": '<circle cx="8" cy="12" r="2.3"/><path d="M10.2 12h4.3"/><path d="M14.5 7.5v9"/><path d="M14.5 7.5 17.5 5"/><path d="M14.5 16.5 17.5 19"/><circle cx="17.7" cy="4.6" r="0.9" fill="{c}"/><circle cx="17.7" cy="19.4" r="0.9" fill="{c}"/>',
    "link": '<path d="M9.5 14.5 14.5 9.5"/><path d="M11 7.5 13.3 5.2a3.3 3.3 0 0 1 4.6 4.6L15.6 12"/><path d="M13 16.5l-2.3 2.3a3.3 3.3 0 0 1-4.6-4.6L8.4 12"/>',
    "grid": '<rect x="3.5" y="3.5" width="7.5" height="7.5" rx="1.3"/><rect x="13" y="3.5" width="7.5" height="7.5" rx="1.3"/><rect x="3.5" y="13" width="7.5" height="7.5" rx="1.3"/><rect x="13" y="13" width="7.5" height="7.5" rx="1.3"/>',
    "cancel": '<circle cx="12" cy="12" r="8.5"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/>',
}

_SVG_TEMPLATE = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" '
    'fill="none" stroke="{c}" stroke-width="{w}" '
    'stroke-linecap="round" stroke-linejoin="round">{body}</svg>'
)


def svg_markup(name: str, color: str, stroke_width: float = _STROKE) -> str:
    body = _ICONS.get(name, _ICONS["info"]).format(c=color)
    return _SVG_TEMPLATE.format(c=color, w=stroke_width, body=body)


def icon(name: str, color: str, size: int = 18) -> QIcon:
    markup = svg_markup(name, color)
    renderer = QSvgRenderer(QByteArray(markup.encode("utf-8")))
    pixmap = QPixmap(QSize(size, size))
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    return QIcon(pixmap)


def pixmap(name: str, color: str, size: int = 18) -> QPixmap:
    markup = svg_markup(name, color)
    renderer = QSvgRenderer(QByteArray(markup.encode("utf-8")))
    pm = QPixmap(QSize(size, size))
    pm.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pm)
    renderer.render(painter)
    painter.end()
    return pm
