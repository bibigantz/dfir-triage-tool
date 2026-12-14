"""One-off script: renders the app icon (SVG -> PNG via QtSvg -> multi-res .ico via Pillow)."""
import sys
import os

from PySide6.QtCore import QByteArray, QSize, Qt
from PySide6.QtGui import QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication

ACCENT = "#3451B2"
ACCENT_DARK = "#233670"

SVG = f"""
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <rect x="6" y="6" width="244" height="244" rx="56" fill="{ACCENT}"/>
  <rect x="6" y="6" width="244" height="244" rx="56" fill="none" stroke="{ACCENT_DARK}" stroke-width="2"/>
  <rect x="54" y="70" width="140" height="108" rx="20" fill="none" stroke="#FFFFFF" stroke-width="15" stroke-linejoin="round"/>
  <line x1="54" y1="126" x2="194" y2="126" stroke="#FFFFFF" stroke-width="12" stroke-linecap="round"/>
  <circle cx="78" cy="153" r="5.5" fill="#FFFFFF"/>
  <circle cx="176" cy="172" r="38" fill="{ACCENT}" stroke="#FFFFFF" stroke-width="14"/>
  <line x1="202" y1="198" x2="226" y2="222" stroke="#FFFFFF" stroke-width="16" stroke-linecap="round"/>
</svg>
"""

def main():
    app = QApplication.instance() or QApplication(sys.argv)
    renderer = QSvgRenderer(QByteArray(SVG.encode("utf-8")))

    out_dir = os.path.join(os.path.dirname(__file__), "dfir_tool", "ui", "assets")
    os.makedirs(out_dir, exist_ok=True)

    sizes = [16, 24, 32, 48, 64, 128, 256]
    pngs = []
    for size in sizes:
        pm = QPixmap(QSize(size, size))
        pm.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pm)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        renderer.render(painter)
        painter.end()
        path = os.path.join(out_dir, f"icon_{size}.png")
        pm.save(path)
        pngs.append(path)

    # Largest PNG as the canonical source image, also used directly by the app at runtime.
    largest = os.path.join(out_dir, "icon_256.png")
    final_png = os.path.join(out_dir, "icon.png")
    os.replace(largest, final_png)

    from PIL import Image

    base = Image.open(final_png).convert("RGBA")
    ico_path = os.path.join(out_dir, "icon.ico")
    ico_sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    base.save(ico_path, format="ICO", sizes=ico_sizes)

    for size in sizes:
        if size != 256:
            os.remove(os.path.join(out_dir, f"icon_{size}.png"))

    print("Wrote:", final_png)
    print("Wrote:", ico_path)


if __name__ == "__main__":
    main()
