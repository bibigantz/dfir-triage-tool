"""PySide6 application entrypoint."""

import sys

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from . import resources, theme
from .main_window import MainWindow


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(theme.base_font())
    app.setStyleSheet(theme.build_stylesheet())

    icon = QIcon(resources.asset_path("icon.png"))
    app.setWindowIcon(icon)

    window = MainWindow()
    window.setWindowIcon(icon)
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
