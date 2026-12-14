"""PySide6 application entrypoint."""

import sys

from PySide6.QtWidgets import QApplication

from . import theme
from .main_window import MainWindow


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(theme.base_font())
    app.setStyleSheet(theme.build_stylesheet())

    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
