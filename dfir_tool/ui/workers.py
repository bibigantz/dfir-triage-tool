"""
Generic Qt background-thread runner. Keeps every long-running backend call
(collection, Sysinternals, deep search, export) off the GUI thread without
any triage logic living here - task functions (in tasks.py) do the real
work and are plain, UI-framework-agnostic functions that happen to accept
a small `signals` object for progress reporting.
"""

from PySide6.QtCore import QObject, QThread, Signal


class WorkerSignals(QObject):
    log = Signal(str)
    hitcount = Signal(int)
    finished = Signal(object)
    error = Signal(str)


class FunctionThread(QThread):
    """Runs `fn(signals, *args, **kwargs)` on a background thread."""

    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self._fn = fn
        self._args = args
        self._kwargs = kwargs
        self.signals = WorkerSignals()

    def run(self):
        try:
            result = self._fn(self.signals, *self._args, **self._kwargs)
            self.signals.finished.emit(result)
        except Exception as exc:  # noqa: BLE001 - last-resort guard for a background thread
            self.signals.error.emit(str(exc))
