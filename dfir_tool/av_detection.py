"""
Automatic AV/EDR identification on the target disk.

Detection is filesystem-based (install-folder markers under Program Files /
Program Files (x86) / ProgramData). This deliberately avoids loading any
registry hive into the live Windows registry (which would require REG LOAD,
admin rights, and risks lock/timestamp side effects on the host) - it only
reads directory listings on the target disk.

Quarantine/log paths are collected for a vendor whenever that path actually
exists on disk, even if the install-marker folder is gone (e.g. a partially
uninstalled product can still leave quarantine data behind).
"""

import os
from dataclasses import dataclass
from typing import List

from .constants import AV_SIGNATURES


@dataclass
class DetectedProduct:
    vendor: str
    matched_markers: List[str]
    existing_quarantine_paths: List[str]


def detect_av_products(target_root: str) -> List[DetectedProduct]:
    results = []
    for sig in AV_SIGNATURES:
        matched = [m for m in sig.install_markers if os.path.isdir(os.path.join(target_root, m))]
        existing_q = [q for q in sig.quarantine_paths if os.path.isdir(os.path.join(target_root, q))]
        if matched or existing_q:
            results.append(
                DetectedProduct(vendor=sig.vendor, matched_markers=matched, existing_quarantine_paths=existing_q)
            )
    return results
