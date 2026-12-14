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


def _marker_variants(marker: str) -> List[str]:
    """
    Every vendor's install_markers list only hardcodes the 64-bit
    'Program Files\\X' path. A product installed to the 32-bit
    'Program Files (x86)\\X' location instead (common for some AV agents,
    or on a 32-bit Windows install) would otherwise be silently missed.
    """
    variants = [marker]
    if marker.startswith("Program Files\\") and "Program Files (x86)" not in marker:
        variants.append("Program Files (x86)\\" + marker[len("Program Files\\") :])
    return variants


def detect_av_products(target_root: str) -> List[DetectedProduct]:
    results = []
    for sig in AV_SIGNATURES:
        matched = [
            variant
            for marker in sig.install_markers
            for variant in _marker_variants(marker)
            if os.path.isdir(os.path.join(target_root, variant))
        ]
        existing_q = [
            variant
            for q in sig.quarantine_paths
            for variant in _marker_variants(q)
            if os.path.isdir(os.path.join(target_root, variant))
        ]
        if matched or existing_q:
            results.append(
                DetectedProduct(vendor=sig.vendor, matched_markers=matched, existing_quarantine_paths=existing_q)
            )
    return results
