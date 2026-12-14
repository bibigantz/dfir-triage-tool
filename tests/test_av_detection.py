import os

from dfir_tool import av_detection


def test_detects_vendor_under_program_files_x86_fallback(tmp_path):
    marker_dir = tmp_path / "Program Files (x86)" / "Kaspersky Lab"
    os.makedirs(marker_dir)

    detected = av_detection.detect_av_products(str(tmp_path))
    vendors = {d.vendor for d in detected}
    assert "Kaspersky" in vendors
    kasp = next(d for d in detected if d.vendor == "Kaspersky")
    assert any("(x86)" in m for m in kasp.matched_markers)


def test_detects_vendor_under_plain_program_files(tmp_path):
    os.makedirs(tmp_path / "Program Files" / "Bitdefender")
    detected = av_detection.detect_av_products(str(tmp_path))
    assert any(d.vendor == "Bitdefender" for d in detected)


def test_no_false_positive_on_empty_disk(tmp_path):
    assert av_detection.detect_av_products(str(tmp_path)) == []


def test_quarantine_detected_even_without_install_marker(tmp_path):
    # Partially-uninstalled product: install folder gone, quarantine remains.
    os.makedirs(tmp_path / "ProgramData" / "Microsoft" / "Windows Defender" / "Quarantine")
    detected = av_detection.detect_av_products(str(tmp_path))
    assert any(d.vendor == "Microsoft Defender" for d in detected)
