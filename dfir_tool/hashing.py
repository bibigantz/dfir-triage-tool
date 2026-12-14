"""Streaming file hashing utilities (avoids loading large files into memory)."""

import hashlib

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def hash_file_multi(path: str) -> dict:
    """
    Computes MD5, SHA-1, and SHA-256 in a single read pass. Evidentiary
    files get all three recorded in the manifest: most hash-reputation
    workflows (VirusTotal, internal blocklists, NSRL, vendor IOC feeds)
    key off whichever of the three they happen to use.
    """
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
