"""Streaming SHA-256 hashing utility (avoids loading large files into memory)."""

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
