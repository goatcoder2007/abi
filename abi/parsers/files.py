from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

try:
    import blake3
except ImportError:  # pragma: no cover - optional fallback
    blake3 = None


DEFAULT_MAX_BYTES = 32 * 1024 * 1024


@dataclass
class Artifact:
    path: str
    size: int
    sha256: str
    blake3: str
    data: bytes
    truncated: bool = False


def read_file_static(path: str | Path, max_bytes: int = DEFAULT_MAX_BYTES) -> Artifact:
    """Read bytes strictly for static inspection; never execute, unpack, or write the artifact."""
    file_path = Path(path)
    sha = hashlib.sha256()
    b3 = blake3.blake3() if blake3 is not None else None
    blob = bytearray()
    total = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            sha.update(chunk)
            if b3 is not None:
                b3.update(chunk)
            if len(blob) < max_bytes:
                blob.extend(chunk[: max_bytes - len(blob)])
    return Artifact(
        path=str(file_path),
        size=total,
        sha256=sha.hexdigest(),
        blake3=b3.hexdigest() if b3 is not None else "",
        data=bytes(blob),
        truncated=total > max_bytes,
    )


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    import math
    from collections import Counter

    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())
