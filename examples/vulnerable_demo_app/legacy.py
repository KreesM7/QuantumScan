"""Fictional legacy file-label service. All input is local demonstration data."""

import hashlib


def labels(payload: bytes) -> dict[str, str]:
    return {
        "short": hashlib.md5(payload).hexdigest(),
        "archive": hashlib.sha1(payload).hexdigest(),
    }


if __name__ == "__main__":
    print(labels(b"QuantumScan sample"))
