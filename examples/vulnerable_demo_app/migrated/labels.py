"""Content fingerprints for the migrated demo service."""

from hashlib import sha256


def labels(payload: bytes) -> dict[str, str]:
    return {"sha256": sha256(payload).hexdigest()}


if __name__ == "__main__":
    print(labels(b"QuantumScan sample"))
