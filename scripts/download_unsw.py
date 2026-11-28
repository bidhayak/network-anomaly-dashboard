"""Download checksum-pinned benchmark CSVs; never execute downloaded content."""

import hashlib
from pathlib import Path
import urllib.request

REVISION = "3eb02c4a0a29866b7abcb5ef77c45cf4fcc8f6b0"
BASE = f"https://huggingface.co/datasets/Mireu-Lab/UNSW-NB15/resolve/{REVISION}/"
# This mirror reverses the intuitive file names. Record the source mapping explicitly.
FILES = {
    "train.csv": ("test.csv", "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa"),
    "test.csv": ("train.csv", "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559"),
}


def main():
    folder = Path(__file__).resolve().parents[1] / "data/external/unsw"
    folder.mkdir(parents=True, exist_ok=True)
    for name, (source, expected) in FILES.items():
        target = folder / name
        if not target.exists():
            with urllib.request.urlopen(BASE + source, timeout=90) as response, target.open("wb") as output:
                while chunk := response.read(1024 * 1024):
                    output.write(chunk)
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected:
            raise SystemExit(f"Checksum mismatch for {name}; remove this incomplete file before retrying.")
        print(f"Verified {name}: {actual}", flush=True)


if __name__ == "__main__":
    main()
