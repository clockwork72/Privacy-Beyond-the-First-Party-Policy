"""Verify every archive entry before writing files under data/raw."""
import hashlib
import json
from pathlib import Path
import tarfile

DATA = Path(__file__).resolve().parents[2] / "data"


def extract(data=DATA):
    expected = json.loads((data / "MANIFEST.sha256.json").read_text())
    raw = data / "raw"
    checked = {}
    with tarfile.open(data / "dataset.tar.gz", "r:gz") as archive:
        for member in archive:
            name = member.name
            path = Path(name)
            if (not member.isfile() or path.is_absolute() or ".." in path.parts
                    or str(path) != name or name not in expected or name in checked):
                raise ValueError(f"Unexpected archive member {name}")
            payload = archive.extractfile(member).read()
            if hashlib.sha256(payload).hexdigest() != expected[name]:
                raise ValueError(f"Hash mismatch for {name}")
            checked[name] = payload
    if not checked or checked.keys() != expected.keys():
        raise ValueError("Archive and manifest differ")
    if raw.is_symlink() or (raw.exists() and any(
            p.is_symlink() or (p.is_file() and str(p.relative_to(raw)) not in checked)
            for p in raw.rglob("*"))):
        raise ValueError("Unexpected files in data/raw. Move the directory aside and retry.")
    for name, payload in checked.items():
        path = raw / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_nlink != 1:
            raise ValueError(f"Unexpected link for {name}")
        path.write_bytes(payload)
    print(f"Verified and extracted {len(checked)} files.")


if __name__ == "__main__":
    extract()
