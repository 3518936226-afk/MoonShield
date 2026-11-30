"""Package one committed revision. Use a release manifest when repacking an extracted ZIP."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def release_sources():
    if (ROOT / ".git").exists():
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        source = subprocess.check_output(["git", "archive", "--format=zip", revision], cwd=ROOT)
        with ZipFile(io.BytesIO(source)) as archive:
            return revision, {name: archive.read(name) for name in archive.namelist() if not name.endswith("/")}
    manifest = json.loads((ROOT / "release-manifest.json").read_text(encoding="utf-8"))
    files = {}
    for name, info in manifest["files"].items():
        path = (ROOT / name).resolve()
        if not path.is_relative_to(ROOT):
            raise ValueError("Invalid manifest path")
        data = path.read_bytes()
        if digest(data) != info["sha256"] or len(data) != info["bytes"]:
            raise ValueError(f"Manifest mismatch: {name}")
        files[name] = data
    return manifest["revision"], files


def package(out):
    revision, files = release_sources()
    version = json.loads(files["dist/manifest.json"])["version"]
    manifest = {"version": version, "revision": revision, "files": {
        name: {"bytes": len(data), "sha256": digest(data)} for name, data in sorted(files.items())
    }}
    files["release-manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"MoonShield-v{version}-windows-x64.zip"
    checksum = out / f"MoonShield-v{version}.sha256.json"
    if checksum.exists() or path.exists():
        raise FileExistsError("Choose a fresh output directory to preserve previous releases")
    with ZipFile(path, "x") as archive:
        for name, data in sorted(files.items()):
            entry = ZipInfo(f"MoonShield-v{version}/{name}")  # fixed timestamp for repeatable bytes
            entry.compress_type = ZIP_DEFLATED
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    with ZipFile(path) as archive:
        if archive.testzip() is not None:
            raise ValueError("Archive CRC verification failed")
    info = {"file": path.name, "bytes": path.stat().st_size, "sha256": digest(path.read_bytes()), "revision": revision}
    with checksum.open("x", encoding="utf-8") as stream:
        json.dump(info, stream, indent=2)
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "releases")
    package(parser.parse_args().out)
