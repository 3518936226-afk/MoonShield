"""Exercise the exact customer ZIP using the pinned Windows toolchain."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]


def check_release(path):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    work = ROOT / "work" / f"release-{stamp}"
    evidence = ROOT / "evidence" / f"release-{stamp}"
    work.mkdir(parents=True)
    evidence.mkdir(parents=True)
    with ZipFile(path) as archive:
        manifests = [name for name in archive.namelist() if name.endswith("/release-manifest.json")]
        if len(manifests) != 1:
            raise ValueError("Expected one release manifest")
        manifest = json.loads(archive.read(manifests[0]))
        prefix = f"MoonShield-v{manifest['version']}/"
        expected = {prefix + name for name in manifest["files"]} | {prefix + "release-manifest.json"}
        if sorted(archive.namelist()) != sorted(expected):
            raise ValueError("Unexpected or missing archive member")
        for name in expected:
            if not (work / name).resolve().is_relative_to(work):
                raise ValueError("Invalid release path")
        for name, info in manifest["files"].items():
            data = archive.read(prefix + name)
            if len(data) != info["bytes"] or hashlib.sha256(data).hexdigest() != info["sha256"]:
                raise ValueError(f"Release file mismatch: {name}")
        archive.extractall(work)
    bundle = work / prefix
    env = os.environ.copy()
    env.setdefault("MOONSHIELD_TOOLCHAIN", str(ROOT / "work" / "toolchain"))
    rows = []
    for label, args, code, expected in [
        ("doctor", ["doctor"], 0, "READY"),
        ("broad", ["audit", bundle / "examples/risky.mbtx"], 1, "REVIEW_REQUIRED"),
        ("override", ["audit", bundle / "examples/risky.mbtx", "--policy", bundle / "examples/policies/deny.json"], 0, "NO_FINDINGS"),
        ("conformance", ["verify", "--repeat", "3", "--out", evidence], 0, "GO"),
    ]:
        argv = [str(bundle / "MoonShield.exe"), *map(str, args)]
        result = subprocess.run(argv, cwd=work, env=env, capture_output=True, timeout=240)
        for channel in ["stdout", "stderr"]:
            (evidence / f"{label}.{channel}.bin").write_bytes(getattr(result, channel))
        data = json.loads(result.stdout)
        passed = result.returncode == code and data.get("status", data.get("verdict")) == expected
        if label == "conformance":
            passed = passed and data["tests"] == data["passed"] == 39
        else:
            if label != "doctor":
                passed = passed and data.get("source_executed") is False
        rows.append(dict(label=label, argv=argv, cwd=str(work), exit_code=result.returncode, passed=passed))
        (evidence / "results.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
        if not passed:
            raise ValueError(f"{label} failed, see {evidence}")
    print(f"PASS {len(rows)} extracted ZIP checks: {evidence}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    check_release(parser.parse_args().archive)
