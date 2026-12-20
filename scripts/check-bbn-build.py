#!/usr/bin/env python3
"""Check a BBN firmware build log and its expected flash artifact."""

import argparse
import json
import re
import zipfile
from pathlib import Path


DIAGNOSTIC = re.compile(r"\b(?:warning|error)[!:]", re.IGNORECASE)
# Git warns about the annotated CustomLFS tag before checking out its commit.
KNOWN_DIAGNOSTIC = "warning: refs/tags/0.2.3 d5fd016adfefbc2572181190a5ece688d751ffe3 is not a commit!"


ARTIFACTS = {
    "merged": "firmware-merged.bin",
    "dfu": "firmware.zip",
    "hex": "firmware.hex",
    "uf2": "firmware.uf2",
}


def check_artifact(build_dir, artifact_type):
    artifact = build_dir / ARTIFACTS[artifact_type]
    if not artifact.is_file() or not artifact.stat().st_size:
        raise ValueError(f"Missing or empty artifact {artifact}")
    if artifact_type == "dfu":
        with zipfile.ZipFile(artifact) as archive:
            application = json.loads(archive.read("manifest.json"))["manifest"]["application"]
            for key, suffix in (("bin_file", ".bin"), ("dat_file", ".dat")):
                filename = application[key]
                if not filename.endswith(suffix) or not archive.getinfo(filename).file_size:
                    raise ValueError(f"Invalid DFU member {filename}")
            if archive.testzip() is not None:
                raise ValueError(f"Corrupt DFU archive {artifact}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("build_dir", type=Path)
    parser.add_argument("artifact", choices=ARTIFACTS)
    args = parser.parse_args()

    diagnostics = []
    for line in args.log.read_text(errors="replace").splitlines():
        if DIAGNOSTIC.search(line) and line.strip() != KNOWN_DIAGNOSTIC:
            diagnostics.append(line)
    for line in diagnostics:
        print(line)

    try:
        check_artifact(args.build_dir, args.artifact)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, zipfile.BadZipFile) as exc:
        print(f"Artifact check failed: {exc}")
        return 1
    return int(bool(diagnostics))


if __name__ == "__main__":
    raise SystemExit(main())
