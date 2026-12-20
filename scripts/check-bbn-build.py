#!/usr/bin/env python3
"""Check a BBN firmware build log and its expected flash artifact."""

import argparse
import json
import os
import re
import subprocess
import tempfile
import zipfile
from collections import Counter
from pathlib import Path


DIAGNOSTIC = re.compile(r"\b(warning|error)[!:]", re.IGNORECASE)
SOURCE_LOCATION = re.compile(r":\d+(?::\d+)?:\s*$")
UPSTREAMS = (
    ("MeshCore", "https://github.com/meshcore-dev/MeshCore.git", "refs/heads/dev"),
    ("Spam9b", "https://github.com/dale-ruane/MeshCore.git", "refs/heads/spam9b-full-build"),
)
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


def diagnostics(log, root):
    for line in log.read_text(errors="replace").splitlines():
        match = DIAGNOSTIC.search(line)
        if not match or line.strip() == KNOWN_DIAGNOSTIC:
            continue
        source = SOURCE_LOCATION.sub("", line[:match.start()].strip())
        message = line[match.end():].strip()
        key = (source.replace(f"{root}/", ""), message.replace(f"{root}/", ""))
        yield match.group(1).lower(), key, line


def git_output(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def upstream_builds(target, artifact, logs):
    command = ["pio", "run", "-e", target, "-j", "2"]
    if artifact == "merged":
        command.extend(["-t", "mergebin"])
    logs.mkdir(exist_ok=True)
    warnings = {}
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as temp:
        for name, url, ref in UPSTREAMS:
            path = Path(temp) / name
            log = logs / f"{name}.log"
            with log.open("w") as output:
                try:
                    subprocess.run(["git", "fetch", "--no-tags", url, ref], check=True,
                                   stdout=output, stderr=subprocess.STDOUT)
                    revision = git_output("merge-base", "HEAD", "FETCH_HEAD")
                    print(f"{name} comparison at {revision}", file=output, flush=True)
                    subprocess.run(["git", "worktree", "add", "--detach", str(path), revision],
                                   check=True, stdout=output, stderr=subprocess.STDOUT)
                except (OSError, subprocess.CalledProcessError) as exc:
                    print(f"{name} comparison unavailable: {exc}", file=output)
                    print(f"{name} comparison unavailable. See {log}.")
                    continue
                try:
                    env = os.environ.copy()
                    for variable in ("PLATFORMIO_BUILD_DIR", "PLATFORMIO_LIBDEPS_DIR"):
                        env.pop(variable, None)
                    result = subprocess.run(command, cwd=path, env=env, stdout=output,
                                            stderr=subprocess.STDOUT, check=False)
                finally:
                    subprocess.run(["git", "worktree", "remove", "--force", str(path)], check=True,
                                   stdout=output, stderr=subprocess.STDOUT)

            if result.returncode:
                print(f"{name} comparison at {revision[:12]} did not build. See {log}.")
                continue
            print(f"{name} comparison at {revision[:12]} passed. See {log}.")
            warnings[name] = Counter(key for level, key, _ in diagnostics(log, path)
                                     if level == "warning")
    return warnings


def classify(entries, upstreams):
    seen = Counter()
    for level, key, line in entries:
        sources = []
        if level == "warning":
            seen[key] += 1
            sources = [name for name, counts in upstreams.items() if seen[key] <= counts[key]]
        yield sources, line


def report_failure(message):
    print(message)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error::{escaped}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("build_dir", type=Path)
    parser.add_argument("artifact", choices=ARTIFACTS)
    parser.add_argument("--compare-upstream", metavar="TARGET")
    args = parser.parse_args()

    entries = list(diagnostics(args.log, Path.cwd()))
    artifact_failed = False
    try:
        check_artifact(args.build_dir, args.artifact)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, zipfile.BadZipFile) as exc:
        report_failure(f"Artifact check failed: {exc}")
        artifact_failed = True

    upstreams = {}
    if args.compare_upstream and (entries or artifact_failed):
        upstreams = upstream_builds(args.compare_upstream, args.artifact,
                                    args.log.parent / "upstream-build-logs")

    failures = 0
    for sources, line in classify(entries, upstreams):
        if sources:
            print(f"Inherited from {', '.join(sources)}: {line}")
        else:
            failures += 1
            if failures <= 10:
                report_failure(line)
            else:
                print(line)
    return int(artifact_failed or bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
