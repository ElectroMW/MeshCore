#!/usr/bin/env python3
"""Check a BBN firmware build log and its expected flash artifact."""

import argparse
import json
import os
import re
import struct
import subprocess
import tempfile
import zipfile
from collections import Counter
from pathlib import Path


DIAGNOSTIC = re.compile(r"\b(warning|error)[!:]", re.IGNORECASE)
SOURCE_LOCATION = re.compile(r":\d+(?::\d+)?:\s*$")
VANILLA_URL = "https://github.com/meshcore-dev/MeshCore.git"
VANILLA_REF = "refs/heads/dev"
KNOWN_PACKAGE_NOTICES = {
    # Git resolves the annotated CustomLFS tag to its commit.
    "warning: refs/tags/0.2.3 d5fd016adfefbc2572181190a5ece688d751ffe3 is not a commit!",
    # A fresh Arduino-Pico checkout leaves these dependency directories in place.
    "warning: unable to rmdir 'libraries/iLabs_Hearth': Directory not empty",
    "warning: unable to rmdir 'libraries/iLabs_ESP-NOW': Directory not empty",
    "warning: unable to rmdir 'libraries/PicoCamera': Directory not empty",
}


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


# Evidence that the standard update method is built in AND started, per method.
# The symbol is the begin() the `start ota` path calls, so it is linked only if
# the call exists; the library class name alone is not enough.
UPDATE_METHODS = {
    "BLEDfu": "_ZN6BLEDfu5begin",
    "AsyncElegantOTA": "_ZN19AsyncElegantOtaClass5begin",
}
START_OTA_COMMAND = b"start ota"


def elf_symbol_names(data):
    """Defined symbol names of an ELF32/ELF64 file (stdlib only, any architecture)."""
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    wide = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    if wide:
        shoff, = struct.unpack_from(end + "Q", data, 0x28)
        shentsize, shnum = struct.unpack_from(end + "HH", data, 0x3A)
    else:
        shoff, = struct.unpack_from(end + "I", data, 0x20)
        shentsize, shnum = struct.unpack_from(end + "HH", data, 0x2E)
    sections = []
    for index in range(shnum):
        base = shoff + index * shentsize
        if wide:
            kind, = struct.unpack_from(end + "I", data, base + 4)
            offset, size = struct.unpack_from(end + "QQ", data, base + 0x18)
            link, = struct.unpack_from(end + "I", data, base + 0x28)
        else:
            kind, = struct.unpack_from(end + "I", data, base + 4)
            offset, size = struct.unpack_from(end + "II", data, base + 0x10)
            link, = struct.unpack_from(end + "I", data, base + 0x18)
        sections.append((kind, offset, size, link))
    names = set()
    for kind, offset, size, link in sections:
        if kind != 2:  # SHT_SYMTAB
            continue
        str_offset, str_size = sections[link][1], sections[link][2]
        strings = data[str_offset:str_offset + str_size]
        entry = 24 if wide else 16
        for position in range(offset, offset + size, entry):
            name_index, = struct.unpack_from(end + "I", data, position)
            shndx, = struct.unpack_from(end + "H", data, position + (6 if wide else 14))
            if name_index and shndx:
                names.add(strings[name_index:strings.index(b"\0", name_index)].decode("ascii", "replace"))
    return names


def check_update_method(build_dir, method):
    """A repeater must still carry its standard update method: the `start ota`
    command text in the linked image, and the begin() of BLEDfu (nRF52) or
    AsyncElegantOTA (ESP32) that the command starts."""
    elf = build_dir / "firmware.elf"
    if not elf.is_file():
        raise ValueError(f"Missing {elf}, cannot check the update method")
    data = elf.read_bytes()
    if START_OTA_COMMAND not in data:
        raise ValueError(f"{elf} has no `start ota` command")
    prefix = UPDATE_METHODS[method]
    if not any(name.startswith(prefix) for name in elf_symbol_names(data)):
        raise ValueError(f"{elf} never calls {method} begin(): the standard update method was lost")


def diagnostics(log, root):
    for line in log.read_text(errors="replace").splitlines():
        match = DIAGNOSTIC.search(line)
        if not match or line.strip() in KNOWN_PACKAGE_NOTICES:
            continue
        source = SOURCE_LOCATION.sub("", line[:match.start()].strip())
        message = line[match.end():].strip()
        key = (source.replace(f"{root}/", ""), message.replace(f"{root}/", ""))
        yield match.group(1).lower(), key, line


def git_output(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def vanilla_build(target, artifact, log):
    command = ["pio", "run", "-e", target, "-j", "2"]
    if artifact == "merged":
        command.extend(["-t", "mergebin"])
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as temp:
        path = Path(temp) / "vanilla"
        with log.open("w") as output:
            try:
                subprocess.run(["git", "fetch", "--no-tags", VANILLA_URL, VANILLA_REF],
                               check=True, stdout=output, stderr=subprocess.STDOUT)
                revision = git_output("merge-base", "HEAD", "FETCH_HEAD")
                print(f"Vanilla MeshCore comparison at {revision}", file=output, flush=True)
                subprocess.run(["git", "worktree", "add", "--detach", str(path), revision],
                               check=True, stdout=output, stderr=subprocess.STDOUT)
            except (OSError, subprocess.CalledProcessError) as exc:
                print(f"Vanilla comparison unavailable: {exc}", file=output)
                print(f"Vanilla comparison unavailable. See {log}.")
                return [], False
            try:
                env = os.environ.copy()
                for variable in ("PLATFORMIO_BUILD_DIR", "PLATFORMIO_LIBDEPS_DIR"):
                    env.pop(variable, None)
                result = subprocess.run(command, cwd=path, env=env, stdout=output,
                                        stderr=subprocess.STDOUT, check=False)
            finally:
                subprocess.run(["git", "worktree", "remove", "--force", str(path)], check=True,
                               stdout=output, stderr=subprocess.STDOUT)

        passed = result.returncode == 0
        status = "passed" if passed else f"failed with exit code {result.returncode}"
        print(f"Vanilla MeshCore at {revision[:12]} {status}. See {log}.")
        return list(diagnostics(log, path)), passed


def classify(entries, reference):
    remaining = Counter((level, key) for level, key, _ in reference)
    for level, key, line in entries:
        shared = remaining[level, key] > 0
        if shared:
            remaining[level, key] -= 1
        yield level, shared, line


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
    parser.add_argument("--compare-vanilla", metavar="TARGET")
    parser.add_argument("--require-update-method", choices=sorted(UPDATE_METHODS),
                        help="fail unless firmware.elf has the `start ota` command and this method's begin()")
    args = parser.parse_args()

    entries = list(diagnostics(args.log, Path.cwd()))
    artifact_failed = False
    try:
        check_artifact(args.build_dir, args.artifact)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, zipfile.BadZipFile) as exc:
        report_failure(f"Artifact check failed: {exc}")
        artifact_failed = True
    if args.require_update_method:
        try:
            check_update_method(args.build_dir, args.require_update_method)
        except (OSError, ValueError) as exc:
            report_failure(f"Update method check failed: {exc}")
            artifact_failed = True

    vanilla, vanilla_passed = [], False
    if args.compare_vanilla:
        vanilla, vanilla_passed = vanilla_build(args.compare_vanilla, args.artifact,
                                                args.log.with_name("vanilla-build.log"))
        print(f"Diagnostics recorded: {len(entries)} in BBN, {len(vanilla)} in vanilla.")
        for _, shared, line in classify(vanilla, entries):
            if not shared:
                print(f"Vanilla only: {line}")

    failures = 0
    for level, shared, line in classify(entries, vanilla):
        if shared and level == "warning" and vanilla_passed:
            print(f"Also in vanilla: {line}")
            continue
        failures += 1
        label = "Also in vanilla" if shared else "BBN"
        if failures <= 10:
            report_failure(f"{label}: {line}")
        else:
            print(f"{label}: {line}")
    return int(artifact_failed or bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
