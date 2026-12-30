#!/usr/bin/env python3
"""Fails a build whose firmware .bin is bigger than stock's app slot (1,310,720 bytes).

Switched on per target by .github/layout/must-fit-stock-slot.txt (one env name per line, optional
second column = limit in bytes). With no names listed (the default) it does nothing.

Runs two ways:
  - as a PlatformIO extra script (post action on firmware.bin), from [esp32_base];
  - by hand / in CI:  python3 check-image-size.py <env> <path-to-firmware.bin>
It measures the real file size, not PlatformIO's "used" figure (on ESP32-C3 the file is ~90-100 KB larger).
"""
import os
import sys

DEFAULT_LIMIT = 1310720  # stock's app0 slot, 0x140000
LIST = os.path.join(".github", "layout", "must-fit-stock-slot.txt")


def limit_for(env_name, root="."):
    path = os.path.join(root, LIST)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        for line in f:
            parts = line.split("#")[0].split()
            if parts and parts[0] == env_name:
                return int(parts[1].replace(",", "")) if len(parts) > 1 else DEFAULT_LIMIT
    return None


def check(env_name, bin_path, root="."):
    """Returns (ok, message). ok is True when the target is not listed."""
    limit = limit_for(env_name, root)
    if limit is None:
        return True, "image size check: %s not listed, skipped" % env_name
    size = os.path.getsize(bin_path)
    spare = limit - size
    if size > limit:
        return False, ("image size check FAILED: %s is %d bytes, %d over the stock slot of %d. "
                       "Owners could not move from stock with the normal Wi-Fi update." % (env_name, size, -spare, limit))
    return True, "image size check ok: %s is %d bytes, %d spare of %d" % (env_name, size, spare, limit)


try:
    Import("env")  # PlatformIO / SCons
except NameError:
    if __name__ == "__main__":
        if len(sys.argv) != 3:
            sys.exit("usage: check-image-size.py <env> <firmware.bin>")
        ok, msg = check(sys.argv[1], sys.argv[2])
        print(msg)
        sys.exit(0 if ok else 1)
else:
    def _post(source, target, env):
        ok, msg = check(env.subst("$PIOENV"), str(target[0]), env.subst("$PROJECT_DIR"))
        print(msg)
        return None if ok else 1

    env.AddPostAction("$BUILD_DIR/${PROGNAME}.bin", _post)
