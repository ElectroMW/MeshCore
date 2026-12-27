#!/usr/bin/env python3
"""Copy one target's finished build files into a folder under their release names.

Used by the prebuilt-firmware workflow, and by its test. Names:

  <target>--esp32.bin               merged image, flashed at offset 0 over USB
  <target>--esp32-wifi-update.bin   app-only image, for the repeater's Wi-Fi update page
                                    (repeater and room server only; see release_boards.py)
  <target>--nrf52.uf2 / .zip / .hex, <target>--rp2040.uf2, <target>--stm32.hex / .bin

The Wi-Fi update file is firmware.bin as PlatformIO built it. It must never be
flashed over USB: it has no bootloader or partition table.
"""

import argparse
import shutil
import sys
from pathlib import Path

PRIMARY = {'esp32': '-merged.bin', 'nrf52': '.uf2', 'rp2040': '.uf2', 'stm32': '.hex'}
WIFI_UPDATE_SUFFIX = '--esp32-wifi-update.bin'


def nonempty(path):
    return path is not None and path.is_file() and path.stat().st_size > 0


def package(target, arch, dest, base, app=None, wifi_update=False, hex_file=None):
    """Copy the files. Returns a list of problems (empty means done)."""
    dest = Path(dest)
    base = Path(base)
    name = f'{target}--{arch}'
    primary = Path(f'{base}{PRIMARY[arch]}')
    if not nonempty(primary):
        return [f'Firmware artifact missing: {primary}']
    if wifi_update and not nonempty(app):
        return [f'Wi-Fi update image missing: {app}']
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(primary, dest / f'{name}{primary.suffix}')
    if arch == 'esp32' and wifi_update:
        shutil.copyfile(app, dest / f'{target}{WIFI_UPDATE_SUFFIX}')
    elif arch == 'nrf52':
        zip_file = Path(f'{base}.zip')
        if nonempty(zip_file):
            shutil.copyfile(zip_file, dest / f'{name}.zip')
        if nonempty(hex_file):
            shutil.copyfile(hex_file, dest / f'{name}.hex')
    elif arch == 'stm32':
        bin_file = Path(f'{base}.bin')
        if nonempty(bin_file):
            shutil.copyfile(bin_file, dest / f'{name}.bin')
    return []


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('target')
    parser.add_argument('arch', choices=PRIMARY)
    parser.add_argument('dest', type=Path)
    parser.add_argument('--base', required=True, help='out/<target>-<version>, without a suffix')
    parser.add_argument('--app', type=Path, help='the unmerged firmware.bin (ESP32)')
    parser.add_argument('--wifi-update', action='store_true',
                        help='also write the app-only Wi-Fi update file (ESP32)')
    parser.add_argument('--hex', type=Path, help='nRF52 firmware.hex')
    args = parser.parse_args(argv)
    problems = package(args.target, args.arch, args.dest, args.base, args.app,
                       args.wifi_update, args.hex)
    for problem in problems:
        print(f'::error title=Firmware artifact missing::{args.target}: {problem}')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
