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
# nRF52 boards whose build makes no Bluetooth update zip (no Adafruit bootloader). Any other
# nRF52 target without one fails the release.
NO_BLUETOOTH_ZIP = ('wio_wm1110_',)
WIFI_UPDATE_SUFFIX = '--esp32-wifi-update.bin'


def nonempty(path):
    return path is not None and path.is_file() and path.stat().st_size > 0


def find_base(base, arch, commit=None):
    """The build's file name without its suffix. Returns (base, problem).

    build.sh names files <target>-<version> on some branches and
    <target>-<version>-<short commit> on others (stock's way), so accept either,
    but never a file from another commit, and never guess between two.
    """
    names = [str(base)] + ([f'{base}-{commit}'] if commit else [])
    found = [n for n in names if nonempty(Path(f'{n}{PRIMARY[arch]}'))]
    if len(found) == 1:
        return found[0], None
    if found:
        return None, 'two builds found, not guessing: ' + ', '.join(found)
    return None, 'Firmware artifact missing: ' + ' or '.join(f'{n}{PRIMARY[arch]}' for n in names)


def package(target, arch, dest, base, app=None, wifi_update=False, hex_file=None,
            commit=None):
    """Copy the files. Returns a list of problems (empty means done)."""
    dest = Path(dest)
    base, problem = find_base(base, arch, commit)
    if problem:
        return [problem]
    name = f'{target}--{arch}'
    primary = Path(f'{base}{PRIMARY[arch]}')
    if wifi_update and not nonempty(app):
        return [f'Wi-Fi update image missing: {app}']
    has_zip = nonempty(Path(f'{base}.zip'))
    if arch == 'nrf52' and not has_zip and not target.startswith(NO_BLUETOOTH_ZIP):
        return [f'Bluetooth update file missing: {base}.zip']
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(primary, dest / f'{name}{primary.suffix}')
    if arch == 'esp32' and wifi_update:
        shutil.copyfile(app, dest / f'{target}{WIFI_UPDATE_SUFFIX}')
    elif arch == 'nrf52':
        if has_zip:
            shutil.copyfile(Path(f'{base}.zip'), dest / f'{name}.zip')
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
    parser.add_argument('--commit', help='short commit, for branches whose build.sh adds it to the name')
    parser.add_argument('--app', type=Path, help='the unmerged firmware.bin (ESP32)')
    parser.add_argument('--wifi-update', action='store_true',
                        help='also write the app-only Wi-Fi update file (ESP32)')
    parser.add_argument('--hex', type=Path, help='nRF52 firmware.hex')
    args = parser.parse_args(argv)
    problems = package(args.target, args.arch, args.dest, args.base, args.app,
                       args.wifi_update, args.hex, args.commit)
    for problem in problems:
        print(f'::error title=Firmware artifact missing::{args.target}: {problem}')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
