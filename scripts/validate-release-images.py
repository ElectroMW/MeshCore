#!/usr/bin/env python3
"""Validate one board's flash files before uploading them to a release."""

import argparse
from binascii import crc_hqx
import json
import re
import struct
import zipfile
from pathlib import Path


MAX_IMAGE = 16 * 1024**2
UF2_BLOCK = 512
UF2_FAMILIES = {
    'nrf52': {0xADA52840},
    'rp2040': {0xE48BFF56, 0xE48BFF59, 0xE48BFF5A, 0xE48BFF5B},
}
WIFI_UPDATE_SUFFIX = '--esp32-wifi-update.bin'
PRIMARY = {'esp32': 'bin', 'nrf52': 'uf2', 'rp2040': 'uf2', 'stm32': 'hex'}
FORMATS = {'esp32': {'bin'}, 'nrf52': {'uf2', 'zip', 'hex'},
           'rp2040': {'uf2'}, 'stm32': {'hex', 'bin'}}


def check_hex(data):
    eof = False
    content = False
    for line in data.splitlines():
        if eof or not re.fullmatch(rb':[0-9a-fA-F]+', line):
            raise ValueError('invalid Intel HEX record')
        record = bytes.fromhex(line[1:].decode('ascii'))
        if len(record) < 5 or len(record) != record[0] + 5 or sum(record) & 255:
            raise ValueError('Intel HEX record length or checksum mismatch')
        if record[3] == 1:
            if record != b'\x00\x00\x00\x01\xff':
                raise ValueError('invalid Intel HEX end record')
            eof = True
        content |= record[3] == 0 and record[0] > 0
    if not eof or not content:
        raise ValueError('Intel HEX image has no data or end record')


def check_uf2(data, arch):
    if len(data) % UF2_BLOCK:
        raise ValueError('truncated UF2 block')
    count = len(data) // UF2_BLOCK
    seen = set()
    for offset in range(0, len(data), UF2_BLOCK):
        start, start2, flags, address, payload, number, total, family = struct.unpack_from('<8I', data, offset)
        end = struct.unpack_from('<I', data, offset + UF2_BLOCK - 4)[0]
        if (start, start2, end) != (0x0A324655, 0x9E5D5157, 0x0AB16F30):
            raise ValueError('invalid UF2 block signature')
        if total != count or number >= count or number in seen or not 0 < payload <= 476:
            raise ValueError('invalid or duplicate UF2 block')
        if not flags & 0x2000 or family not in UF2_FAMILIES[arch]:
            raise ValueError(f'UF2 family 0x{family:08x} does not match {arch}')
        if arch == 'nrf52' and not 0x1000 <= address < 0x100000:
            raise ValueError('nRF52 UF2 address is outside application flash')
        seen.add(number)


def check_dfu(path):
    with zipfile.ZipFile(path) as archive:
        members = archive.infolist()
        if len(members) != 3 or len({member.filename for member in members}) != 3:
            raise ValueError('expected an application-only Nordic DFU ZIP')
        if archive.getinfo('manifest.json').file_size > 16384:
            raise ValueError('Nordic DFU manifest is too large')
        manifest = json.loads(archive.read('manifest.json'))['manifest']
        if set(manifest) - {'application', 'dfu_version'} or 'application' not in manifest:
            raise ValueError('expected an application-only Nordic DFU manifest')
        app = manifest['application']
        for field, extension, maximum in (('bin_file', '.bin', 1024**2), ('dat_file', '.dat', 512)):
            filename = app[field]
            if not filename.endswith(extension) or not 0 < archive.getinfo(filename).file_size <= maximum:
                raise ValueError(f'invalid Nordic DFU {field}')
        if archive.testzip() is not None:
            raise ValueError('Nordic DFU ZIP checksum mismatch')
        expected_crc = app.get('init_packet_data', {}).get('firmware_crc16')
        if expected_crc is not None and crc_hqx(archive.read(app['bin_file']), 0xffff) != expected_crc:
            raise ValueError('Nordic DFU application CRC mismatch')


def check_esp32(data, app):
    if not app or app[0] != 0xE9 or not any(data[offset:offset + 1] == b'\xe9' for offset in (0, 0x1000)):
        raise ValueError('ESP32 image signature missing')
    offset = data.find(app, 0x1000)
    if offset < 0 or offset % 0x1000:
        raise ValueError('merged ESP32 image does not contain the built application')
    if not any(data[pos:pos + 2] == b'\xaa\x50' for pos in range(0x1000, offset, 0x1000)):
        raise ValueError('merged ESP32 image does not contain a partition table')


def check_esp32_files(images, app, require_wifi_update):
    """The merged file for USB, and (repeaters, room servers) the app-only Wi-Fi update file."""
    merged = [p for p in images if p.name.endswith('--esp32.bin')]
    wifi = [p for p in images if p.name.endswith(WIFI_UPDATE_SUFFIX)]
    if len(merged) != 1 or len(wifi) > 1 or len(merged) + len(wifi) != len(images):
        raise ValueError('expected one merged ESP32 image and at most one Wi-Fi update image')
    if require_wifi_update and not wifi:
        raise ValueError('the Wi-Fi update image is missing')
    for path in merged:
        check_esp32(path.read_bytes(), app)
    for path in wifi:
        # The Wi-Fi update page takes the application alone: the same bytes the merged image carries.
        if path.name[:-len(WIFI_UPDATE_SUFFIX)] != merged[0].name[:-len('--esp32.bin')]:
            raise ValueError('the Wi-Fi update image belongs to a different target')
        if path.read_bytes() != app:
            raise ValueError('the Wi-Fi update image is not the built application')


def validate(arch, directory, esp_app=None, require_wifi_update=False):
    images = list(directory.iterdir())
    for path in images:
        if not 0 < path.stat().st_size <= MAX_IMAGE:
            raise ValueError(f'invalid size for {path.name}')
    if arch == 'esp32':
        if {path.suffix.lstrip('.') for path in images} != {'bin'}:
            raise ValueError('missing, unexpected or duplicate image formats')
        check_esp32_files(images, esp_app.read_bytes(), require_wifi_update)
        return
    kinds = {path.suffix.lstrip('.') for path in images}
    if PRIMARY[arch] not in kinds or not kinds <= FORMATS[arch] or len(kinds) != len(images):
        raise ValueError('missing, unexpected or duplicate image formats')
    for path in images:
        if not path.name.endswith(f'--{arch}{path.suffix}'):
            raise ValueError(f'invalid name for {path.name}')
        if path.suffix == '.uf2':
            check_uf2(path.read_bytes(), arch)
        elif path.suffix == '.hex':
            check_hex(path.read_bytes())
        elif path.suffix == '.zip':
            check_dfu(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('architecture', choices=PRIMARY)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--esp-app', type=Path)
    parser.add_argument('--require-wifi-update', action='store_true',
                        help='ESP32: fail if the app-only Wi-Fi update file is missing')
    args = parser.parse_args()
    if args.architecture == 'esp32' and args.esp_app is None:
        parser.error('ESP32 validation requires the unmerged application')
    try:
        validate(args.architecture, args.directory, args.esp_app, args.require_wifi_update)
    except (OSError, RuntimeError, TypeError, ValueError, KeyError, zipfile.BadZipFile) as error:
        parser.exit(1, f'Firmware validation failed: {error}\n')


if __name__ == '__main__':
    main()
