from binascii import crc_hqx
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile


SPEC = importlib.util.spec_from_file_location(
    'release_images', Path(__file__).resolve().parents[1] / 'validate-release-images.py')
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)


class ReleaseImageTests(unittest.TestCase):
    def test_intel_hex_requires_valid_checksum_and_end_record(self):
        validator.check_hex(b':0100000042BD\n:00000001FF\n')
        for data in (b':0100000042BF\n:00000001FF\n', b':0100000042BD\n'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                validator.check_hex(data)

    def test_uf2_checks_chip_family_and_block_count(self):
        def image(family, total=1):
            return (struct.pack('<8I', 0x0A324655, 0x9E5D5157, 0x2000, 0x26000, 256, 0, total, family)
                    + bytes(476) + struct.pack('<I', 0x0AB16F30))

        validator.check_uf2(image(0xADA52840), 'nrf52')
        validator.check_uf2(image(0xE48BFF56), 'rp2040')
        with self.assertRaises(ValueError):
            validator.check_uf2(image(0xADA52840), 'rp2040')
        with self.assertRaises(ValueError):
            validator.check_uf2(image(0xADA52840, total=2), 'nrf52')

    def test_dfu_requires_the_application_crc_to_match(self):
        with tempfile.TemporaryDirectory() as temp:
            filename = Path(temp) / 'image.zip'
            data = b'application'
            for application_crc in (crc_hqx(data, 0xffff), 0):
                with zipfile.ZipFile(filename, 'w') as archive:
                    manifest = {'application': {'bin_file': 'app.bin', 'dat_file': 'app.dat',
                                                'init_packet_data': {'firmware_crc16': application_crc}},
                                'dfu_version': 0.5}
                    archive.writestr('manifest.json', json.dumps({'manifest': manifest}))
                    archive.writestr('app.dat', b'init packet')
                    archive.writestr('app.bin', data)
                if application_crc:
                    validator.check_dfu(filename)
                else:
                    with self.assertRaises(ValueError):
                        validator.check_dfu(filename)

    def test_esp32_rejects_app_only_and_wrong_application_images(self):
        app = b'\xe9\x03app'
        boot = b'\xe9' + b'\xff' * 4095
        partitions = b'\xaa\x50' + b'\xff' * 4094
        merged = boot + partitions + app
        validator.check_esp32(merged, app)
        for image in (app, merged[:-1]):
            with self.assertRaises(ValueError):
                validator.check_esp32(image, app)
