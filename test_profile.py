"""Synthetic tests by default. Set A620MS_BIOS_DIR to test both stock images."""
import os
import tempfile
import unittest
from pathlib import Path

import a620ms_profile as app


def fixture(padding=0, group=app.GROUP, main=app.MAIN):
    # Minimal synthetic PE header and IFR package, no firmware or machine code.
    header = bytearray(384 + padding)
    header[:2] = b"MZ"
    header[60] = 64
    header[64:70] = b"PE\0\0\x64\x86"
    header[88:90] = b"\x0b\x02"
    labels = "Load Profile\0Save Profile\0Load Last Saved Setting\0AMD Overclocking\0"
    forms = app.FORMSET + main + group + b"\x29\x02"
    package = (len(forms)+4).to_bytes(3, "little") + b"\x02" + forms
    return bytes(header) + labels.encode("utf-16le") + package


class MenuTests(unittest.TestCase):
    def test_relocation_and_one_byte_delta(self):
        for shift in (0, 512, 1703):
            body = fixture(shift)
            offset = app.profile_offset(body)
            layout = app.Layout(0, 0, 0, body, 0, len(body), offset)
            self.assertEqual(app.patched_raw(layout), fixture(shift, app.VISIBLE))
            self.assertEqual(offset, app.profile_offset(fixture()) + shift)

    def test_reject_unexpected_inputs(self):
        for body in (fixture()[:-1], fixture() + app.GROUP, fixture(group=app.VISIBLE),
                     fixture(main=app.MAIN[:-1]+b"\x01"), fixture(group=app.GROUP[:-3]+b"\0\x29\x02"),
                     fixture().replace(b"S\0a\0v\0e", b"X\0a\0v\0e"), b"", bytes(1024)):
            with self.subTest(length=len(body)), self.assertRaises(ValueError):
                app.profile_offset(body)

    def test_refuse_unknown_lab_input(self):
        with self.assertRaisesRegex(ValueError, "known original"):
            app.rebuild(b"unknown", "A62DQ999.BSS")

    def test_no_clobber(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "existing"
            path.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                app.write_new(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"keep")


@unittest.skipUnless(os.getenv("A620MS_BIOS_DIR"), "stock downloads not supplied")
class FirmwareTests(unittest.TestCase):
    def exercise(self, name, offset):
        path = Path(os.environ["A620MS_BIOS_DIR"]) / name
        image = path.read_bytes()
        self.assertEqual(app.sha(image), app.KNOWN[name])
        before = app.inspect(image, name)
        self.assertEqual(before.offset, offset)
        with self.assertRaisesRegex(ValueError, "board or version"):
            app.inspect(image, "A62DQ999.BSS")
        result = app.rebuild(image, name)
        after = app.inspect(result, name, True)
        self.assertEqual(len(result), app.SIZE)
        self.assertEqual(before.start, after.start)
        self.assertEqual(image[:before.start], result[:before.start])
        tail = max(before.end, after.end)
        self.assertEqual(image[tail:], result[tail:])
        index = before.first + offset
        self.assertEqual(before.raw[index], 1)
        self.assertEqual(after.raw, before.raw[:index] + b"\0" + before.raw[index+1:])
        with self.assertRaises(ValueError):
            app.inspect(result, name)
        self.assertEqual(path.read_bytes(), image)

    def test_september(self):
        self.exercise("A62DQ924.BSS", 0x59DC1)

    def test_november(self):
        self.exercise("A62DQB18.BSS", 0x59BC1)


if __name__ == "__main__":
    unittest.main()
