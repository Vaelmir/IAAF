import os
import tempfile
import unittest
from pathlib import Path

from iaaf.vm.exchange import Exchange, ExchangeError
from iaaf.vm.sandbox import SandboxConfig, sandbox_available


class TestExchange(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.ex = Exchange(self.root, "r1")

    def test_roundtrip(self):
        self.ex.write_input("target.py", b"x=1")
        self.ex.write_input("out.py", b"y=2")
        out = self.ex.read_outputs({"target.py", "out.py"})
        self.assertEqual(out["out.py"], b"y=2")
        self.assertEqual(Exchange.digest(b"y=2"), Exchange.digest(out["out.py"]))

    def test_unexpected_file_rejected(self):
        (self.ex.dir / "evil.py").write_bytes(b"z")
        with self.assertRaises(ExchangeError):
            self.ex.read_outputs({"out.py"})

    def test_bad_name_rejected(self):
        with self.assertRaises(ExchangeError):
            self.ex.write_input("../escape", b"x")

    def test_too_large_rejected(self):
        self.ex.max_file_bytes = 4
        (self.ex.dir / "out.py").write_bytes(b"123456")
        with self.assertRaises(ExchangeError):
            self.ex.read_outputs({"out.py"})

    def test_symlink_rejected(self):
        target = Path(self.root) / "secret"
        target.write_bytes(b"s")
        link = self.ex.dir / "out.py"
        try:
            os.symlink(target, link)
        except OSError:
            self.skipTest("symlink not permitted")
        with self.assertRaises(ExchangeError):
            self.ex.read_outputs({"out.py"})


class TestSandboxConfig(unittest.TestCase):
    def test_xml_disables_and_maps_only_exchange(self):
        d = tempfile.mkdtemp()
        cfg = SandboxConfig(Path(d))
        xml = cfg.to_xml()
        self.assertIn("<Networking>disable</Networking>", xml)
        self.assertIn("<ClipboardRedirection>disable</ClipboardRedirection>", xml)
        self.assertIn("<vGPU>disable</vGPU>", xml)
        self.assertIn(str(d), xml)
        self.assertNotIn("D:\\Projects", xml)
        self.assertNotIn("D:\\IAAF", xml)

    def test_availability_flag(self):
        self.assertIsInstance(sandbox_available(), bool)


if __name__ == "__main__":
    unittest.main()