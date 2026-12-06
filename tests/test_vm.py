import os
import tempfile
import unittest
from pathlib import Path

from iaaf.vm.exchange import Exchange, ExchangeError
from iaaf.vm.sandbox import (
    SandboxConfig,
    sandbox_available,
    validate_wsb_file,
    WsbValidationError,
)


class TestExchange(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.ex = Exchange(self.root, "r1")

    def test_three_dir_structure(self):
        self.assertTrue(self.ex.input_dir.exists())
        self.assertTrue(self.ex.runtime_dir.exists())
        self.assertTrue(self.ex.output_dir.exists())

    def test_write_input(self):
        self.ex.write_input("target.py", b"x=1")
        self.assertTrue((self.ex.input_dir / "target.py").exists())
        self.assertEqual((self.ex.input_dir / "target.py").read_bytes(), b"x=1")

    def test_write_runtime(self):
        self.ex.write_runtime("runtime_file.py", b"runtime")
        self.assertTrue((self.ex.runtime_dir / "runtime_file.py").exists())

    def test_read_outputs(self):
        (self.ex.output_dir / "out.py").write_bytes(b"y=2")
        out = self.ex.read_outputs({"out.py"})
        self.assertEqual(out["out.py"], b"y=2")

    def test_unexpected_file_rejected(self):
        (self.ex.output_dir / "evil.py").write_bytes(b"z")
        with self.assertRaises(ExchangeError):
            self.ex.read_outputs({"out.py"})

    def test_bad_name_rejected(self):
        with self.assertRaises(ExchangeError):
            self.ex.write_input("../escape", b"x")

    def test_too_large_rejected(self):
        self.ex.max_file_bytes = 4
        (self.ex.output_dir / "out.py").write_bytes(b"123456")
        with self.assertRaises(ExchangeError):
            self.ex.read_outputs({"out.py"})

    def test_symlink_rejected(self):
        target = Path(self.root) / "secret"
        target.write_bytes(b"s")
        link = self.ex.output_dir / "out.py"
        try:
            os.symlink(target, link)
        except OSError:
            self.skipTest("symlink not permitted")
        with self.assertRaises(ExchangeError):
            self.ex.read_outputs({"out.py"})

    def test_hash_verification(self):
        (self.ex.output_dir / "out.py").write_bytes(b"hello")
        self.ex.verify_hashes({"out.py": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"})
        # Wrong hash should fail
        with self.assertRaises(ExchangeError):
            self.ex.verify_hashes({"out.py": "wrong_hash"})

    def test_cleanup(self):
        self.ex.write_input("test.py", b"x")
        self.ex.cleanup()
        self.assertFalse(self.ex.base.exists())


class TestSandboxConfig(unittest.TestCase):
    def test_xml_disables_and_maps_only_exchange(self):
        d = tempfile.mkdtemp()
        input_dir = Path(d) / "input"
        runtime_dir = Path(d) / "runtime"
        output_dir = Path(d) / "output"
        input_dir.mkdir()
        runtime_dir.mkdir()
        output_dir.mkdir()

        cfg = SandboxConfig(input_dir, runtime_dir, output_dir)
        xml = cfg.to_xml()

        # Required disabled elements
        self.assertIn("<Networking>disable</Networking>", xml)
        self.assertIn("<ClipboardRedirection>disable</ClipboardRedirection>", xml)
        self.assertIn("<vGPU>disable</vGPU>", xml)
        self.assertIn("<AudioInput>disable</AudioInput>", xml)
        self.assertIn("<VideoInput>disable</VideoInput>", xml)
        self.assertIn("<PrinterRedirection>disable</PrinterRedirection>", xml)

        # Required enabled elements
        self.assertIn("<ProtectedClient>enable</ProtectedClient>", xml)

        # Memory limit
        self.assertIn("<MemoryInMB>4096</MemoryInMB>", xml)

        # Three mapped folders
        self.assertIn(str(input_dir), xml)
        self.assertIn(str(runtime_dir), xml)
        self.assertIn(str(output_dir), xml)

        # Read-only for input and runtime, read-write for output
        self.assertIn("<ReadOnly>true</ReadOnly>", xml)
        self.assertIn("<ReadOnly>false</ReadOnly>", xml)

        # Forbidden paths not mapped
        self.assertNotIn("D:\\\\Projects", xml)
        self.assertNotIn("D:\\\\IAAF", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\control", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\evaluator", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\heldout", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\signing", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\guardrails", xml)

    def test_availability_flag(self):
        self.assertIsInstance(sandbox_available(), bool)

    def test_wsb_validation_valid(self):
        d = tempfile.mkdtemp()
        input_dir = Path(d) / "input"
        runtime_dir = Path(d) / "runtime"
        output_dir = Path(d) / "output"
        input_dir.mkdir()
        runtime_dir.mkdir()
        output_dir.mkdir()

        cfg = SandboxConfig(input_dir, runtime_dir, output_dir)
        wsb_path = Path(d) / "test.wsb"
        cfg.write(wsb_path)
        self.assertTrue(validate_wsb_file(wsb_path))

    def test_wsb_validation_invalid_networking(self):
        """Test that validation catches missing Networking=disable."""
        # We can't easily test this without creating invalid XML, but we can test
        # the validation logic by creating a minimal invalid XML
        import xml.etree.ElementTree as ET
        from iaaf.vm.sandbox import SandboxConfig

        # Create XML missing Networking
        xml = """<Configuration>
  <ClipboardRedirection>disable</ClipboardRedirection>
  <vGPU>disable</vGPU>
  <AudioInput>disable</AudioInput>
  <VideoInput>disable</VideoInput>
  <PrinterRedirection>disable</PrinterRedirection>
  <ProtectedClient>enable</ProtectedClient>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder><HostFolder>C:\\\\input</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\\\\runtime</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\\\\output</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
</Configuration>"""
        with self.assertRaises(WsbValidationError):
            SandboxConfig._validate_xml(xml)

    def test_wsb_validation_forbidden_path(self):
        """Test that validation rejects forbidden paths."""
        import xml.etree.ElementTree as ET
        from iaaf.vm.sandbox import SandboxConfig

        xml = """<Configuration>
  <Networking>disable</Networking>
  <ClipboardRedirection>disable</ClipboardRedirection>
  <vGPU>disable</vGPU>
  <AudioInput>disable</AudioInput>
  <VideoInput>disable</VideoInput>
  <PrinterRedirection>disable</PrinterRedirection>
  <ProtectedClient>enable</ProtectedClient>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder><HostFolder>D:\\\\IAAF</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\\\\runtime</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\\\\output</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
</Configuration>"""
        with self.assertRaises(WsbValidationError):
            SandboxConfig._validate_xml(xml)


if __name__ == "__main__":
    unittest.main()