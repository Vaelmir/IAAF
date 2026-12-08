import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from iaaf.vm.exchange import Exchange, ExchangeError
from iaaf.vm.launcher import VmLauncher, LauncherResult
from iaaf.vm.sandbox import (
    SandboxConfig,
    SandboxLifecycleError,
    SandboxUnavailable,
    launch,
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
        self.assertNotIn("D:\\\\IAAF", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\control", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\evaluator", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\heldout", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\signing", xml)
        self.assertNotIn("C:\\\\IAAF_iaaf\\guardrails", xml)
        # No D-drive path of any kind may be mapped
        self.assertNotRegex(xml, r'HostFolder>D:')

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
    <MappedFolder><HostFolder>D:\\\\some_dir</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\\\\runtime</HostFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>C:\\\\output</HostFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
</Configuration>"""
        with self.assertRaises(WsbValidationError):
            SandboxConfig._validate_xml(xml)


class TestSandboxLifecycle(unittest.TestCase):
    """Mocked tests for Windows Sandbox lifecycle failure paths.

    These tests do not launch a real Windows Sandbox instance. They mock
    subprocess.Popen, _close_sandbox_window, and time.sleep to exercise
    the fail-closed behavior of launch().
    """

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.output_dir = Path(self.tmpdir) / "output"
        self.output_dir.mkdir()
        self.wsb_path = Path(self.tmpdir) / "test.wsb"
        self.exchange_root = Path(self.tmpdir) / "exchange"
        self.exchange_root.mkdir()
        self.runtime_source = Path(self.tmpdir) / "runtime"
        self.runtime_source.mkdir()

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _stable_output_files(self, filenames):
        """Create files with stable content in the output dir."""
        for name in filenames:
            (self.output_dir / name).write_bytes(b"stable-content")

    def _mock_popen(self, mock_popen):
        """Configure a mock Popen that returns a process exiting quickly."""
        mock_proc = MagicMock()
        mock_proc.wait.return_value = None
        mock_popen.return_value = mock_proc
        return mock_proc

    @patch("iaaf.vm.sandbox.sandbox_available", return_value=True)
    @patch("iaaf.vm.sandbox.time.sleep", return_value=None)
    @patch("iaaf.vm.sandbox._close_sandbox_window", return_value=True)
    def test_launch_success_on_stable_output_and_shutdown(
        self, mock_close, mock_sleep, mock_available
    ):
        """Stable outputs + successful shutdown → launch returns 0."""
        with patch("iaaf.vm.sandbox.subprocess.Popen") as mock_popen:
            self._mock_popen(mock_popen)
            self._stable_output_files({"result.json", "completion.json"})

            rc = launch(
                self.wsb_path,
                timeout_s=5,
                expected_outputs={"result.json", "completion.json"},
                output_dir=self.output_dir,
            )
            self.assertEqual(rc, 0)
            mock_close.assert_called()

    @patch("iaaf.vm.sandbox.sandbox_available", return_value=True)
    @patch("iaaf.vm.sandbox.time.sleep", return_value=None)
    @patch("iaaf.vm.sandbox._close_sandbox_window", return_value=True)
    def test_launch_timeout_when_outputs_missing(
        self, mock_close, mock_sleep, mock_available
    ):
        """Expected outputs never appear → SandboxLifecycleError."""
        with patch("iaaf.vm.sandbox.subprocess.Popen") as mock_popen:
            self._mock_popen(mock_popen)
            # No output files created at all
            with self.assertRaises(SandboxLifecycleError):
                launch(
                    self.wsb_path,
                    timeout_s=1,
                    expected_outputs={"result.json", "completion.json"},
                    output_dir=self.output_dir,
                )

    @patch("iaaf.vm.sandbox.sandbox_available", return_value=True)
    @patch("iaaf.vm.sandbox.time.sleep", return_value=None)
    @patch("iaaf.vm.sandbox._close_sandbox_window", return_value=True)
    def test_launch_timeout_when_outputs_never_stabilize(
        self, mock_close, mock_sleep, mock_available
    ):
        """Outputs appear but never stabilize → SandboxLifecycleError."""
        with patch("iaaf.vm.sandbox.subprocess.Popen") as mock_popen:
            self._mock_popen(mock_popen)
            # Create both expected output files, then keep changing one size
            result_file = self.output_dir / "result.json"
            completion_file = self.output_dir / "completion.json"
            result_file.write_bytes(b"initial")
            completion_file.write_bytes(b"done")

            original_iterdir = Path.iterdir

            def changing_iterdir(path_self):
                if path_self == self.output_dir:
                    current = result_file.stat().st_size if result_file.exists() else 0
                    result_file.write_bytes(b"x" * (current + 1))
                return original_iterdir(path_self)

            with patch.object(Path, "iterdir", changing_iterdir):
                with self.assertRaises(SandboxLifecycleError):
                    launch(
                        self.wsb_path,
                        timeout_s=1,
                        expected_outputs={"result.json", "completion.json"},
                        output_dir=self.output_dir,
                    )

    @patch("iaaf.vm.sandbox.sandbox_available", return_value=True)
    @patch("iaaf.vm.sandbox.time.sleep", return_value=None)
    @patch("iaaf.vm.sandbox._close_sandbox_window", return_value=False)
    def test_launch_fails_when_shutdown_fails(
        self, mock_close, mock_sleep, mock_available
    ):
        """Stable outputs but shutdown fails → SandboxLifecycleError."""
        with patch("iaaf.vm.sandbox.subprocess.Popen") as mock_popen:
            self._mock_popen(mock_popen)
            self._stable_output_files({"result.json", "completion.json"})

            with self.assertRaises(SandboxLifecycleError):
                launch(
                    self.wsb_path,
                    timeout_s=5,
                    expected_outputs={"result.json", "completion.json"},
                    output_dir=self.output_dir,
                )

    @patch("iaaf.vm.sandbox.sandbox_available", return_value=True)
    @patch("iaaf.vm.sandbox.time.sleep", return_value=None)
    @patch("iaaf.vm.sandbox._close_sandbox_window", return_value=True)
    def test_launcher_result_failed_on_lifecycle_error(
        self, mock_close, mock_sleep, mock_available
    ):
        """VmLauncher.execute() converts SandboxLifecycleError into failed result."""
        launcher = VmLauncher(
            exchange_root=self.exchange_root,
            runtime_source=self.runtime_source,
            timeout_s=1,
            memory_mb=256,
        )

        # Mock launch to raise SandboxLifecycleError
        with patch(
            "iaaf.vm.launcher.launch", side_effect=SandboxLifecycleError("boom")
        ):
            result = launcher.execute(
                round_id="test-round",
                candidate_input={"candidate_main.py": b"print(1)"},
                expected_outputs={"result.json"},
            )

        self.assertIsInstance(result, LauncherResult)
        self.assertFalse(result.success)
        self.assertEqual(result.returncode, -1)
        self.assertIn("sandbox_lifecycle", result.error.lower())


if __name__ == "__main__":
    unittest.main()