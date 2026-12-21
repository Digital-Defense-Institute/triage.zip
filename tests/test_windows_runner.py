"""Exercise process failure and timeout handling without running a collector."""
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PWSH = shutil.which('pwsh')


@unittest.skipUnless(PWSH, 'PowerShell is unavailable')
class WindowsRunnerTests(unittest.TestCase):
    def test_script_parses(self):
        result = subprocess.run([PWSH, '-NoProfile', '-Command',
            f"$tokens=$null; $errors=$null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{ROOT}/scripts/run_windows_collection.ps1', "
            "[ref]$tokens, [ref]$errors) | Out-Null; if ($errors) { $errors; exit 1 }"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_execution_diagnostics_are_redacted(self):
        for scenario, expected in (
                ('launch', {'failure_reason': 'collector_launch_failed'}),
                ('timeout', {'failure_reason': 'collector_timeout'}),
                ('nonzero', {'failure_reason': 'collector_nonzero_exit',
                             'collector_returncode': 7}),
                ('success', {})):
            with self.subTest(scenario=scenario):
                command = f". '{ROOT}/scripts/run_windows_collection.ps1'; "
                command += r'''
$mock = [pscustomobject]@{
    HasExited = $true
    TimedOut = $false
    ExitCode = 0
    KilledTree = $false
    Disposed = $false
}
$mock | Add-Member ScriptMethod WaitForExit {
    param($Milliseconds)
    if ($null -ne $Milliseconds) { return -not $this.TimedOut }
}
$mock | Add-Member ScriptMethod Kill {
    param($EntireTree)
    $this.KilledTree = $EntireTree
    $this.HasExited = $true
}
$mock | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
function Start-Process {
    if ($scenario -eq 'launch') { throw 'sensitive launch detail' }
    return $mock
}
if ($scenario -eq 'timeout') { $mock.HasExited = $false; $mock.TimedOut = $true }
if ($scenario -eq 'nonzero') { $mock.ExitCode = 7 }
$diagnostics = @{}
$caught = $false
try {
    Invoke-CollectorProcess -Executable 'fake' -WorkingDirectory '.' -Timeout 1 `
        -Stdout 'unused-out' -Stderr 'unused-err' -Diagnostics $diagnostics
} catch {
    $caught = $true
}
@{
    diagnostics = $diagnostics
    failed = $caught
    killed_tree = $mock.KilledTree
    disposed = $mock.Disposed
} | ConvertTo-Json -Compress
'''
                result = subprocess.run(
                    [PWSH, '-NoProfile', '-Command', f"$scenario = '{scenario}'; " + command],
                    capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn('sensitive launch detail', result.stdout + result.stderr)
                receipt = json.loads(result.stdout)
                self.assertEqual(receipt['diagnostics'], expected)
                self.assertEqual(receipt['failed'], scenario != 'success')
                self.assertEqual(receipt['killed_tree'], scenario == 'timeout')
                self.assertEqual(receipt['disposed'], scenario != 'launch')

    @unittest.skipIf(__import__('sys').platform == 'win32', 'Unix fake executables')
    def test_completion_failure_and_timeout(self):
        with tempfile.TemporaryDirectory() as folder:
            work = pathlib.Path(folder)
            for body, success, message in (
                    ('exit 0', True, ''), ('exit 7', False, 'code 7'),
                    ('sleep 30', False, 'execution timeout')):
                with self.subTest(body=body):
                    fake = work / 'fake-collector'
                    fake.write_text('#!/bin/sh\n' + body + '\n')
                    fake.chmod(0o700)
                    command = (
                        f". '{ROOT}/scripts/run_windows_collection.ps1'; "
                        f"Invoke-CollectorProcess -Executable '{fake}' -WorkingDirectory '{work}' "
                        f"-Timeout 1 -Stdout '{work}/stdout' -Stderr '{work}/stderr'")
                    result = subprocess.run([PWSH, '-NoProfile', '-Command', command],
                                            capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                    if message:
                        self.assertIn(message, result.stderr)

    @unittest.skipIf(__import__('sys').platform == 'win32', 'Non-Windows guard')
    def test_refuses_collection_on_developer_host(self):
        result = subprocess.run([PWSH, '-NoProfile', '-File',
                                 str(ROOT / 'scripts/run_windows_collection.ps1')],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('disposable GitHub-hosted Windows runner', result.stderr)


if __name__ == '__main__':
    unittest.main()
