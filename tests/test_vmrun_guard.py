"""VMを操作せず、コマンドの拒否・誤検出・監査記録を検証する。"""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from hookrules.hooks import malware_guard as guard


class VmrunGuardTests(unittest.TestCase):
    # 実Hookの標準入力から、Codexが認識する拒否JSONが返ることを確認する。
    def test_native_hook_decisions(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = Path(temporary) / 'guard_settings.json'
            settings.write_text('{}', encoding='utf-8')
            for event in ('PreToolUse', 'PermissionRequest'):
                payload = {'hook_event_name': event, 'tool_name': 'Bash',
                           'tool_input': {'command': 'vmrun list'}}
                result = subprocess.run([sys.executable, guard.__file__, '--settings', str(settings)],
                                        input=json.dumps(payload), text=True, capture_output=True)
                self.assertEqual(result.returncode, 0)
                specific = json.loads(result.stdout)['hookSpecificOutput']
                self.assertEqual(specific['hookEventName'], event)
                if event == 'PreToolUse':
                    self.assertEqual(specific['permissionDecision'], 'deny')
                else:
                    self.assertEqual(specific['decision']['behavior'], 'deny')

    # 実行位置、シェル経由、複合コマンドのいずれでも拒否する。
    def test_launch_forms(self):
        commands = [
            'vmrun list', 'VMRUN.EXE list', r'"C:\Program Files\VMware\vmrun.exe" list',
            r'& "C:\Program Files\VMware\vmrun.exe" list',
            'cmd /c vmrun list', 'cmd /c "vmrun list"',
            r'cmd /c "C:\Program Files\VMware\vmrun.exe"',
            'powershell -Command "vmrun list"',
            'pwsh -c "& vmrun list"', 'Write-Output ok; vmrun list',
            'echo ok && vmrun list', 'echo ok\nvmrun list',
            'Start-Process -FilePath "C:\\VMware\\vmrun.exe" -ArgumentList list',
            'saps vmrun.exe', 'cmd /c start "" vmrun list',
            'powershell -EncodedCommand ' + base64.b64encode('vmrun list'.encode('utf-16le')).decode(),
        ]
        for command in commands:
            with self.subTest(command=command):
                self.assertTrue(guard.invokes_vmrun(command))

    # 文書出力・ログ検索・ファイル参照の引数は起動と扱わない。
    def test_mentions_are_not_launches(self):
        for command in ['echo vmrun', 'Write-Output "vmrun list"',
                        'rg "vmrun" logs', 'Get-Content vmrun.log',
                        "Set-Content report.md 'vmrun transfer failed; vmrun list was not run'",
                        'python -c "print(\'vmrun\')"']:
            with self.subTest(command=command):
                self.assertFalse(guard.invokes_vmrun(command))

    # JSON配列型のshell引数もコマンドとして検査する。
    def test_array_payload(self):
        payload = {'tool_name': 'exec_command', 'tool_input': {'cmd': ['vmrun.exe', 'list']}}
        settings = {'enabled': True, 'allowed_mcp_server': 'r_akanaly_ghidra',
                    'allowed_mcp_tools': [], 'protected_paths': []}
        self.assertEqual(guard.evaluate_payload(settings, payload)[0], 1)

    # 許可済みMCPの説明文に現れるvmrunはHostコマンドではない。
    def test_mcp_is_unaffected(self):
        settings = {'enabled': True, 'allowed_mcp_server': 'r_akanaly_ghidra',
                    'allowed_mcp_tools': ['guest_analysis_request'], 'protected_paths': ['sample.zip']}
        payload = {'tool_name': 'mcp__r_akanaly_ghidra__guest_analysis_request',
                   'tool_input': {'binary_path': 'sample.zip', 'request': {
                       'action': 'finish_investigation', 'summary': 'vmrun transfer failed'}}}
        self.assertEqual(guard.evaluate_payload(settings, payload)[0], 0)

    # 実際のHook入口で拒否終了コードと資格情報を含まないJSONLを確認する。
    def test_cli_denial_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            settings = root / 'guard_settings.json'
            settings.write_text('{}', encoding='utf-8')
            result = subprocess.run([sys.executable, guard.__file__, '--settings', str(settings),
                                     '--command', 'vmrun -gp secret-test-value list'], capture_output=True)
            self.assertEqual(result.returncode, 1)
            raw = (root / 'vmrun_denials.jsonl').read_text(encoding='utf-8')
            self.assertNotIn('secret-test-value', raw)
            self.assertEqual(json.loads(raw)['event'], 'vmrun_execution_denied')
            self.assertEqual(len(json.loads(raw)['command_sha256']), 64)

    # 記録先に書けなくても拒否を維持し、元コマンドを標準出力へ漏らさない。
    def test_audit_failure_stays_denied(self):
        with tempfile.TemporaryDirectory() as temporary:
            settings = Path(temporary) / 'guard_settings.json'
            settings.write_text('{}', encoding='utf-8')
            with patch.object(sys, 'argv', ['guard', '--settings', str(settings), '--command', 'vmrun list']), \
                 patch.object(guard, 'record_vmrun_denial', side_effect=PermissionError), \
                 patch('builtins.print') as output:
                self.assertEqual(guard.main(), 1)
                self.assertIn('audit could not be written', output.call_args.args[0])

    # 現行のコマンドツール名でHookが起動する設定であることを確認する。
    def test_matchers(self):
        import re
        data = json.loads((Path(guard.__file__).parents[1] / 'hooks.json').read_text())
        for event in ('PreToolUse', 'PermissionRequest'):
            pattern = data['hooks'][event][0]['matcher']
            for name in ('exec_command', 'functions.exec_command', 'shell_command', 'Bash', 'shell'):
                self.assertIsNotNone(re.fullmatch(pattern, name))
