"""Test the lab's reporting and rejection semantics, not duplicated product behavior."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import lab


class ReportingTests(unittest.TestCase):
    def test_statuses_stay_distinct_and_html_is_escaped(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(lab, 'STATE', Path(directory)), \
                patch.object(lab, 'execute', return_value=lab.subprocess.CompletedProcess([], 0, 'test-commit', '')):
            report = lab.Report('market', 42)
            report.case('ok', lambda: 'verified')
            report.case('bad', lambda: lab.require(False, '<script>bad</script>'))
            report.case('blocked', lambda: (_ for _ in ()).throw(lab.Blocked('missing infrastructure')))
            report.case('skipped', lambda: (_ for _ in ()).throw(lab.Skipped('opt-in')))
            data = json.loads((report.path / 'report.json').read_text())
            self.assertEqual([x['status'] for x in data['results']], ['passed', 'failed', 'blocked', 'skipped'])
            page = (report.path / 'report.html').read_text()
            self.assertNotIn('<script>', page)
            self.assertIn('&lt;script&gt;', page)
            suite = ET.parse(report.path / 'junit.xml').getroot()
            self.assertEqual(suite.attrib['failures'], '1')
            self.assertEqual(suite.attrib['skipped'], '2')

    def test_probe_requires_eose_not_just_events(self):
        with patch.object(lab, 'probe', return_value=[['EVENT', 'lab', {}]]):
            with self.assertRaisesRegex(AssertionError, 'finish'):
                lab.query(lab.RELAY_A, {})

    def test_command_failure_is_not_silently_accepted(self):
        result = lab.subprocess.CompletedProcess([], 7, '', 'failure')
        with patch.object(lab.subprocess, 'run', return_value=result):
            with self.assertRaisesRegex(RuntimeError, 'exited 7'):
                lab.execute(['test'])

    def test_known_sensitive_fields_are_redacted(self):
        self.assertNotIn('abcdef', lab.redact('SATBRAID_NOSTR_SECRET=abcdef'))
        self.assertNotIn('lnbcrt123abc', lab.redact('lnbcrt123abc'))


if __name__ == '__main__':
    unittest.main()
