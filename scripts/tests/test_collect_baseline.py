"""Infrastructure regressions; these do not count as UniShop unit tests."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
import sys
from unittest import mock
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

SPEC = importlib.util.spec_from_file_location(
    'collect_baseline', Path(__file__).resolve().parents[1] / 'collect_baseline.py')
collector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(collector)


class BaselineConfigurationTests(unittest.TestCase):
    # Requirement: collect package information on Fedora. Category: compatibility.
    # Input: rpm available, pacman absent. Expected: rpm output and status recorded.
    def test_package_inventory_uses_rpm_when_pacman_absent(self):
        with mock.patch.object(collector.shutil, 'which', side_effect=[None, '/usr/bin/rpm']):
            with mock.patch.object(collector, 'command', return_value=SimpleNamespace(
                    returncode=0, stdout='example-package\n', stderr='')) as run:
                result = collector.package_inventory()
        run.assert_called_once_with(['rpm', '-qa'])
        self.assertIn('exit_code: 0', result)
        self.assertIn('example-package', result)

    # Requirement: absent package managers must not abort collection.
    # Category: failure injection. Input: neither manager exists. Expected: explanation.
    def test_package_inventory_handles_absent_managers(self):
        with mock.patch.object(collector.shutil, 'which', return_value=None):
            self.assertIn('unavailable', collector.package_inventory())

    # Requirement: repeat from the original program. Category: normal.
    # Input: no revision option. Expected: original commit, never moving HEAD.
    def test_default_revision_is_original_commit(self):
        options = collector.parse_options([])
        self.assertEqual(options.revision, '6158118b53b4d210e0544fcc78d76b4d22ac2aa3')
        self.assertEqual(options.checks, ['all'])

    # Requirement: allow explicit measurements of another revision. Category: normal.
    # Input: --revision HEAD coverage. Expected: explicit selection preserved.
    def test_explicit_revision_and_checks(self):
        options = collector.parse_options(['--revision', 'HEAD', 'coverage'])
        self.assertEqual(options.revision, 'HEAD')
        self.assertEqual(options.checks, ['coverage'])

    # Requirement: keep documented launch commands usable. Category: compatibility.
    # Input: legacy --cgroup-memory flag. Expected: accepted with selected checks.
    def test_existing_systemd_command_remains_valid(self):
        options = collector.parse_options(['--cgroup-memory', 'all', 'mutation'])
        self.assertEqual(options.checks, ['all', 'mutation'])

    # Requirement: check pending regressions without measuring another revision.
    # Category: normal. Input: explicit worktree; expected: snapshot mode selected.
    def test_selects_explicit_worktree_snapshot(self):
        options = collector.parse_options(['--worktree', '/tmp/fixture', 'ubsan'])
        self.assertEqual(options.worktree, Path('/tmp/fixture'))
        self.assertEqual(options.checks, ['ubsan'])

    # Requirement: avoid ambiguous provenance. Category: malformed.
    # Input: both snapshot and revision selectors. Expected: parser rejects.
    def test_rejects_combined_revision_and_worktree(self):
        with self.assertRaises(SystemExit):
            collector.parse_options(['--worktree', '/tmp/fixture', '--revision', 'HEAD'])

    # Requirement: reject missing resource limits. Category: negative/boundary.
    # Inputs: unlimited memory, >1 GiB, or nonzero swap (each case below).
    # Expected: SystemExit before launching a workload; fixtures unchanged.
    def test_rejects_unbounded_or_excessive_memory_and_swap(self):
        cases = [
            ('max', '0'),  # No memory cap: reject.
            (str(1024**3 + 1), '0'),  # One byte over the cap: reject.
            (str(1024**3), '1'),  # Swap permitted: reject.
            (str(1024**3), 'max'),  # Unlimited swap: reject.
        ]
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            for memory, swap in cases:
                with self.subTest(memory=memory, swap=swap):
                    (directory / 'memory.max').write_text(memory)
                    (directory / 'memory.swap.max').write_text(swap)
                    with self.assertRaises(SystemExit):
                        collector.read_cgroup_memory(directory)
                    self.assertEqual((directory / 'memory.max').read_text(), memory)
                    self.assertEqual((directory / 'memory.swap.max').read_text(), swap)

    # Requirement: accept configured limits and record actual values. Category: boundary.
    # Input: exactly 1 GiB and no swap. Expected: values returned for metadata.
    def test_accepts_memory_cap_boundary(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory / 'memory.max').write_text(str(1024**3))
            (directory / 'memory.swap.max').write_text('0')
            limits = collector.read_cgroup_memory(directory)
            self.assertEqual(limits['memory_max_bytes'], 1024**3)
            self.assertEqual(limits['memory_swap_max_bytes'], 0)


if __name__ == '__main__':
    unittest.main()
