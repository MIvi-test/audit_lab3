"""Infrastructure regressions; these do not count as UniShop unit tests."""

import importlib.util
import ast
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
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
    # Requirement: reproducible initial parser seeds. Category: infrastructure.
    # Input: two empty directories. Expected: identical names and content,
    # including maximum-size boundary inputs and a valid product record.
    def test_fuzz_seed_generator_is_deterministic(self):
        generator = Path(__file__).resolve().parents[2] / 'fuzz/generate_corpus.py'
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            for directory in (first, second):
                subprocess.run([sys.executable, str(generator), directory],
                               check=True, capture_output=True)
            left = {p.name: p.read_bytes() for p in Path(first).iterdir()}
            right = {p.name: p.read_bytes() for p in Path(second).iterdir()}
        self.assertEqual(left, right)
        self.assertIn(b'A,Keyboard,1000,5\n', left.values())
        self.assertIn(b'X' * 95, left.values())
        self.assertIn(b'X' * 96, left.values())

    # Requirement: a million-input fuzz run needs the extended budget.
    # Category: configuration. Input: fuzz-full with and without --long-checks.
    # Expected: reject the short budget and accept the explicit long budget.
    def test_full_fuzz_requires_long_checks(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                collector.parse_options(['fuzz-full'])
        self.assertEqual(collector.parse_options(['--long-checks', 'fuzz-full']).checks,
                         ['fuzz-full'])

    # Requirement: oversized tool logs retain both first output and final summary.
    # Category: infrastructure boundary. Input: a command writing more than
    # the configured byte limit. Expected: head, tail and truncation marker.
    def test_long_log_preserves_start_and_end(self):
        tree = ast.parse(collector.RUNNER)
        run_node = next(node for node in tree.body
                        if isinstance(node, ast.FunctionDef) and node.name == 'run')
        with tempfile.TemporaryDirectory() as directory:
            source = ast.unparse(run_node).replace("Path('/scratch')", 'Path(' + repr(directory) + ')')
            namespace = {'os': os, 'Path': Path, 'subprocess': subprocess,
                         'time': time, 'json': json}
            exec(source, namespace)
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                result = namespace['run']('long-output', [sys.executable, '-c',
                    "import sys; sys.stdout.write('BEGIN' + 'x'*1024 + 'END')"], output_limit=80)
            record = json.loads(captured.getvalue())
        self.assertEqual(result, 0)
        self.assertTrue(record['output'].startswith('BEGIN'))
        self.assertTrue(record['output'].endswith('END'))
        self.assertIn('output truncated', record['output'])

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

    # Requirement: longer instrumented checks require explicit selection.
    # Category: configuration. Input: option omitted and supplied.
    # Expected: long limits disabled by default and enabled only when requested.
    def test_long_checks_requires_explicit_option(self):
        self.assertFalse(collector.parse_options([]).long_checks)
        self.assertTrue(collector.parse_options(['--long-checks', 'unit']).long_checks)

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
