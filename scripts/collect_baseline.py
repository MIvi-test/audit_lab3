#!/usr/bin/env python3
"""Measure a Git revision or explicit worktree snapshot in isolation."""

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from artifact_transfer import MAX_FILES, MAX_TOTAL_BYTES, save_input

ROOT = Path(__file__).resolve().parents[1]
BASELINE_REVISION = '6158118b53b4d210e0544fcc78d76b4d22ac2aa3'
SAFE_ENV = {"PATH": "/usr/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC"}


def command(args, timeout=30):
    return subprocess.run(args, cwd=ROOT, env=SAFE_ENV, capture_output=True,
                          text=True, timeout=timeout)


def package_inventory():
    """Record installed packages without assuming a particular distribution."""
    for executable, args in [('pacman', ['-Q']), ('rpm', ['-qa'])]:
        if shutil.which(executable, path=SAFE_ENV['PATH']):
            result = command([executable, *args])
            return (f'command: {executable} {" ".join(args)}\n'
                    f'exit_code: {result.returncode}\n'
                    f'{result.stdout}{result.stderr}')
    return 'Package inventory unavailable: neither pacman nor rpm is installed.\n'


RUNNER = r'''
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time
from artifact_transfer import collect_inputs

# Inherited by builds, analyzers and programs. tmpfs separately limits total disk.
resource.setrlimit(resource.RLIMIT_CPU, (180, 180))
resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))
resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024**2, 16 * 1024**2))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
Path('/scratch/home').mkdir()
Path('/scratch/tmp').mkdir()
checks = set(sys.argv[1:] or ['all'])
if 'cgroup-memory' in checks:
    # The parent verifies an OS-enforced cgroup limit before starting the sandbox.
    # RLIMIT_DATA also limits ASan's shadow mapping, so use the cgroup instead.
    checks.remove('cgroup-memory')
else:
    resource.setrlimit(resource.RLIMIT_DATA, (1024**3, 1024**3))

def run(name, argv, timeout=90, extra_env=None, output_limit=512 * 1024):
    started = time.monotonic()
    env = dict(os.environ)
    env.update(extra_env or {})
    output = Path('/scratch') / (name + '.output')
    try:
        with output.open('wb') as stream:
            process = subprocess.Popen(argv, stdout=stream, stderr=subprocess.STDOUT, env=env,
                                       start_new_session=True)
            try:
                rc = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                import signal
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                rc = 124
        data = output.read_bytes()
        if len(data) > output_limit:
            head_size = output_limit // 2
            tail_size = output_limit - head_size
            text = (data[:head_size].decode('utf-8', errors='replace') +
                    '\n[output truncated at configured byte limit; tail follows]\n' +
                    data[-tail_size:].decode('utf-8', errors='replace'))
        else:
            text = data.decode('utf-8', errors='replace')
    except OSError as error:
        rc, text = 127, str(error)
    print(json.dumps({'name': name, 'command': argv, 'extra_env': extra_env or {},
                      'exit_code': rc, 'seconds': round(time.monotonic() - started, 3),
                      'output': text}), flush=True)
    return rc

def build(name, options):
    directory = '/scratch/' + name
    if run(name + '-configure', ['cmake', '-S', '/src', '-B', directory,
                                '-DCMAKE_BUILD_TYPE=Debug'] + options):
        return False
    return run(name + '-build', ['cmake', '--build', directory, '--parallel', '2']) == 0

if checks & {'all', 'unit', 'cli', 'valgrind', 'regression'} and build('build', ['-DCMAKE_C_COMPILER=gcc']):
    if checks & {'all', 'unit', 'regression'}:
        run('ctest', ['ctest', '--test-dir', '/scratch/build', '--output-on-failure'])
    if checks & {'all', 'unit'}:
        run('unit-tests', ['/scratch/build/unishop_tests'])
    if checks & {'all', 'unit', 'cli'}:
        run('cli', ['/scratch/build/unishop_cli'])
    if checks & {'all', 'unit', 'valgrind'}:
        run('valgrind', ['valgrind', '--leak-check=full', '--show-leak-kinds=all',
                        '--track-origins=yes', '--error-exitcode=99',
                        '/scratch/build/unishop_tests'])
        for module in ('pricing', 'files', 'order', 'storage', 'files_fault'):
            binary = '/scratch/build/unishop_' + module + '_unit_tests'
            if Path(binary).is_file():
                run('valgrind-' + module + '-unit-tests',
                    ['valgrind', '--leak-check=full', '--show-leak-kinds=all',
                     '--track-origins=yes', '--error-exitcode=99', binary])

if 'all' in checks and build('build-clang', ['-DCMAKE_C_COMPILER=clang']):
    run('clang-unit-tests', ['/scratch/build-clang/unishop_tests'])

if checks & {'all', 'sanitizers'} and build('build-san', ['-DCMAKE_C_COMPILER=clang', '-DENABLE_SANITIZERS=ON']):
    sanitizer_env = {'ASAN_OPTIONS': 'detect_leaks=1', 'UBSAN_OPTIONS': 'halt_on_error=1'}
    run('sanitizer-tests', ['/scratch/build-san/unishop_tests'], extra_env=sanitizer_env)
    if Path('/scratch/build-san/unishop_pricing_unit_tests').is_file():
        run('sanitizer-pricing-unit-tests', ['/scratch/build-san/unishop_pricing_unit_tests'], extra_env=sanitizer_env)
    if Path('/scratch/build-san/unishop_files_unit_tests').is_file():
        run('sanitizer-files-unit-tests', ['/scratch/build-san/unishop_files_unit_tests'], extra_env=sanitizer_env)
    if Path('/scratch/build-san/unishop_order_unit_tests').is_file():
        run('sanitizer-order-unit-tests', ['/scratch/build-san/unishop_order_unit_tests'], extra_env=sanitizer_env)
    if Path('/scratch/build-san/unishop_storage_unit_tests').is_file():
        run('sanitizer-storage-unit-tests', ['/scratch/build-san/unishop_storage_unit_tests'], extra_env=sanitizer_env)
    if Path('/scratch/build-san/unishop_files_fault_unit_tests').is_file():
        run('sanitizer-files-fault-unit-tests', ['/scratch/build-san/unishop_files_fault_unit_tests'], extra_env=sanitizer_env)
    run('sanitizer-cli', ['/scratch/build-san/unishop_cli'], extra_env=sanitizer_env)

if checks & {'all', 'coverage'} and build('build-cov', ['-DCMAKE_C_COMPILER=gcc', '-DENABLE_COVERAGE=ON']):
    # Older revisions have no module-test selection; label those as mixed.
    if Path('/scratch/build-cov/unishop_pricing_unit_tests').is_file():
        run('coverage-unit-tests', ['/scratch/build-cov/unishop_tests'],
            extra_env={'UNISHOP_UNIT_ONLY': '1'})
        run('coverage-pricing-unit-tests', ['/scratch/build-cov/unishop_pricing_unit_tests'])
        if Path('/scratch/build-cov/unishop_files_unit_tests').is_file():
            run('coverage-files-unit-tests', ['/scratch/build-cov/unishop_files_unit_tests'])
        if Path('/scratch/build-cov/unishop_order_unit_tests').is_file():
            run('coverage-order-unit-tests', ['/scratch/build-cov/unishop_order_unit_tests'])
        if Path('/scratch/build-cov/unishop_storage_unit_tests').is_file():
            run('coverage-storage-unit-tests', ['/scratch/build-cov/unishop_storage_unit_tests'])
        if Path('/scratch/build-cov/unishop_files_fault_unit_tests').is_file():
            run('coverage-files-fault-unit-tests', ['/scratch/build-cov/unishop_files_fault_unit_tests'])
    else:
        run('coverage-mixed-tests', ['/scratch/build-cov/unishop_tests'])
    options = ['gcovr', '--root', '/src', '/scratch/build-cov', '--filter', '/src/src/',
               '--gcov-object-directory', '/scratch/build-cov']
    run('coverage-text', options + ['--txt', '--txt-metric', 'line'])
    run('coverage-branches', options + ['--txt', '--txt-metric', 'branch'])
    run('coverage-json-summary', options + ['--json-summary'])
    run('coverage-html', options + ['--html-details', '--html-single-page',
                                  '--html-self-contained', '--output', '-'],
        output_limit=2 * 1024**2)

if checks & {'all', 'static', 'cppcheck'}:
    run('cppcheck', ['cppcheck', '--enable=warning,style,performance,portability',
                    '--inconclusive', '--error-exitcode=1', '--std=c11',
                    '-I/src/include', '/src/src'])
    run('cppcheck-xml', ['cppcheck', '--enable=warning,style,performance,portability',
                        '--inconclusive', '--error-exitcode=1', '--std=c11', '--xml',
                        '-I/src/include', '/src/src'])

if checks & {'all', 'static'}:
    # Analyze each translation unit even when the optional scan-build wrapper
    # is unavailable; keep the wrapper check below as a separate result.
    for source in sorted(Path('/src/src').glob('*.c')):
        run('clang-analyze-' + source.stem,
            ['clang', '--analyze', '-std=c11', '-I/src/include',
             '-Xanalyzer', '-analyzer-output=text', '-o', '/dev/null', str(source)])

# Configure through scan-build so CMake caches its compiler wrapper.
if checks & {'all', 'static'} and run('scan-configure', ['scan-build', '--use-cc=/usr/bin/clang',
                         '-o', '/scratch/scan-reports', 'cmake', '-S', '/src',
                         '-B', '/scratch/build-scan', '-DCMAKE_BUILD_TYPE=Debug']) == 0:
    run('scan-build', ['scan-build', '--status-bugs', '--use-cc=/usr/bin/clang',
                      '-o', '/scratch/scan-reports', 'cmake', '--build',
                      '/scratch/build-scan', '--clean-first', '--parallel', '2'])

if checks & {'all', 'fuzz', 'fuzz-1000', 'fuzz-full'} and build('build-fuzz', ['-DCMAKE_C_COMPILER=clang', '-DBUILD_TESTING=OFF',
                      '-DBUILD_FUZZERS=ON', '-DENABLE_SANITIZERS=ON',
                      '-DCMAKE_C_FLAGS=-fsanitize=fuzzer-no-link']):
    Path('/scratch/corpus').mkdir()
    Path('/scratch/artifacts').mkdir()
    # Older revisions have no generator; preserve their original smoke seeds.
    if Path('/src/fuzz/generate_corpus.py').is_file():
        corpus_ready = run('fuzz-generate-corpus', ['/usr/bin/python3',
                           '/src/fuzz/generate_corpus.py', '/scratch/corpus']) == 0
    else:
        Path('/scratch/corpus/valid').write_bytes(b'A,Keyboard,1000,5\n')
        Path('/scratch/corpus/malformed').write_bytes(b'not,a,product\n')
        corpus_ready = True
    if 'fuzz-full' in checks and corpus_ready:
        run('fuzz-full', ['/scratch/build-fuzz/fuzz_import', '/scratch/corpus',
                          '-seed=1', '-runs=1000000', '-max_len=256',
                          '-rss_limit_mb=256', '-timeout=2',
                          '-artifact_prefix=/scratch/artifacts/'], timeout=900)
    elif 'fuzz-1000' in checks and corpus_ready:
        run('fuzz-1000', ['/scratch/build-fuzz/fuzz_import', '/scratch/corpus',
                          '-seed=1', '-runs=1000', '-max_len=256',
                          '-rss_limit_mb=256', '-timeout=2',
                          '-artifact_prefix=/scratch/artifacts/'], timeout=90)
    elif corpus_ready:
        run('fuzz-smoke', ['/scratch/build-fuzz/fuzz_import', '/scratch/corpus',
                           '-seed=1', '-max_total_time=10', '-max_len=256',
                           '-rss_limit_mb=256', '-timeout=2',
                           '-artifact_prefix=/scratch/artifacts/'], timeout=25)

if 'ubsan' in checks and build('build-ubsan', ['-DCMAKE_C_COMPILER=clang',
        '-DCMAKE_C_FLAGS=-O1 -g -fno-omit-frame-pointer -fsanitize=undefined']):
    run('ubsan-tests', ['/scratch/build-ubsan/unishop_tests'],
        extra_env={'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'})
    run('ubsan-cli', ['/scratch/build-ubsan/unishop_cli'],
        extra_env={'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'})

if 'fuzz-ubsan' in checks:
    # Separate fallback: the original CMake fuzz target always enables ASan.
    # Explicit toolchain invocation changes instrumentation, not source files.
    sources = sorted(str(p) for p in Path('/src/src').glob('*.c') if p.name != 'main.c')
    argv = ['clang', '-std=c11', '-g', '-O1', '-fno-omit-frame-pointer',
            '-Wall', '-Wextra', '-Wpedantic', '-Wconversion', '-Wshadow',
            '-I/src/include', '-fsanitize=fuzzer,undefined', *sources,
            '/src/fuzz/fuzz_import.c', '-lm', '-o', '/scratch/fuzz-ubsan']
    if run('fuzz-ubsan-build', argv) == 0:
        Path('/scratch/corpus').mkdir()
        Path('/scratch/artifacts').mkdir()
        Path('/scratch/corpus/valid').write_bytes(b'A,Keyboard,1000,5\n')
        Path('/scratch/corpus/malformed').write_bytes(b'not,a,product\n')
        run('fuzz-ubsan-smoke', ['/scratch/fuzz-ubsan', '/scratch/corpus',
                '-seed=1', '-max_total_time=10', '-max_len=256', '-rss_limit_mb=256',
                '-timeout=2', '-artifact_prefix=/scratch/artifacts/'], timeout=25,
                extra_env={'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'})

if 'parser-repro' in checks:
    sources = sorted(str(p) for p in Path('/src/src').glob('*.c') if p.name != 'main.c')
    if run('parser-repro-build', ['clang', '-std=c11', '-O1', '-g',
            '-fno-omit-frame-pointer', '-fsanitize=undefined',
            '-I/src/include', '-I/src/tests', *sources, '/repro.c', '-lm',
            '-o', '/scratch/parser-repro']) == 0:
        run('parser-repro', ['/scratch/parser-repro'],
            extra_env={'UBSAN_OPTIONS': 'halt_on_error=1:print_stacktrace=1'})

local_mull = Path('/opt/unishop-mull')
mull_prefix = str(local_mull) if local_mull.is_dir() else '/usr'
if checks & {'mutation', 'mutation-pricing'}:
    # Mutating the test runner itself inflates the score and invalidates results.
    pattern = '^/src/src/pricing[.]c$' if 'mutation-pricing' in checks else '^/src/src/.*'
    Path('/scratch/mull.yml').write_text('includePaths:\n  - ' + pattern + '\n')
    os.environ['MULL_CONFIG'] = '/scratch/mull.yml'
if 'mutation' in checks and build('build-mull', [
        '-DCMAKE_C_COMPILER=/usr/bin/clang',
        '-DCMAKE_C_FLAGS=-g -grecord-command-line -fpass-plugin=' + mull_prefix + '/lib/mull-ir-frontend-22']):
    run('mutation-baseline-tests', ['/scratch/build-mull/unishop_tests'])
    # Surviving mutants are expected in this initial measurement; preserve score.
    run('mutation', [mull_prefix + '/bin/mull-runner', '--workers', '1', '--timeout', '1000',
                     '--no-cache', '--reporters', 'IDE', '--ide-reporter-show-killed',
                     '--allow-surviving', '/scratch/build-mull/unishop_tests'])

if 'mutation-pricing' in checks and build('build-mull-pricing', [
        '-DCMAKE_C_COMPILER=/usr/bin/clang',
        '-DCMAKE_C_FLAGS=-g -grecord-command-line -fpass-plugin=' + mull_prefix + '/lib/mull-ir-frontend-22']):
    binary = '/scratch/build-mull-pricing/unishop_pricing_unit_tests'
    if Path(binary).is_file():
        baseline_env = {'UNISHOP_MUTATION_BASELINE': '1'}
        run('mutation-pricing-baseline-tests', [binary], extra_env=baseline_env)
        run('mutation-pricing-expanded-tests', [binary])
        mull = [mull_prefix + '/bin/mull-runner', '--workers', '1', '--timeout', '5000',
                '--no-cache', '--reporters', 'IDE', '--ide-reporter-show-killed',
                '--allow-surviving', binary]
        run('mutation-pricing-baseline', mull, extra_env=baseline_env)
        run('mutation-pricing-expanded', mull)

# Export bounded fuzz inputs before the private tmpfs disappears. The host
# independently validates every payload; its report directory is never mounted.
artifacts, rejected = collect_inputs('/scratch')
print(json.dumps({'kind': 'artifacts', 'records': artifacts, 'rejected': rejected}), flush=True)
'''


def parse_options(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source_options = parser.add_mutually_exclusive_group()
    source_options.add_argument('--revision', default=BASELINE_REVISION,
                        help='Git revision to measure (default: original coursework commit)')
    source_options.add_argument('--worktree', type=Path,
                               help='Snapshot current source files from this worktree, including uncommitted tests')
    parser.add_argument('--output-root', type=Path, default=ROOT / 'docs/reports',
                        help='Trusted parent directory for the new report (never mounted into sandbox)')
    parser.add_argument('--cgroup-memory', action='store_true',
                        help='Compatibility flag; cgroup memory limits are always required')
    parser.add_argument('--long-checks', action='store_true',
                        help='Use longer CPU and wall limits for slow instrumented checks')
    parser.add_argument('checks', nargs='*', metavar='CHECK')
    options = parser.parse_args(argv)
    options.checks = options.checks or ['all']
    allowed = {'all', 'unit', 'sanitizers', 'static', 'coverage', 'ubsan', 'fuzz',
               'fuzz-ubsan', 'fuzz-full', 'fuzz-1000', 'parser-repro', 'mutation', 'mutation-pricing',
               'cli', 'valgrind', 'regression', 'cppcheck'}
    if not set(options.checks) <= allowed:
        parser.error('Checks: ' + ', '.join(sorted(allowed)))
    if 'fuzz-full' in options.checks and not options.long_checks:
        parser.error('fuzz-full requires --long-checks')
    return options


def read_cgroup_memory(directory=None):
    try:
        if directory is None:
            entry = next(line for line in Path('/proc/self/cgroup').read_text().splitlines()
                         if line.startswith('0::'))
            directory = Path('/sys/fs/cgroup') / entry[3:].lstrip('/')
        limit = (directory / 'memory.max').read_text().strip()
        swap = (directory / 'memory.swap.max').read_text().strip()
        if limit == 'max' or not 0 < int(limit) <= 1024**3 or swap != '0':
            raise ValueError('invalid memory or swap limit')
    except (OSError, ValueError, StopIteration) as error:
        raise SystemExit('Require cgroup MemoryMax <= 1 GiB and MemorySwapMax = 0; '
                         'launch through systemd-run --user (see AGENTS.md)') from error
    return {'path': str(directory), 'memory_max_bytes': int(limit),
            'memory_swap_max_bytes': int(swap)}


def main():
    options = parse_options()
    cpu_seconds = 900 if options.long_checks else 180
    command_seconds = 900 if options.long_checks else 90
    total_seconds = 1200 if options.long_checks else 360
    checks = options.checks
    # Reject an unbounded launch before creating reports or executing tools.
    cgroup_memory = read_cgroup_memory()
    tasks_max = (Path(cgroup_memory['path']) / 'pids.max').read_text().strip()
    if tasks_max == 'max' or not 0 < int(tasks_max) <= 256:
        raise SystemExit('Require cgroup TasksMax <= 256')
    cgroup_memory['tasks_max'] = int(tasks_max)
    source_root = options.worktree.resolve() if options.worktree else ROOT
    source_git = ['git', '-C', str(source_root)]
    requested_revision = 'HEAD' if options.worktree else options.revision
    resolved = command(source_git + ['rev-parse', '--verify', '--end-of-options',
                                     requested_revision + '^{commit}'])
    if resolved.returncode:
        raise SystemExit('Cannot resolve requested revision: ' + requested_revision)
    revision = resolved.stdout.strip()
    stamp = dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%dT%H-%M-%SZ')
    output = options.output_root.resolve() / ('baseline-' + stamp)
    output.mkdir(parents=True, exist_ok=False)
    (output / 'logs').mkdir()
    print('REPORT_DIRECTORY=' + str(output), flush=True)

    status = command(source_git + ['status', '--short']).stdout
    (output / 'working-tree.patch').write_text(command(source_git + ['diff', '--',
                                                      'src', 'include', 'tests', 'fuzz',
                                                      'CMakeLists.txt']).stdout)
    (output / 'git-status-before.txt').write_text(status)
    old_log = ROOT / 'build/Testing/Temporary/LastTest.log'
    if old_log.is_file():
        (output / 'previous-LastTest.log').write_text(old_log.read_text())

    tracked = command(source_git + (['ls-files', '--cached', '--others', '--exclude-standard']
                      if options.worktree else ['ls-tree', '-r', '--name-only', revision])).stdout.splitlines()
    selected = [name for name in tracked if name.startswith(('src/', 'include/', 'tests/', 'fuzz/'))
                or name in ['CMakeLists.txt', 'README.md']]
    manifest = []
    inventory = []
    for path in sorted((ROOT / 'build').rglob('*')):
        if path.is_file():
            stat = path.stat()
            inventory.append({'path': str(path.relative_to(ROOT)), 'size': stat.st_size,
                              'mtime_utc': dt.datetime.fromtimestamp(stat.st_mtime,
                                                dt.timezone.utc).isoformat(),
                              'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
    (output / 'existing-build-inventory.json').write_text(json.dumps(inventory, indent=2) + '\n')

    versions = {}
    for tool in ['gcc', 'clang', 'llvm-config', 'cmake', 'make', 'git', 'python3',
                 'gcovr', 'cppcheck', 'valgrind', 'bwrap', 'scan-build', 'mull-runner']:
        executable = shutil.which(tool)
        result = command([tool, '--help' if tool == 'scan-build' else '--version']) if executable else None
        versions[tool] = {'path': executable,
                          'version': (result.stdout + result.stderr).splitlines()[:3] if result else []}
    (output / 'environment.json').write_text(json.dumps({
        'os_release': Path('/etc/os-release').read_text(),
        'kernel': command(['uname', '-srmo']).stdout.strip(), 'tools': versions,
        'environment_allowlist': SAFE_ENV}, indent=2) + '\n')
    (output / 'packages.txt').write_text(package_inventory())

    records = []
    artifacts, artifact_rejections = [], []
    with tempfile.TemporaryDirectory(prefix='unishop-baseline-') as temp:
        source = Path(temp) / 'scratch' / 'source'
        source.mkdir(parents=True)
        for name in selected:
            current = source_root / name
            if not current.resolve().is_relative_to(source_root) or current.is_symlink():
                raise SystemExit('Refuse source outside selected worktree: ' + name)
            if options.worktree and not current.exists():
                continue  # A tracked deletion belongs to the selected snapshot.
            reference = subprocess.run(source_git + ['show', f'{revision}:{name}'], cwd=ROOT,
                                       env=SAFE_ENV, capture_output=True)
            if reference.returncode and not options.worktree:
                raise SystemExit('Cannot extract source: ' + name)
            baseline_data = reference.stdout if not reference.returncode else None
            working = current.read_bytes() if current.exists() else None
            data = working if options.worktree else baseline_data
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            if options.worktree:
                saved_source = output / 'source' / name
                saved_source.parent.mkdir(parents=True, exist_ok=True)
                saved_source.write_bytes(data)
            manifest.append({'path': name, 'executed_sha256': hashlib.sha256(data).hexdigest(),
                             'revision_sha256': hashlib.sha256(baseline_data).hexdigest() if baseline_data is not None else None,
                             'working_sha256': hashlib.sha256(working).hexdigest() if working is not None else None,
                             'working_matches_revision': working == baseline_data})
        runner = Path(temp) / 'runner.py'
        runner.write_text(RUNNER.replace('RLIMIT_CPU, (180, 180)',
                                         f'RLIMIT_CPU, ({cpu_seconds}, {cpu_seconds})')
                          .replace('timeout=90, extra_env',
                                   f'timeout={command_seconds}, extra_env'))
        args = ['unshare', '--user', '--map-root-user', '--mount', '--net',
                'bwrap', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
                '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
                '--symlink', 'usr/lib', '/lib', '--symlink',
                'usr/lib64' if Path('/usr/lib64').is_dir() else 'usr/lib', '/lib64',
                '--proc', '/proc', '--dev', '/dev', '--dir', '/etc',
                '--ro-bind', str(source), '/src', '--ro-bind', str(runner), '/runner.py',
                '--ro-bind', str(ROOT / 'scripts/artifact_transfer.py'), '/artifact_transfer.py',
                '--size', str(256 * 1024**2), '--tmpfs', '/scratch',
                '--chdir', '/scratch', '--clearenv']
        # Fedora's /usr/bin/ld points into /etc/alternatives, which is otherwise
        # deliberately absent from the sandbox. Preserve the selected linker.
        linker = Path('/usr/bin/ld')
        if linker.is_symlink() and os.readlink(linker) == '/etc/alternatives/ld':
            target = linker.resolve(strict=True)
            if not target.is_relative_to('/usr'):
                raise SystemExit('Refuse linker outside read-only /usr: ' + str(target))
            args.extend(['--dir', '/etc/alternatives', '--symlink',
                         str(target), '/etc/alternatives/ld'])
        if 'parser-repro' in checks:
            args.extend(['--ro-bind', str(ROOT / 'docs/repro/parser_bounds.c'), '/repro.c'])
        local_mull = ROOT / '.tools/mull22/usr'
        if set(checks) & {'mutation', 'mutation-pricing'} and local_mull.is_dir():
            args.extend(['--ro-bind', str(local_mull), '/opt/unishop-mull'])
        sandbox_env = dict(SAFE_ENV, HOME='/scratch/home', TMPDIR='/scratch/tmp')
        for key, value in sandbox_env.items():
            args.extend(['--setenv', key, value])
        args.extend(['/usr/bin/python3', '/runner.py', *checks])
        if cgroup_memory:
            args.append('cgroup-memory')
        with (output / 'sandbox.stderr.log').open('w') as errors:
            process = subprocess.Popen(args, cwd=ROOT, env=SAFE_ENV, stdout=subprocess.PIPE,
                                       stderr=errors, text=True, start_new_session=True)
            import threading
            def terminate():
                import signal
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            watchdog = threading.Timer(total_seconds, terminate)
            watchdog.start()
            try:
                for line in process.stdout:
                    record = json.loads(line)
                    if record.get('kind') == 'artifacts':
                        payloads = record['records']
                        if (len(artifacts) + len(payloads) > MAX_FILES
                                or sum(item['size'] for item in artifacts)
                                + sum(item['size'] for item in payloads) > MAX_TOTAL_BYTES):
                            raise ValueError('artifact bundle exceeds transfer limits')
                        for payload in payloads:
                            artifacts.append(save_input(output, payload))
                        artifact_rejections.extend(record['rejected'])
                        print(f'preserved fuzz inputs: {len(artifacts)}; '
                              f'rejected: {len(artifact_rejections)}', flush=True)
                        continue
                    text = record.pop('output')
                    log_name = ('coverage.html' if record['name'] == 'coverage-html'
                                else 'logs/' + record['name'] + '.log')
                    (output / log_name).write_text(text)
                    record['log'] = log_name
                    records.append(record)
                    print(f"{record['name']}: exit={record['exit_code']}, "
                          f"{record['seconds']}s", flush=True)
                sandbox_rc = process.wait()
            finally:
                watchdog.cancel()

    metadata = {'time_utc': stamp, 'revision': revision, 'requested_revision': requested_revision,
                'working_status': status, 'checks': checks,
                'scope': 'AI-operated isolated checks; completeness assessed in experiment journal',
                'collector_command': [sys.executable, *sys.argv],
                'source_used_for_execution': ('isolated read-only snapshot of selected worktree'
                                             if options.worktree else 'isolated read-only copy of resolved revision'),
                'source_worktree': str(source_root) if options.worktree else None,
                'manifest': manifest, 'commands': records, 'sandbox_exit_code': sandbox_rc,
                'artifacts': artifacts, 'artifact_rejections': artifact_rejections,
                'sandbox': {'network': 'separate empty network namespace',
                            'source_and_toolchain': 'read-only',
                            'writable': 'ephemeral /scratch tmpfs; private /dev and /proc',
                            'tmpfs_bytes': 256 * 1024**2,
                            'data_limit_bytes': None if cgroup_memory else 1024**3,
                            'cgroup_memory': cgroup_memory,
                            'cpu_seconds_per_process': cpu_seconds, 'process_limit': 256,
                            'file_size_limit_bytes': 16 * 1024**2, 'open_files_limit': 128,
                            'wall_seconds_total': total_seconds, 'wall_seconds_per_command': command_seconds,
                            'environment_allowlist': sandbox_env}}
    (output / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print('DONE=' + str(output), flush=True)
    # A successful sandbox process is not evidence that its tools existed.
    if not sandbox_rc and any(record['exit_code'] == 127 for record in records):
        return 1
    return sandbox_rc


if __name__ == '__main__':
    sys.exit(main())
