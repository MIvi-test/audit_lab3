import pathlib, subprocess, sys
root = pathlib.Path('/sys/fs/cgroup')
line = pathlib.Path('/proc/self/cgroup').read_text().strip()
path = root / line.split('::', 1)[1].lstrip('/')
limits = {key: (path / key).read_text().strip() for key in ('memory.max', 'memory.swap.max', 'pids.max')}
print('effective_limits:', limits, flush=True)
if limits != {'memory.max': '1073741824', 'memory.swap.max': '0', 'pids.max': '256'}:
    sys.exit('unexpected cgroup limits')
sys.exit(subprocess.call([sys.executable, '-m', 'unittest', 'discover', '-s', 'scripts/tests', '-v']))
