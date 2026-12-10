#!/usr/bin/env python3
"""Показать журналы демонстрационной проверки и проверить её результаты."""

import json
from pathlib import Path
import sys
root, mode = Path(sys.argv[1]), sys.argv[2]
files = list(root.glob('baseline-*/metadata.json'))
if len(files) != 1:
    print('Не найдены метаданные результата.', file=sys.stderr)
    sys.exit(1)
report = files[0].parent
data = json.loads(files[0].read_text())
records = data.get('commands', [])
required = {'program': 'cli', 'tests': 'ctest', 'regression': 'ctest',
            'valgrind': 'valgrind', 'asan': 'sanitizer-tests',
            'ubsan': 'ubsan-tests', 'cppcheck': 'cppcheck',
            'static': 'cppcheck', 'coverage': 'coverage-text',
            'fuzz': 'fuzz-1000', 'mutation': 'mutation-pricing-expanded'}[mode]
if not any(item['name'] == required for item in records):
    print(f'Проверка {required} не выполнена: см. {files[0]}', file=sys.stderr)
    sys.exit(1)
shown = {'program': ['cli'], 'tests': ['ctest'], 'regression': ['ctest'],
         'valgrind': ['valgrind'], 'asan': ['sanitizer-tests'],
         'ubsan': ['ubsan-tests'], 'cppcheck': ['cppcheck'],
         'static': ['cppcheck', 'scan-build'],
         'coverage': ['coverage-text', 'coverage-branches'],
         'fuzz': ['fuzz-1000'],
         'mutation': ['mutation-pricing-baseline', 'mutation-pricing-expanded']}[mode]
for item in records:
    if item['name'] in shown:
        print(f"\n--- {item['name']} (код {item['exit_code']}) ---", flush=True)
        print((report / item['log']).read_text(errors='replace'), flush=True)
print(f'\nПолные журналы и метаданные: {report}', flush=True)
failed = [item for item in records if item['exit_code'] != 0]
if failed:
    print('Команды с ненулевым кодом: ' + ', '.join(
        f"{item['name']}={item['exit_code']}" for item in failed), file=sys.stderr)
    sys.exit(1)
