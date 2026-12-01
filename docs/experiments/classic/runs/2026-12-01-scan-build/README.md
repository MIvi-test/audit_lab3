# Scan-build после установки clang-analyzer

Пользователь установил пакет Fedora `clang-analyzer-22.1.8-4.fc44`. ИИ Codex
запустил проверку коммита `d52e047` в службе `run-p91362-i104194.service`:
1 GiB памяти, swap 0, 256 задач, 360 секунд; пик 203,7 MiB, swap 0.

```sh
systemd-run --user --wait --pipe --collect \
  --property=MemoryMax=1G --property=MemorySwapMax=0 \
  --property=TasksMax=256 --property=RuntimeMaxSec=360 \
  --working-directory="$PWD" /usr/bin/python3 "$PWD/scripts/collect_baseline.py" \
  --revision HEAD --output-root /tmp/unishop-scan-installed static
```

Сборка под scan-build выполнена, анализатор вывел два предупреждения в
`us_backup_file` на повторном `fread`, совпадающие с прямым анализом в
`../2026-12-01-clang-direct/`. `scan-build --status-bugs` вернул 1; сборщик
и служба вернули 0, поэтому успех службы не означает отсутствия предупреждений.
Классификация пока не завершена. Отчёт HTML, созданный внутри временной
песочницы, сборщиком не экспортирован; консольный журнал и отдельные трассы
сохранены в `result/logs/`. Cppcheck вернул 0.
