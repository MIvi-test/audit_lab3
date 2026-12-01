# Идемпотентность удаления отсутствующей позиции

Спецификация требует идемпотентности, но не определяет код возврата. Первый
тест ИИ Codex ошибочно требовал `US_OK`, а функция возвращает
`US_ERR_NOT_FOUND`. Служба `run-p106627-i63994.service` зафиксировала провал;
это не доказательство ошибки программы. Тест исправлен: два удаления другого
SKU возвращают одинаковый результат и не меняют существующую строку и её
количество после каждого вызова. Код программы не изменялся.

Служба `run-p107411-i96936.service`: все 46 тестов прошли, ASan/UBSan и
Valgrind вернули 0. Обе службы: память 1 GiB, swap 0, 256 задач, 360 секунд;
пики 160,8 и 159,1 MiB, swap 0. Снимки и журналы в `first/` и `corrected/`.

```sh
systemd-run --user --wait --pipe --collect \
  --property=MemoryMax=1G --property=MemorySwapMax=0 \
  --property=TasksMax=256 --property=RuntimeMaxSec=360 \
  --working-directory="$PWD" /usr/bin/python3 "$PWD/scripts/collect_baseline.py" \
  --worktree "$PWD" --output-root /tmp/unishop-idempotent-after unit sanitizers
```
