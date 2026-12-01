# Прямой запуск Clang Static Analyzer

ИИ Codex добавил в сборщик запуск `clang --analyze` для каждого файла `src/`
с C11 и путём заголовков; проверка `scan-build` сохранена отдельно. Снимок
исходников и журналы — в `result/`. Служба `run-p84366-i56754.service`:
`MemoryMax=1G`, `MemorySwapMax=0`, `TasksMax=256`, `RuntimeMaxSec=360`, пик
77,1 MiB, swap 0. Все восемь вызовов clang и cppcheck вернули 0; итог службы
1 из-за отсутствующего `scan-build` (127). Нулевой код clang не означает
отсутствие предупреждений.

В `files.c` Clang сообщил два предупреждения `unix.Stream` на цикле `fread`:
возможное повторное чтение после ошибки частичного чтения и повторное чтение
после достижения EOF. Первая трасса правдоподобна при ошибке ввода после
частичного чтения и требует воспроизведения с инъекцией ошибки; это кандидат,
а не подтверждённая ошибка. Вторая описывает лишний вызов чтения после EOF;
её практическое влияние и классификация требуют проверки. Остальные журналы
clang не содержат предупреждений. Эти результаты не доказывают отсутствие
других проблем.

```sh
systemd-run --user --wait --pipe --collect \
  --property=MemoryMax=1G --property=MemorySwapMax=0 \
  --property=TasksMax=256 --property=RuntimeMaxSec=360 \
  --working-directory="$PWD" /usr/bin/python3 "$PWD/scripts/collect_baseline.py" \
  --worktree "$PWD" --output-root /tmp/unishop-clang-direct static
```

Инфраструктурные тесты `python3 -m unittest discover -s scripts/tests -v`
прошли: 12 тестов, служба `run-p84917-i56785.service`, те же лимиты, пик
16,5 MiB, swap 0. Они не входят в квоту тестов UniShop.
