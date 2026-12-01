# Локальная установка и проверка Mull

ИИ Codex скачал официальные пакеты Mull 0.39.1 и плагина LLVM 22.1.8 для
Debian 13, сверил SHA-256 с сохранённым ранее рецептом `docs/environment/mull22/PKGBUILD`
и распаковал их без root в игнорируемый каталог `.tools/mull22/`. Контрольные
суммы: core `154b16f59a28abfcb7e4b8b8854fb935939b9a35a41672a5258528a96a6e6b03`,
plugin `4a6d012146d7a0b30860749a4c8dabd5aa2b98b05ff5ddec6f1c492f8a3e8c5c`.
Двоичные файлы Debian запустились с установленными библиотеками Fedora и Clang
22.1.8; это экспериментальная локальная установка, а не пакет Fedora.

Сборщик подключает каталог инструментов только для мутационного запуска через
монтирование только для чтения. Компилятор `/usr/bin/clang`; плагин и runner
используются из `/opt/unishop-mull` внутри песочницы. При отсутствии локального
каталога используются системные `/usr/lib/mull-ir-frontend-22` и
`/usr/bin/mull-runner`. Для воспроизводимости исходный код и журналы сохранены
в подкаталогах.

Первый пробный запуск `unfiltered`, служба `run-p93774-i52058.service`, включал
мутации в тестах, поэтому его оценка 76% не является оценкой исследуемой
программы. Добавлен конфигурационный фильтр Mull `^/src/src/.*`, затем в
`filtered`, служба `run-p96521-i96292.service`, обработан 181 мутант, 31
выжил, оценка Mull 82%. В журнале `filtered/logs/mutation.log` нет записей о
мутациях `tests/test_main.c`. Это проверка текущего рабочего дерева, а не
сравнение до и после усиления тестов: требование разобрать 10 и уничтожить
пять прежних выживших мутантов остаётся открытым.

В обоих запусках `MemoryMax=1G`, `MemorySwapMax=0`, `TasksMax=256`,
`RuntimeMaxSec=360`; пики соответственно 59,9 и 62,2 MiB, swap 0.
Инфраструктурные тесты после изменения сборщика: 12 прошли в службе
`run-p98242-i81458.service` с теми же лимитами, пик 16,6 MiB, swap 0.

```sh
systemd-run --user --wait --pipe --collect \
  --property=MemoryMax=1G --property=MemorySwapMax=0 \
  --property=TasksMax=256 --property=RuntimeMaxSec=360 \
  --working-directory="$PWD" /usr/bin/python3 "$PWD/scripts/collect_baseline.py" \
  --worktree "$PWD" --output-root /tmp/unishop-mull-filtered mutation
```
