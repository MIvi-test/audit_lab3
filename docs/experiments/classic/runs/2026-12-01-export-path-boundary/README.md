# Граница размера пути CSV

ИИ Codex добавил тест пути, отформатированная длина которого равна размеру
128-байтового буфера: каталог из 125 символов, разделитель и имя из двух
символов. Для завершающего нуля места нет, ожидается `US_ERR_RANGE`.

В службе `run-p115668-i139596.service` все 49 тестов прошли; Valgrind,
ASan/UBSan и cppcheck вернули 0. Scan-build вернул 1 из-за двух ранее
зафиксированных предупреждений; нулевой код службы не означает их отсутствия.
Ограничения: память 1 GiB, swap 0, 256 задач, 360 секунд; пик 159,1 MiB,
swap 0. Полные снимки и журналы в `result/`.

Сравнение с `../2026-12-01-cart-boundaries/result/`: исходники программы и
настройки Mull не изменялись, обработан 181 мутант. Ранее выживший мутант
`files.c:37:48` (`>=` → `>`) уничтожен; число выживших уменьшилось с 22 до 21.
Тест проверяет статус, но не подтверждает отсутствие открытия файла отдельно:
фиктивный каталог не существует, поэтому в мутанте ожидается ошибка ввода-вывода.

```sh
systemd-run --user --wait --pipe --collect \
  --property=MemoryMax=1G --property=MemorySwapMax=0 \
  --property=TasksMax=256 --property=RuntimeMaxSec=360 \
  --working-directory="$PWD" /usr/bin/python3 "$PWD/scripts/collect_baseline.py" \
  --worktree "$PWD" --output-root /tmp/unishop-path-boundary \
  unit sanitizers static coverage mutation
```
