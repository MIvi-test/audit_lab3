# Имя пользователя длиннее буфера заказа

ИИ Codex добавил тест для имени из 33 символов при буфере размера 32. При
создании заказа ожидается `US_ERR_RANGE`, неизменные заказ, корзина и товар.
Служба `run-p121674-i128246.service`: память 1 GiB, swap 0, 256 задач,
360 секунд; пик 159,6 MiB, swap 0. Все 50 тестов прошли; Valgrind, ASan/UBSan
и cppcheck вернули 0. Scan-build вернул 1 из-за двух ранее зафиксированных
предупреждений; нулевой код службы не доказывает отсутствие предупреждений.

Сравнение с `../2026-12-01-export-path-boundary/result/`: исходники программы
и настройки Mull не изменялись, обработан 181 мутант. Ранее выживший мутант
`order.c:13:19` (`<` → `<=`) уничтожен; число выживших уменьшилось с 21 до 20.
Этот результат является поведением конкретного мутанта на новом тесте, а не
свидетельством отсутствия других проблем с именами. Снимки и журналы в `result/`.

```sh
systemd-run --user --wait --pipe --collect \
  --property=MemoryMax=1G --property=MemorySwapMax=0 \
  --property=TasksMax=256 --property=RuntimeMaxSec=360 \
  --working-directory="$PWD" /usr/bin/python3 "$PWD/scripts/collect_baseline.py" \
  --worktree "$PWD" --output-root /tmp/unishop-order-name-boundary \
  unit sanitizers static coverage mutation
```
