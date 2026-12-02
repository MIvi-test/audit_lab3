# Сверка метаданных выборки ошибок

Codex сопоставил ссылки предварительной выборки с кодами команд в сохранённых `metadata.json`. Это проверка наличия кодов выполнения, не повтор тестов, не анализ причин отказа и не доказательство 25 независимых первопричин. Отрицательный код означает завершение сигналом; `—` означает отсутствие соответствующей команды в метаданных. Подробные oracle, трассы и ограничения — в [карточках](bugs.md).

| № | Карточка | До: CTest / тест / ASan+UBSan | После: CTest / тест / ASan+UBSan |
|---:|---|---|---|
| 1 | FILES: переполнение буфера пути при экспорте | [8 / 1 / 1](runs/2026-11-30-export-path/before/) | [0 / 0 / 0](runs/2026-11-30-export-path/after/) |
| 2 | STOCK-01: нельзя зарезервировать весь остаток | [8 / 1 / 1](runs/baseline-2026-11-23T13-52-11Z) | [0 / 0 / 0](runs/baseline-2026-11-23T13-55-41Z) |
| 3 | STOCK-01: отрицательное освобождение уменьшает остаток | [8 / 1 / —](runs/baseline-2026-11-23T13-56-34Z) | [0 / 0 / 0](runs/baseline-2026-11-23T13-56-51Z) |
| 4 | STOCK-01: переполнение остатка при освобождении | [8 / 1 / 1](runs/baseline-2026-11-23T13-58-12Z) | [0 / 0 / 0](runs/baseline-2026-11-23T13-58-45Z) |
| 5 | CART-01: повторное добавление заменяет количество | [8 / 1 / —](runs/baseline-2026-11-23T14-04-30Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-05-00Z) |
| 6 | CART-01: добавление за пределы полной корзины | [8 / -11 / 1](runs/baseline-2026-11-23T14-06-11Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-09-08Z) |
| 7 | CART-02: чтение за пределами корзины при удалении | [0 / 0 / 1](runs/baseline-2026-11-23T14-11-27Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-13-00Z) |
| 8 | NUM-01: сумма корзины сужается до int | [8 / 1 / 1](runs/baseline-2026-11-23T14-15-05Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-15-15Z) |
| 9 | NUM-01: переполнение int64_t при подсчёте корзины | [8 / 1 / 1](runs/baseline-2026-11-23T14-16-22Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-17-20Z) |
| 10 | PRODUCT-01: отрицательная цена принимается при создании товара | [8 / 1 / 1](runs/baseline-2026-11-23T14-18-35Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-18-42Z) |
| 11 | STR-01: не ограничена длина полей товара | [8 / 1 / 1](runs/baseline-2026-11-23T14-19-31Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-19-38Z) |
| 12 | PROD-01: SKU сохраняется без нормализации | [8 / 1 / 1](runs/baseline-2026-11-23T14-20-32Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-20-41Z) |
| 13 | PROD-01: пустой SKU принимается при создании товара | [8 / 1 / 1](runs/baseline-2026-11-23T14-20-58Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-21-03Z) |
| 14 | PRICE-01: скидка SAVE10 не применяется на границе | [8 / 1 / 1](runs/baseline-2026-11-23T14-21-32Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-21-39Z) |
| 15 | PRICE-02: FIXED5 делает стоимость товаров отрицательной | [8 / 1 / 1](runs/baseline-2026-11-23T14-22-23Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-22-29Z) |
| 16 | PRICE-03: VIP-скидка рассчитывается до применения купона | [8 / 1 / 1](runs/baseline-2026-11-23T14-23-04Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-23-10Z) |
| 17 | PRICE-04: налог рассчитывается до скидок | [8 / 1 / 1](runs/baseline-2026-11-23T14-23-50Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-24-01Z) |
| 18 | PRICE-04: отрицательная ставка налога принимается | [8 / 1 / 1](runs/baseline-2026-11-23T14-26-36Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-26-49Z) |
| 19 | ORDER-01: оплата разрешена из любого состояния | [8 / 1 / 1](runs/baseline-2026-11-23T14-35-40Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-35-53Z) |
| 20 | ORDER-01: отгрузка разрешена без оплаты | [8 / 1 / 1](runs/baseline-2026-11-23T14-36-52Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-37-08Z) |
| 21 | ORDER-01: отмена разрешена после отгрузки | [8 / 1 / 1](runs/baseline-2026-11-23T14-38-01Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-38-14Z) |
| 22 | ORDER-02: частичное резервирование не откатывается | [8 / 1 / 1](runs/baseline-2026-11-23T14-38-50Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-39-02Z) |
| 23 | STR-01: имя пользователя заказа копируется без проверки длины | [8 / 1 / 1](runs/baseline-2026-11-23T14-40-32Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-40-44Z) |
| 24 | PRICE-06: налог округляется вниз вместо half-up | [8 / 1 / 1](runs/baseline-2026-11-23T14-28-49Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-29-01Z) |
| 25 | NUM-01: переполнение итоговой цены при добавлении налога | [8 / 1 / 1](runs/baseline-2026-11-23T14-32-45Z) | [0 / 0 / 0](runs/baseline-2026-11-23T14-33-06Z) |

Для № 1 путь после исправления взят из карточки, а не из предварительной таблицы. Для № 7 обычные тесты до исправления прошли, а санитайзер завершился с кодом 1; поэтому считать одним только CTest этот дефект неподтверждённым было бы неверно. Коды сами по себе не устанавливают, что конкретный тест упал по ожидаемой причине: нужны журналы и карточка.

## Имена тестов и диагностика до исправления

Ниже — извлечённые строки `[FAIL]` обычного тестового бинарника; для сбоев памяти дополнительно указан тип диагностики. Это навигация по журналам, не замена проверки каждой трассы и её oracle.

| № | Сбой теста или диагностика |
|---:|---|
| 1 | `test_export_rejects_oversized_path`; ASan: stack-buffer-overflow |
| 2 | `test_product_reserve_boundaries` |
| 3 | `test_product_release_rejects_negative_quantity` |
| 4 | `test_product_release_rejects_stock_overflow`; UBSan: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int' |
| 5 | `test_cart_accumulates_existing_sku` |
| 6 | UBSan: index 16 out of bounds for type 'us_cart_line_t[16]' |
| 7 | ASan: stack-buffer-overflow |
| 8 | `test_cart_subtotal_above_int_max` |
| 9 | `test_cart_subtotal_rejects_multiplication_overflow`, `test_cart_subtotal_rejects_addition_overflow`; UBSan: signed integer overflow: 9223372036854775807 * 2 cannot be represented in type 'int64_t' (aka 'long') |
| 10 | `test_product_init_price_boundary` |
| 11 | `test_product_init_string_boundaries`, `test_product_init_rejects_long_name` |
| 12 | `test_product_normalizes_sku` |
| 13 | `test_product_rejects_empty_sku` |
| 14 | `test_save10_threshold` |
| 15 | `test_fixed5_clamps_discounted_base` |
| 16 | `test_vip_applies_after_coupon` |
| 17 | `test_tax_applies_after_discounts` |
| 18 | `test_tax_basis_points_boundaries` |
| 19 | `test_order_pay_transitions` |
| 20 | `test_order_ship_transitions` |
| 21 | `test_order_cancel_transitions` |
| 22 | `test_order_rolls_back_partial_reservation` |
| 23 | `test_order_rejects_long_username` |
| 24 | `test_tax_rounds_half_up` |
| 25 | `test_total_rejects_addition_overflow`; UBSan: signed integer overflow: 9223372036854775807 + 9223372036854775807 cannot be represented in type 'int64_t' (aka 'long') |

## Имена тестов после исправления

Сопоставление строк `[FAIL]` до и `[PASS]` после в обычных журналах; для № 7 имя взято из стека ASan. Отсутствие `[FAIL]` при аварийном завершении не означает отсутствие дефекта.

Дополнительно извлечён текст соответствующих функций `static void test_*` из
снимков `source/tests/test_main.c` до и после: во всех 27 сопоставленных
функциях текст совпал побайтно. Для № 6 имя взято из карточки, а не из
остановленного диагностикой UBSan журнала. Это сравнение самих функций, а не
всего test harness, сборочной конфигурации или зависимостей; оно не доказывает
отсутствие других изменений между снимками.

| № | Сопоставленный тест и результат после |
|---:|---|
| 1 | `test_export_rejects_oversized_path`: PASS |
| 2 | `test_product_reserve_boundaries`: PASS |
| 3 | `test_product_release_rejects_negative_quantity`: PASS |
| 4 | `test_product_release_rejects_stock_overflow`: PASS |
| 5 | `test_cart_accumulates_existing_sku`: PASS |
| 6 | `test_cart_capacity_and_existing_item`: PASS; имя до исправления взято из карточки; UBSan остановился на выходе за массив до вывода строки теста |
| 7 | `test_cart_remove_last_from_full_cart`: PASS |
| 8 | `test_cart_subtotal_above_int_max`: PASS |
| 9 | `test_cart_subtotal_rejects_multiplication_overflow`: PASS; `test_cart_subtotal_rejects_addition_overflow`: PASS |
| 10 | `test_product_init_price_boundary`: PASS |
| 11 | `test_product_init_string_boundaries`: PASS; `test_product_init_rejects_long_name`: PASS |
| 12 | `test_product_normalizes_sku`: PASS |
| 13 | `test_product_rejects_empty_sku`: PASS |
| 14 | `test_save10_threshold`: PASS |
| 15 | `test_fixed5_clamps_discounted_base`: PASS |
| 16 | `test_vip_applies_after_coupon`: PASS |
| 17 | `test_tax_applies_after_discounts`: PASS |
| 18 | `test_tax_basis_points_boundaries`: PASS |
| 19 | `test_order_pay_transitions`: PASS |
| 20 | `test_order_ship_transitions`: PASS |
| 21 | `test_order_cancel_transitions`: PASS |
| 22 | `test_order_rolls_back_partial_reservation`: PASS |
| 23 | `test_order_rejects_long_username`: PASS |
| 24 | `test_tax_rounds_half_up`: PASS |
| 25 | `test_total_rejects_addition_overflow`: PASS |
