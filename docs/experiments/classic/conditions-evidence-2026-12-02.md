# Сопоставление условий с тестами: подтверждённая часть

Исполнитель — ИИ Codex. Это частичная ручная сверка `conditions.csv`, а не
автоматическое изменение статусов по совпадению имён. Для каждой строки ниже
сопоставлены точные входы и проверяемые результаты в исходниках тестов. Полный
набор, включая перечисленные функции, прошёл в ASan/UBSan-запуске
`runs/2026-12-02-order-snapshot/result/`; результат теста не доказывает
корректность на всех других входах.

| Условие | Фактический тест | Сверенное содержание |
|---|---|---|
| C-001 | `test_product_normalizes_sku` | `" a-1 "`, цена 100, остаток 2; SKU `A-1` и поля сохранены |
| C-002 | `test_product_rejects_empty_sku` | Пустой и состоящий из пробелов SKU отклонены без изменения товара |
| C-003 | `test_product_init_string_boundaries` | SKU и имя на максимальной допустимой длине принимаются |
| C-005 | `test_product_init_price_boundary` | Цена −1 при остатке 1 отклоняется без изменения товара |
| C-006 | `test_product_unit_rejects_negative_initial_stock` | Цена 0, остаток −1; отказ и неизменность полей товара |
| C-007 | `test_product_reserve_boundaries` | Остаток 5, резерв 5; успех и остаток 0 |
| C-008 | `test_product_reserve_boundaries` | Остаток 0, резерв 0; успех и остаток 0 |
| C-009 | `test_product_reserve_boundaries` | Остаток 5, резерв 6; `US_ERR_STOCK` и неизменность |
| C-010 | `test_product_reserve_boundaries`, `test_product_release_rejects_negative_quantity` | Обе операции отклоняют −1 при остатке 5 без изменения |
| C-011 | `test_product_release_rejects_stock_overflow` | `INT_MAX` плюс 1 отклоняется без изменения |
| C-012 | `test_cart_unit_add_two_to_empty` | В пустую корзину добавляется A с количеством 2 |
| C-013 | `test_cart_accumulates_existing_sku` | Добавление 2 и 3 создаёт одну строку с количеством 5 |
| C-014 | `test_cart_capacity_and_existing_item` | После 15 позиций шестнадцатая добавлена успешно |
| C-015 | `test_cart_capacity_and_existing_item` | Новая позиция в полной корзине отклонена, данные и защитные значения сохранены |
| C-016 | `test_cart_capacity_and_existing_item` | Существующая позиция в полной корзине увеличивается с 1 до 2 |
| C-017 | `test_cart_unit_repeated_remove_from_empty` | Два удаления A из пустой корзины возвращают одинаковый результат, корзина пуста |
| C-018 | `test_cart_remove_first_from_full_cart`, `test_cart_remove_last_from_full_cart` | Первая и последняя позиции удаляются из полной корзины с сохранением остальных |
| C-019 | `test_cart_unit_subtotal_six_billion` | Цена 3000000000 и количество 2 дают 6000000000 |
| C-020 | `test_cart_subtotal_rejects_multiplication_overflow` | Цена `INT64_MAX` и количество 2 возвращают `US_ERR_RANGE` |
| C-021 | `test_save10_threshold` | 9999, 10000 и 10001 с SAVE10 и нулевым налогом |
| C-022 | `test_fixed5_clamps_discounted_base` | 0, 499, 500 и 501 с FIXED5; скидка и итог проверяются |
| C-023 | `test_vip_applies_after_coupon` | 20000, SAVE10, VIP; скидка 2900 и итог 17100 |
| C-024 | `test_tax_applies_after_discounts` | 20000, SAVE10, налог 2000 bps; налог 3600 и итог 21600 |
| C-025 | `test_tax_basis_points_boundaries` | Ставки −1 и 10001 отклоняются с неизменностью результата |
| C-026 | `test_tax_basis_points_boundaries` | Для суммы 1000 ставки 0 и 10000 дают ожидаемый налог |
| C-027 | `test_shipping_threshold` | Границы 4999, 5000 и 5001 после FIXED5 |
| C-028 | `test_tax_rounds_half_up` | 5 центов и налог 1000 bps дают налог 1 цент |
| C-034 | `test_auth_register_rejects_full_store` | После 16 регистраций семнадцатая отклонена; хранилище и защита сохранены |
| C-036 | `test_auth_locks_on_fifth_failure_for_ten_minutes` | Пять отказов при 100; вход при 699 отклонён, при 700 принят |
| C-037 | `test_auth_success_resets_failed_attempts` | Четыре отказа, успех и новый отказ: счётчик сброшен и равен 1 |
| C-040 | `test_auth_reset_token_expiration_boundary` | После дополнительной проверки на снимке `runs/2026-12-02-expiry-boundary/result/`: выпуск при 100, использование при 999, 1000 и 1001 |
| C-041 | `test_auth_reset_token_is_single_use` | Первый сброс проходит, повтор с новым паролем отклонён |
| C-044 | `test_order_unit_empty_state_transitions` | Все четыре состояния и три операции: 12 результатов и состояний |
| C-046 | `test_order_rolls_back_partial_reservation` | Первая позиция резервируется, вторая недоступна; проверен откат |
| C-048 | `test_order_rolls_back_pricing_failure` | Неверный налог после резерва; проверено восстановление |
| C-049 | `test_repository_storage_round_trip` | Два товара сохраняются и загружаются; проверены поля и заголовок |
| C-052 | `test_repository_unit_missing_file_preserves_data` | Ошибка чтения отсутствующего файла не меняет имеющийся товар |
| C-055 | `test_export_quotes_special_csv_fields` | Запятая, кавычки и перевод строки экранированы в CSV |
| C-056 | `test_export_escapes_formula_prefixes` | Все четыре префикса `=`, `+`, `-`, `@` экранированы |
| C-057 | `test_export_rejects_parent_directory_filename` | `../` отклонён и файл снаружи не создан |
| C-058 | `test_export_rejects_oversized_path` | Слишком длинный путь возвращает `US_ERR_RANGE` |
| C-060 | `test_backup_unit_copies_binary_and_rejects_missing` | Несуществующий исходный файл возвращает `US_ERR_IO` |
| C-064 | `test_integration_checkout_complete` | 1000 × 2, налог 2000 bps, оплата и отгрузка; сумма и остаток проверены |
| C-065 | `test_order_rolls_back_partial_reservation` | Интеграционный отказ резервирования второй позиции |
| C-066 | `test_repository_storage_round_trip` | Два сохранённых товара загружаются, поиск вмещает ровно два результата |
| C-067 | `test_integration_auth_lockout_and_recovery` | Блокировка после пяти отказов, вход на границе и одноразовый сброс |
| C-069 | `test_order_snapshot_survives_cart_reuse_and_cancel` | Корзина переиспользуется; отмена возвращает остаток один раз |

Три теста C-006, C-017 и C-019 добавлены после первоначальной таблицы; они
и остальные бинарники прошли под ASan/UBSan в службе `run-p226809-i151088.service`.
Снимок — `runs/2026-12-02-conditions-exact/result/`: основной бинарник 90 тестов,
лимиты 1 GiB / swap 0 / 256 задач / 360 секунд, пик 366,8 MiB. Модульное
покрытие 503/547 строк и 488/586 ветвей. Инвентарь фаззинга и Valgrind к этому
более позднему набору тестов автоматически не относится.

C-012, C-014, C-018, C-052, C-064, C-066 и C-067 дополнены либо уточнены
на следующем снимке: служба `run-p270240-i256322.service` выполнила 95 тестов
основного бинарника и отдельные тестовые бинарники под ASan/UBSan с кодами 0;
пик 197,4 MiB, swap 0, лимиты 1 GiB / 256 задач / 360 секунд. Модульное
покрытие осталось 503/547 строк и 488/586 ветвей. Снимки и журналы —
`runs/2026-12-02-conditions-flows/`. C-067 проверяет сценарий одного модуля
авторизации с реальными внешними зависимостями, а не взаимодействие нескольких
модулей UniShop; отдельные межмодульные интеграционные тесты приведены в
`test-inventory-2026-12-02.md`.

Остальные строки пока не прошли эту сверку и остаются `planned` в исходной
таблице. Например, новый тест для C-069 проверяет независимость *строк корзины*,
но не глубокую копию самих товаров: снимок содержит указатели на товары. C-047
дополнительно предусматривает изменение исходного товара, поэтому не объявлен
полностью проверенным на основании C-069. Исторический `planned_test` в CSV
может отличаться от реального имени функции; это само по себе не доказательство
ни выполнения, ни отсутствия проверки.
