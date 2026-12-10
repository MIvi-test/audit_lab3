#define _POSIX_C_SOURCE 200809L
#include "minitest.h"

#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "unishop/order.h"
#include "unishop/storage.h"
#include "unishop/files.h"
#include "unishop/auth.h"

#ifdef UNISHOP_WRAP_CRYPTO
#include <openssl/evp.h>
#include <errno.h>
#include <sys/random.h>
static int random_fault_mode;
static int random_fault_calls;
ssize_t __real_getrandom(void *, size_t, unsigned int);
ssize_t __wrap_getrandom(void *buffer, size_t count, unsigned int flags) {
    size_t produced;
    if (!random_fault_mode) return __real_getrandom(buffer, count, flags);
    ++random_fault_calls;
    if (random_fault_mode == 1 || (random_fault_mode == 3 && random_fault_calls > 1)) {
        errno = EIO;
        return -1;
    }
    if (random_fault_mode == 2) return 0;
    if (random_fault_mode == 4 && random_fault_calls == 1) {
        errno = EINTR;
        return -1;
    }
    produced = count < 4 ? count : 4;
    memset(buffer, 0x5a, produced);
    return (ssize_t)produced;
}
static int fail_salt_generation;
static int fail_password_derivation;
static int injected_crypto_calls;
int __real_RAND_bytes(unsigned char *, int);
int __real_PKCS5_PBKDF2_HMAC(const char *, int, const unsigned char *, int,
                             int, const EVP_MD *, int, unsigned char *);
int __wrap_RAND_bytes(unsigned char *buffer, int count) {
    if (fail_salt_generation) { ++injected_crypto_calls; return 0; }
    return __real_RAND_bytes(buffer, count);
}
int __wrap_PKCS5_PBKDF2_HMAC(const char *password, int password_len,
                             const unsigned char *salt, int salt_len, int iterations,
                             const EVP_MD *digest, int key_len, unsigned char *key) {
    if (fail_password_derivation) { ++injected_crypto_calls; return 0; }
    return __real_PKCS5_PBKDF2_HMAC(password, password_len, salt, salt_len,
                                    iterations, digest, key_len, key);
}

/* Сценарий: ошибки чтения случайных данных EIO, отсутствие данных, частичное чтение и EINTR с повторными чтениями. Ожидается: при ошибке хранилище и буфер не меняются; после EINTR создаются полный токен и срок действия. */
/* Проверяет ошибки чтения случайных данных и повторные попытки при создании токена сброса. */
static void test_auth_reset_random_failures_and_retries(void) {
    static const struct { int mode; int expected; int calls; } cases[] = {
        /* Немедленная ошибка чтения. */ {1, US_ERR_IO, 1},
        /* Случайные байты не получены. */ {2, US_ERR_IO, 1},
        /* Частичное чтение, затем ошибка. */ {3, US_ERR_IO, 2},
        /* EINTR и четыре коротких чтения для заполнения 15-байтового входа токена. */ {4, US_OK, 5}
    };
    us_auth_t base, auth;
    unsigned char before[sizeof(auth)], output_before[US_TOKEN_MAX];
    char token[US_TOKEN_MAX];
    size_t i;
    memset(&base, 0, sizeof(base));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&base, "alice", "abc12345", "a@example.invalid"));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int result;
        memcpy(&auth, &base, sizeof(auth));
        memcpy(before, &auth, sizeof(auth));
        memset(token, 0xa5, sizeof(token));
        memcpy(output_before, token, sizeof(token));
        random_fault_calls = 0;
        random_fault_mode = cases[i].mode;
        result = us_auth_issue_reset(&auth, "alice", 100, token, sizeof(token));
        random_fault_mode = 0;
        MT_ASSERT_INT_EQ(cases[i].expected, result);
        MT_ASSERT_INT_EQ(cases[i].calls, random_fault_calls);
        if (cases[i].expected == US_OK) {
            MT_ASSERT_STR_EQ("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", token);
            MT_ASSERT_STR_EQ(token, auth.users[0].reset_token);
            MT_ASSERT_INT_EQ(1000, auth.users[0].reset_expires);
        } else {
            MT_ASSERT_TRUE(memcmp(before, &auth, sizeof(auth)) == 0);
            MT_ASSERT_TRUE(memcmp(output_before, token, sizeof(token)) == 0);
        }
    }
}

/* Сценарий: сбой RAND_bytes или PBKDF2 при регистрации и сбросе пароля. Ожидается US_ERR_IO и неизменное хранилище. */
/* Проверяет сохранение состояния при ошибках криптографии во время регистрации и сброса пароля. */
static void test_auth_crypto_creation_failure_preserves_state(void) {
    static const struct { int reset; int fail_salt; } cases[] = {
        /* Регистрация: ошибка создания соли. */ {0, 1},
        /* Регистрация: ошибка получения ключа пароля. */ {0, 0},
        /* Сброс пароля: ошибка создания соли. */ {1, 1},
        /* Сброс пароля: ошибка получения ключа пароля. */ {1, 0}
    };
    us_auth_t auth;
    unsigned char before[sizeof(auth)];
    size_t i;
    int result;
    memset(&auth, 0, sizeof(auth));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    strcpy(auth.users[0].reset_token, "dummy-token");
    auth.users[0].reset_expires = 1000;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        memcpy(before, &auth, sizeof(auth));
        injected_crypto_calls = 0;
        fail_salt_generation = cases[i].fail_salt;
        fail_password_derivation = !cases[i].fail_salt;
        if (cases[i].reset)
            result = us_auth_reset_password(&auth, "alice", "dummy-token", "xyz98765", 100);
        else
            result = us_auth_register(&auth, "bob", "abc12345", "b@example.invalid");
        fail_salt_generation = fail_password_derivation = 0;
        MT_ASSERT_INT_EQ(US_ERR_IO, result);
        MT_ASSERT_INT_EQ(1, injected_crypto_calls);
        MT_ASSERT_TRUE(memcmp(before, &auth, sizeof(auth)) == 0);
    }
}

/* Сценарий: после двух неверных попыток проверка верного пароля завершается сбоем PBKDF2. Ожидается US_ERR_IO без изменения хранилища и счётчика. */
/* Проверяет сохранение состояния при ошибках криптографии во время проверки пароля. */
static void test_auth_crypto_verification_failure_preserves_state(void) {
    us_auth_t auth;
    unsigned char before[sizeof(auth)];
    int result;
    memset(&auth, 0, sizeof(auth));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    auth.users[0].failed_attempts = 2;
    memcpy(before, &auth, sizeof(auth));
    injected_crypto_calls = 0;
    fail_password_derivation = 1;
    result = us_auth_login(&auth, "alice", "abc12345", 100);
    fail_password_derivation = 0;
    MT_ASSERT_INT_EQ(US_ERR_IO, result);
    MT_ASSERT_INT_EQ(1, injected_crypto_calls);
    MT_ASSERT_TRUE(memcmp(before, &auth, sizeof(auth)) == 0);
}
#endif

/* Интеграционный сценарий C-068: импорт имени =1+1 и экспорт в CSV. Ожидается успешный импорт и поле с защитным апострофом; временный файл удаляется. */
/* Проверяет импорт товара и безопасный экспорт имени с признаками формулы. */
static void test_integration_import_then_export_formula(void) {
    static const char input[] = "SKU,=1+1,100,2";
    static const char expected[] = "sku,name,price_cents,stock\nSKU,'=1+1,100,2\n";
    us_product_t product = {0};
    us_repository_t repo = {0};
    const char *temporary = getenv("TMPDIR");
    char directory[256], path[300], actual[128] = {0};
    FILE *file;
    size_t read_count;
    int close_status;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/import-export-XXXXXX", temporary) < (int)sizeof(directory));
    MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/out.csv", directory) < (int)sizeof(path));
    MT_ASSERT_INT_EQ(US_OK, us_parse_product_line((const uint8_t *)input, sizeof(input) - 1, &product));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &product));
    MT_ASSERT_INT_EQ(US_OK, us_export_csv(&repo, directory, "out.csv"));
    file = fopen(path, "rb");
    MT_ASSERT_TRUE(file != NULL);
    read_count = fread(actual, 1, sizeof(actual), file);
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(sizeof(expected) - 1, read_count);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_TRUE(memcmp(actual, expected, sizeof(expected) - 1) == 0);
    MT_ASSERT_INT_EQ(0, unlink(path));
    MT_ASSERT_INT_EQ(0, rmdir(directory));
}

/* Интеграционный сценарий C-068: импорт имени с кавычкой и экспорт в CSV. Ожидается удвоение кавычки, заключение имени в кавычки и сохранение остальных полей. */
/* Проверяет импорт и экспорт имени товара с кавычками. */
static void test_integration_import_then_export_quoted_name(void) {
    static const char input[] = "SKU,Desk \"large\",123,4";
    static const char expected[] = "sku,name,price_cents,stock\nSKU,\"Desk \"\"large\"\"\",123,4\n";
    us_product_t product = {0};
    us_repository_t repo = {0};
    const char *temporary = getenv("TMPDIR");
    char directory[256], path[300], actual[128] = {0};
    FILE *file;
    size_t read_count;
    int close_status;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/import-quote-XXXXXX", temporary) < (int)sizeof(directory));
    MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/out.csv", directory) < (int)sizeof(path));
    MT_ASSERT_INT_EQ(US_OK, us_parse_product_line((const uint8_t *)input, sizeof(input) - 1, &product));
    MT_ASSERT_STR_EQ("Desk \"large\"", product.name);
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &product));
    MT_ASSERT_INT_EQ(US_OK, us_export_csv(&repo, directory, "out.csv"));
    file = fopen(path, "rb");
    MT_ASSERT_TRUE(file != NULL);
    read_count = fread(actual, 1, sizeof(actual), file);
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(sizeof(expected) - 1, read_count);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_TRUE(memcmp(actual, expected, sizeof(expected) - 1) == 0);
    MT_ASSERT_INT_EQ(0, unlink(path));
    MT_ASSERT_INT_EQ(0, rmdir(directory));
}

/* Сценарий C-029–C-032: регистрация Student/Abcd1234, повторная регистрация с другим регистром и три недопустимых пароля. Ожидается нормализация имени, отказ в повторной регистрации и неизменное число пользователей при ошибках. */
/* Проверяет условия для имени пользователя и пароля при аутентификации. */
static void test_auth_unit_exact_name_and_password_conditions(void) {
    static const char *invalid[] = {
        /* Семь символов. */ "Abcd123",
        /* Буквы без цифр. */ "abcdefghi",
        /* Цифры без букв. */ "123456789"
    };
    us_auth_t auth = {0}, reverse = {0}, before;
    size_t i;
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "Student", "Abcd1234", "a@example.invalid"));
    MT_ASSERT_STR_EQ("student", auth.users[0].username);
    before = auth;
    MT_ASSERT_INT_EQ(US_ERR_STATE, us_auth_register(&auth, "student", "Abcd1234", "b@example.invalid"));
    MT_ASSERT_TRUE(memcmp(&auth, &before, sizeof(auth)) == 0);
    MT_ASSERT_INT_EQ(US_ERR_STATE, us_auth_register(&auth, "Student", "Abcd1234", "b@example.invalid"));
    MT_ASSERT_TRUE(memcmp(&auth, &before, sizeof(auth)) == 0);
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&reverse, "student", "Abcd1234", "a@example.invalid"));
    before = reverse;
    MT_ASSERT_INT_EQ(US_ERR_STATE, us_auth_register(&reverse, "Student", "Abcd1234", "b@example.invalid"));
    MT_ASSERT_TRUE(memcmp(&reverse, &before, sizeof(reverse)) == 0);
    MT_ASSERT_INT_EQ(1, reverse.count);
    before = auth;
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "other", invalid[i], "b@example.invalid"));
        MT_ASSERT_INT_EQ(1, auth.count);
        MT_ASSERT_TRUE(memcmp(&auth, &before, sizeof(auth)) == 0);
    }
}

/* Граничный сценарий C-038: буферы токена размером 0, 1 и 4 байта с защитными областями. Ожидается US_ERR_RANGE без изменения пользователя, буфера и защитных байтов. */
/* Проверяет создание токена сброса при слишком малых размерах выходного буфера. */
static void test_auth_unit_token_tiny_output_sizes(void) {
    static const size_t sizes[] = {
        /* Нет доступных байтов. */ 0,
        /* Место только для завершающего нуля. */ 1,
        /* Места больше, но всё ещё недостаточно. */ 4
    };
    us_auth_t auth = {0};
    us_user_t before;
    struct { unsigned char left[8]; char token[8]; unsigned char right[8]; } output;
    unsigned char snapshot[sizeof(output)];
    size_t i;
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    before = auth.users[0];
    memset(&output, 0x5a, sizeof(output));
    memcpy(snapshot, &output, sizeof(output));
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        MT_ASSERT_INT_EQ(US_ERR_RANGE, us_auth_issue_reset(&auth, "alice", 100, output.token, sizes[i]));
        MT_ASSERT_TRUE(memcmp(&auth.users[0], &before, sizeof(before)) == 0);
        MT_ASSERT_TRUE(memcmp(&output, snapshot, sizeof(output)) == 0);
    }
}

/* Сценарий C-012: в пустую корзину добавляется товар A в количестве 2. Ожидается US_OK и одна позиция с этим товаром и количеством. */
/* Проверяет добавление двух единиц товара в пустую корзину. */
static void test_cart_unit_add_two_to_empty(void) {
    us_product_t product = {.sku = "A", .name = "Item", .price_cents = 100, .stock = 5};
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
}

/* Интеграционный сценарий C-064: цена 1000, остаток 5, количество 2, налог 2000 базисных пунктов. Ожидается остаток 3, сумма 2000, налог 400, доставка 499, итог 2899 и переходы NEW -> PAID -> SHIPPED. */
/* Проверяет полный сценарий оформления и выполнения заказа. */
static void test_integration_checkout_complete(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "SKU", "Item", 1000, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 42, "alice", &cart, NULL, 0, 2000));
    MT_ASSERT_INT_EQ(3, product.stock);
    MT_ASSERT_INT_EQ(0, cart.count);
    MT_ASSERT_INT_EQ(US_ORDER_NEW, order.status);
    MT_ASSERT_INT_EQ(2000, order.price.subtotal);
    MT_ASSERT_INT_EQ(400, order.price.tax);
    MT_ASSERT_INT_EQ(499, order.price.shipping);
    MT_ASSERT_INT_EQ(2899, order.price.total);
    MT_ASSERT_INT_EQ(US_OK, us_order_pay(&order));
    MT_ASSERT_INT_EQ(US_ORDER_PAID, order.status);
    MT_ASSERT_INT_EQ(US_OK, us_order_ship(&order));
    MT_ASSERT_INT_EQ(US_ORDER_SHIPPED, order.status);
    MT_ASSERT_INT_EQ(3, product.stock);
}

/* Интеграционный сценарий C-067: пять неудачных входов во время 100, верный вход во время 699 и 700, затем двукратное использование токена. Ожидается блокировка до 700, успешный вход и только один успешный сброс; новый пароль работает. */
/* Проверяет блокировку учётной записи и восстановление доступа. */
static void test_integration_auth_lockout_and_recovery(void) {
    us_auth_t auth = {0};
    char token[US_TOKEN_MAX];
    int i;
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    for (i = 0; i < 5; ++i)
        MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "wrong123", 100));
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "abc12345", 699));
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "alice", "abc12345", 700));
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "alice", 700, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "alice", token, "xyz98765", 701));
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_reset_password(&auth, "alice", token, "other123", 702));
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "alice", "xyz98765", 703));
}

/* Сценарий C-052: загрузка отсутствующего файла при наличии записи. Ожидается US_ERR_IO и сохранение количества записей и полей товара. */
/* Проверяет, что отсутствие файла хранилища не изменяет имеющиеся данные. */
static void test_repository_unit_missing_file_preserves_data(void) {
    us_repository_t repo = {0};
    const char *temporary = getenv("TMPDIR");
    char path[512];
    int fd;
    if (!temporary) temporary = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/missing-load-XXXXXX", temporary) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    MT_ASSERT_INT_EQ(0, unlink(path));
    repo.count = 1;
    strcpy(repo.products[0].sku, "KEEP");
    strcpy(repo.products[0].name, "Item");
    repo.products[0].price_cents = 100;
    repo.products[0].stock = 3;
    MT_ASSERT_INT_EQ(US_ERR_IO, us_repository_load(&repo, path));
    MT_ASSERT_INT_EQ(1, repo.count);
    MT_ASSERT_STR_EQ("KEEP", repo.products[0].sku);
    MT_ASSERT_STR_EQ("Item", repo.products[0].name);
    MT_ASSERT_INT_EQ(100, repo.products[0].price_cents);
    MT_ASSERT_INT_EQ(3, repo.products[0].stock);
}

/* Граничный сценарий C-006: цена 0, остаток -1, товар уже инициализирован. Ожидается US_ERR_ARGUMENT и неизменное состояние товара. */
/* Проверяет отклонение товара с отрицательным начальным остатком. */
static void test_product_unit_rejects_negative_initial_stock(void) {
    us_product_t product = {0}, before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "SAFE", "Item", 100, 5));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, "NEW", "Other", 0, -1));
    MT_ASSERT_STR_EQ(before.sku, product.sku);
    MT_ASSERT_STR_EQ(before.name, product.name);
    MT_ASSERT_TRUE(before.price_cents == product.price_cents);
    MT_ASSERT_INT_EQ(before.stock, product.stock);
}

/* Негативный сценарий C-017: дважды удаляется A из пустой корзины. Ожидаются одинаковые результаты и пустая корзина. */
/* Проверяет повторное удаление товара из пустой корзины. */
static void test_cart_unit_repeated_remove_from_empty(void) {
    us_cart_t cart = {0};
    int first = us_cart_remove(&cart, "A");
    int second = us_cart_remove(&cart, "A");
    MT_ASSERT_INT_EQ(first, second);
    MT_ASSERT_INT_EQ(0, cart.count);
}

/* Граничный сценарий C-019: цена 3000000000, количество 2. Ожидается сумма 6000000000 без изменения товара и корзины. */
/* Проверяет расчёт суммы корзины, равной шести миллиардам. */
static void test_cart_unit_subtotal_six_billion(void) {
    us_product_t product = {.sku = "SKU", .name = "Item",
                            .price_cents = INT64_C(3000000000), .stock = 2};
    us_cart_t cart = {.lines = {{&product, 2}}, .count = 1};
    MT_ASSERT_TRUE(us_cart_subtotal(&cart) == INT64_C(6000000000));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
    MT_ASSERT_TRUE(product.price_cents == INT64_C(3000000000));
    MT_ASSERT_INT_EQ(2, product.stock);
}

/* Негативный сценарий: NULL вместо обязательных аргументов и отсутствующий пользователь. Ожидаются соответствующие ошибки без изменения данных аутентификации. */
/* Проверяет отклонение отсутствующих аргументов функций аутентификации. */
static void test_auth_unit_rejects_missing_arguments(void) {
    us_auth_t auth = {0};
    char token[US_TOKEN_MAX] = "KEEP";
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(NULL, "a", "abc12345", "a@b"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, NULL, "abc12345", "a@b"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "a", NULL, "a@b"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "a", "abc12345", NULL));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_login(NULL, "a", "abc12345", 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_login(&auth, NULL, "abc12345", 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_login(&auth, "a", NULL, 0));
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "missing", "abc12345", 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_issue_reset(NULL, "a", 0, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_issue_reset(&auth, NULL, 0, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_issue_reset(&auth, "a", 0, NULL, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_NOT_FOUND, us_auth_issue_reset(&auth, "missing", 0, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(NULL, "a", "x", "abc12345", 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(&auth, NULL, "x", "abc12345", 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(&auth, "a", NULL, "abc12345", 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(&auth, "a", "x", NULL, 0));
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_reset_password(&auth, "missing", "x", "abc12345", 0));
    MT_ASSERT_INT_EQ(0, auth.count);
    MT_ASSERT_STR_EQ("KEEP", token);
}

/* Негативный сценарий C-063: NULL вместо обязательных указателей товара, артикула, имени, хранилища и заказа. Ожидаются безопасные возвраты и ошибки без изменения товара. */
/* Проверяет обработку остальных нулевых указателей в публичном API. */
static void test_public_api_remaining_null_arguments(void) {
    us_product_t product;
    us_product_t before;
    us_repository_t repo = {0};
    memset(&product, 0, sizeof(product));
    strcpy(product.sku, "KEEP");
    strcpy(product.name, "Item");
    product.price_cents = 12;
    product.stock = 3;
    memcpy(&before, &product, sizeof(before));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(NULL, "A", "Item", 1, 1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, NULL, "Item", 1, 1));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, "A", NULL, 1, 1));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_reserve(NULL, 1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_release(NULL, 1));
    MT_ASSERT_TRUE(us_repository_find(NULL, "A") == NULL);
    MT_ASSERT_TRUE(us_repository_find(&repo, NULL) == NULL);
    us_auth_init(NULL);
    us_repository_init(NULL);
    MT_ASSERT_TRUE(us_order_pay(NULL) < 0);
    MT_ASSERT_TRUE(us_order_ship(NULL) < 0);
    MT_ASSERT_TRUE(us_order_cancel(NULL) < 0);
}

/* Сценарий состояния: инициализируются хранилища с ненулевыми счётчиками. Ожидается обнуление счётчиков и безопасная обработка NULL. */
/* Проверяет обнуление счётчиков при инициализации хранилищ. */
static void test_store_initializers_reset_counts(void) {
    us_auth_t auth = {0};
    us_repository_t repo = {0};
    auth.count = 2;
    repo.count = 3;
    us_auth_init(&auth);
    us_repository_init(&repo);
    MT_ASSERT_INT_EQ(0, auth.count);
    MT_ASSERT_INT_EQ(0, repo.count);
}

/* Граничный сценарий: цены INT64_MAX и 1, количество каждого товара равно 1. Ожидается US_ERR_RANGE без изменения корзины и товаров. */
/* Проверяет обнаружение переполнения при сложении стоимости товаров в корзине. */
static void test_cart_unit_rejects_subtotal_addition_overflow(void) {
    us_product_t first = {.sku = "A", .name = "Item", .price_cents = INT64_MAX, .stock = 1};
    us_product_t second = {.sku = "B", .name = "Item", .price_cents = 1, .stock = 1};
    us_cart_t cart = {.lines = {{&first, 1}, {&second, 1}}, .count = 2};
    us_cart_t before;
    memcpy(&before, &cart, sizeof(before));
    MT_ASSERT_TRUE(us_cart_subtotal(&cart) == US_ERR_RANGE);
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(first.price_cents == INT64_MAX && first.stock == 1);
    MT_ASSERT_TRUE(second.price_cents == 1 && second.stock == 1);
}

/* Недопустимое состояние: число записей на единицу превышает US_PRODUCTS_MAX. Ожидается US_ERR_RANGE без изменения хранилища и товара. */
/* Проверяет отклонение неверного количества записей в хранилище. */
static void test_repository_unit_rejects_invalid_count(void) {
    us_repository_t repo = {0};
    us_repository_t before;
    us_product_t product;
    us_product_t product_before;
    memset(&product, 0, sizeof(product));
    strcpy(product.sku, "A");
    strcpy(product.name, "Item");
    product.price_cents = 1;
    product.stock = 1;
    repo.count = US_PRODUCTS_MAX + 1;
    memcpy(&before, &repo, sizeof(before));
    memcpy(&product_before, &product, sizeof(product_before));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_repository_put(&repo, &product));
    MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
    MT_ASSERT_TRUE(memcmp(&product, &product_before, sizeof(product)) == 0);
}

/* Таблица негативных сценариев: короткий хеш, неверные префикс или разделитель, не-шестнадцатеричные соль и ключ. Ожидается US_ERR_AUTH, одна неудачная попытка и неизменный хеш. */
/* Проверяет отклонение некорректного хеша пароля. */
static void test_auth_unit_rejects_malformed_password_hash(void) {
    static const char valid[] = "$p5$600000$000102030405060708090a0b0c0d0e0f$"
        "82e48f857fb927bb47d24f71564998f6c2c28d71c64db4e2dff62fbb3ffe1186";
    static const struct { size_t offset; char replacement; } cases[] = {
        /* Усечённый хеш. */ {10, '\0'},
        /* Неверная схема. */ {1, 'x'},
        /* Отсутствует разделитель. */ {43, 'x'},
        /* Нешестнадцатеричный старший разряд соли. */ {11, 'z'},
        /* Нешестнадцатеричный младший разряд соли. */ {12, 'z'},
        /* Нешестнадцатеричный разряд ключа. */ {44, 'z'}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_auth_t auth = {0};
        char snapshot[sizeof(auth.users[0].password_hash)];
        auth.count = 1;
        strcpy(auth.users[0].username, "alice");
        strcpy(auth.users[0].password_hash, valid);
        auth.users[0].password_hash[cases[i].offset] = cases[i].replacement;
        memcpy(snapshot, auth.users[0].password_hash, sizeof(snapshot));
        MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "abc12345", 100));
        MT_ASSERT_INT_EQ(1, auth.users[0].failed_attempts);
        MT_ASSERT_INT_EQ(0, auth.users[0].locked_until);
        MT_ASSERT_TRUE(memcmp(snapshot, auth.users[0].password_hash, sizeof(snapshot)) == 0);
    }
}

/* Граничный сценарий: сохранение и загрузка пустого хранилища версии 1. Ожидается US_OK, точный шестибайтовый заголовок и пустое загруженное хранилище. */
/* Проверяет сохранение и загрузку пустого хранилища. */
static void test_repository_unit_empty_storage_round_trip(void) {
    us_repository_t source = {0}, loaded = {0};
    const unsigned char expected[] = {'U', 'S', 'H', 'P', 1, 0};
    unsigned char actual[sizeof(expected)] = {0};
    const char *directory = getenv("TMPDIR");
    char path[512];
    FILE *file;
    int fd, next, close_status;
    size_t read_count;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-empty-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
    file = fopen(path, "rb");
    MT_ASSERT_TRUE(file != NULL);
    read_count = fread(actual, 1, sizeof(actual), file);
    next = EOF;
    if (read_count == sizeof(actual) && !ferror(file) && !feof(file)) next = fgetc(file);
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(sizeof(actual), read_count);
    MT_ASSERT_INT_EQ(EOF, next);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_TRUE(memcmp(actual, expected, sizeof(expected)) == 0);
    MT_ASSERT_INT_EQ(US_OK, us_repository_load(&loaded, path));
    MT_ASSERT_INT_EQ(0, loaded.count);
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Таблица повреждённых файлов: пустой файл, неверные сигнатура, версия или количество, лишний байт и неполный заголовок. Ожидается US_ERR_IO для пустого и усечённого файла, иначе US_ERR_FORMAT; данные не меняются. */
/* Проверяет отклонение некорректного файла пустого хранилища. */
static void test_repository_unit_rejects_bad_empty_storage(void) {
    static const struct { unsigned char bytes[7]; size_t size; int status; } cases[] = {
        /* Пустой файл. */ {{0}, 0, US_ERR_IO},
        /* Неверная сигнатура. */ {{'B', 'A', 'D', '!', 1, 0}, 6, US_ERR_FORMAT},
        /* Неподдерживаемая версия. */ {{'U', 'S', 'H', 'P', 2, 0}, 6, US_ERR_FORMAT},
        /* Количество превышает ёмкость. */ {{'U', 'S', 'H', 'P', 1, US_PRODUCTS_MAX + 1}, 6, US_ERR_FORMAT},
        /* Неожиданный лишний байт. */ {{'U', 'S', 'H', 'P', 1, 0, 'X'}, 7, US_ERR_FORMAT},
        /* Отсутствует количество. */ {{'U', 'S', 'H', 'P', 1}, 5, US_ERR_IO}
    };
    us_repository_t repo = {0}, before;
    const char *directory = getenv("TMPDIR");
    char path[512];
    size_t i;
    int fd;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-bad-empty-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    repo.count = 1;
    strcpy(repo.products[0].sku, "KEEP");
    strcpy(repo.products[0].name, "Existing item");
    repo.products[0].price_cents = 123;
    repo.products[0].stock = 7;
    before = repo;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        FILE *file = fopen(path, "wb");
        MT_ASSERT_TRUE(file != NULL);
        MT_ASSERT_INT_EQ(cases[i].size, fwrite(cases[i].bytes, 1, cases[i].size, file));
        MT_ASSERT_INT_EQ(0, fclose(file));
        MT_ASSERT_INT_EQ(cases[i].status, us_repository_load(&repo, path));
        MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
        MT_ASSERT_INT_EQ(1, repo.count);
        MT_ASSERT_STR_EQ("KEEP", repo.products[0].sku);
    }
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Граничный сценарий: пятая неудачная попытка входа при максимальном знаковом значении time_t. Ожидается US_ERR_RANGE без изменения пользователя. */
/* Проверяет отклонение переполнения времени при блокировке учётной записи. */
static void test_auth_lockout_rejects_time_overflow(void) {
    us_auth_t auth = {0};
    us_user_t before;
    time_t now = (time_t)(UINTMAX_MAX >>
        ((sizeof(uintmax_t) - sizeof(time_t)) * CHAR_BIT + 1));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    auth.users[0].failed_attempts = 4;
    before = auth.users[0];
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_auth_login(&auth, "alice", "wrong123", now));
    MT_ASSERT_TRUE(memcmp(&auth.users[0], &before, sizeof(before)) == 0);
    /* Граница: принимается максимальный представимый срок блокировки. */
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "wrong123", now - (time_t)600));
    MT_ASSERT_INT_EQ(5, auth.users[0].failed_attempts);
    MT_ASSERT_TRUE(auth.users[0].locked_until == now);
}

/* Сценарий: повторное добавление артикула и удаление отсутствующего артикула из корзины с двумя товарами. Ожидаются накопление количества, US_ERR_NOT_FOUND без изменения корзины и отказ при NULL. */
/* Проверяет добавление товара и удаление отсутствующего товара из корзины. */
static void test_cart_unit_add_and_missing_remove(void) {
    us_cart_t cart = {0}, before;
    us_product_t first = {.sku = "ONE", .name = "Item", .price_cents = 100, .stock = 1};
    us_product_t second = {.sku = "TWO", .name = "Item", .price_cents = 200, .stock = 1};
    us_cart_init(&cart);
    us_cart_init(NULL);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &first, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &first, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &second, 3));
    MT_ASSERT_INT_EQ(2, cart.count);
    MT_ASSERT_INT_EQ(3, cart.lines[0].quantity);
    before = cart;
    MT_ASSERT_INT_EQ(US_ERR_NOT_FOUND, us_cart_remove(&cart, "MISSING"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_remove(NULL, "ONE"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_remove(&cart, NULL));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
}

/* Таблица переходов: каждая операция над пустым заказом в каждом состоянии. Допустимы NEW -> PAID -> SHIPPED и NEW -> CANCELLED; остальные возвращают US_ERR_STATE без изменения заказа. */
/* Проверяет переходы состояний пустого заказа. */
static void test_order_unit_empty_state_transitions(void) {
    static const struct { int action; us_order_status_t from; int status; us_order_status_t to; } cases[] = {
        /* Оплата NEW разрешена; PAID, SHIPPED и CANCELLED отклоняются. */
        {0, US_ORDER_NEW, US_OK, US_ORDER_PAID}, /* NEW -> PAID: разрешён. */
        {0, US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID}, /* PAID -> PAID: запрещён. */
        {0, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED}, /* SHIPPED -> PAID: запрещён. */
        {0, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED}, /* CANCELLED -> PAID: запрещён. */
        /* Отправка PAID разрешена; NEW, SHIPPED и CANCELLED отклоняются. */
        {1, US_ORDER_NEW, US_ERR_STATE, US_ORDER_NEW}, /* NEW -> SHIPPED: запрещён. */
        {1, US_ORDER_PAID, US_OK, US_ORDER_SHIPPED}, /* PAID -> SHIPPED: разрешён. */
        {1, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED}, /* SHIPPED -> SHIPPED: запрещён. */
        {1, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED}, /* CANCELLED -> SHIPPED: запрещён. */
        /* Отмена NEW разрешена; PAID, SHIPPED и CANCELLED отклоняются. */
        {2, US_ORDER_NEW, US_OK, US_ORDER_CANCELLED}, /* NEW -> CANCELLED: разрешён. */
        {2, US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID}, /* PAID -> CANCELLED: запрещён. */
        {2, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED}, /* SHIPPED -> CANCELLED: запрещён. */
        {2, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED} /* CANCELLED -> CANCELLED: запрещён. */
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_order_t order = {0}, before;
        int result;
        order.status = cases[i].from;
        before = order;
        if (cases[i].action == 0) result = us_order_pay(&order);
        else if (cases[i].action == 1) result = us_order_ship(&order);
        else result = us_order_cancel(&order);
        MT_ASSERT_INT_EQ(cases[i].status, result);
        MT_ASSERT_INT_EQ(cases[i].to, order.status);
        if (result != US_OK) MT_ASSERT_TRUE(memcmp(&order, &before, sizeof(order)) == 0);
        MT_ASSERT_INT_EQ(0, order.cart.count);
    }
}

/* Таблица некорректных имён экспорта: пустое имя, точка, две точки и разделитель пути. Ожидается US_ERR_ARGUMENT без изменения хранилища. */
/* Проверяет отклонение некорректных имён файлов при экспорте. */
static void test_export_unit_rejects_invalid_filenames(void) {
    static const char *names[] = {
        /* Пустое имя файла. */ "",
        /* Текущий каталог. */ ".",
        /* Родительский каталог. */ "..",
        /* Разделитель пути внутри имени. */ "sub/file"
    };
    us_repository_t repo = {0}, before = {0};
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_export_csv(&repo, ".", names[i]));
        MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
    }
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_export_csv(NULL, ".", "file"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_export_csv(&repo, NULL, "file"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_export_csv(&repo, ".", NULL));
}

/* Граничный сценарий: обновление существующего артикула и добавление товара в заполненное хранилище. Ожидается успешное обновление и US_ERR_RANGE без изменения хранилища при добавлении. */
/* Проверяет добавление и обновление записей и ограничение ёмкости хранилища. */
static void test_repository_unit_put_update_and_capacity(void) {
    us_repository_t repo = {0}, before;
    us_product_t first = {.sku = "ONE", .name = "First", .price_cents = 100, .stock = 1};
    us_product_t update = {.sku = "ONE", .name = "Updated", .price_cents = 200, .stock = 2};
    us_product_t extra = {.sku = "NEW", .name = "Extra", .price_cents = 300, .stock = 3};
    size_t i;
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &first));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &update));
    MT_ASSERT_INT_EQ(1, repo.count);
    MT_ASSERT_TRUE(strcmp(repo.products[0].name, "Updated") == 0);
    for (i = 1; i < US_PRODUCTS_MAX; ++i) repo.products[i] = update;
    repo.count = US_PRODUCTS_MAX;
    before = repo;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_repository_put(&repo, &extra));
    MT_ASSERT_INT_EQ(before.count, repo.count);
    for (i = 0; i < US_PRODUCTS_MAX; ++i) {
        MT_ASSERT_TRUE(strcmp(before.products[i].sku, repo.products[i].sku) == 0);
        MT_ASSERT_TRUE(strcmp(before.products[i].name, repo.products[i].name) == 0);
        MT_ASSERT_INT_EQ(before.products[i].price_cents, repo.products[i].price_cents);
        MT_ASSERT_INT_EQ(before.products[i].stock, repo.products[i].stock);
    }
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_put(NULL, &first));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_put(&repo, NULL));
}

/* Граничный сценарий: две подходящие записи и один слот результата. Ожидается одна запись; при нулевой ёмкости или NULL возвращается ноль. */
/* Проверяет ограничение количества результатов поиска в хранилище. */
static void test_repository_unit_search_capacity(void) {
    us_repository_t repo = {0};
    us_product_t output[2] = {{0}};
    repo.products[0] = (us_product_t){.sku = "ONE", .name = "Apple", .price_cents = 1, .stock = 1};
    repo.products[1] = (us_product_t){.sku = "TWO", .name = "Apple pie", .price_cents = 2, .stock = 1};
    repo.count = 2;
    MT_ASSERT_INT_EQ(1, us_repository_search(&repo, "Apple", output, 1));
    MT_ASSERT_TRUE(strcmp(output[0].sku, "ONE") == 0);
    MT_ASSERT_TRUE(output[1].sku[0] == '\0');
    MT_ASSERT_INT_EQ(0, us_repository_search(&repo, "Apple", output, 0));
    MT_ASSERT_INT_EQ(0, us_repository_search(NULL, "Apple", output, 1));
    MT_ASSERT_INT_EQ(0, us_repository_search(&repo, NULL, output, 1));
    MT_ASSERT_INT_EQ(0, us_repository_search(&repo, "Apple", NULL, 1));
}

/* Таблица некорректных добавлений: NULL вместо корзины или товара и количество -1. Ожидается US_ERR_ARGUMENT без изменения корзины. */
/* Проверяет отклонение некорректных добавлений в корзину. */
static void test_cart_unit_rejects_invalid_additions(void) {
    us_cart_t cart = {0}, before = {0};
    us_product_t product = {.sku = "SKU", .name = "Item", .price_cents = 100, .stock = 1};
    /* Корзина NULL отклоняется. */
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(NULL, &product, 1));
    /* Товар NULL не изменяет корзину. */
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(&cart, NULL, 1));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
    /* Отрицательное количество не изменяет корзину. */
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(&cart, &product, -1));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
}

/* Граничный сценарий: добавление к количеству INT_MAX и добавление нового артикула в заполненную корзину. Ожидается US_ERR_RANGE без изменения корзины. */
/* Проверяет обработку переполнения количества и заполненной корзины. */
static void test_cart_unit_rejects_overflow_and_full_capacity(void) {
    us_product_t first = {.sku = "ONE", .name = "Item", .price_cents = 100, .stock = 1};
    us_product_t second = {.sku = "TWO", .name = "Item", .price_cents = 200, .stock = 1};
    us_cart_t cart = {0}, before;
    size_t i;
    cart.count = 1;
    cart.lines[0].product = &first;
    cart.lines[0].quantity = INT_MAX;
    before = cart;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_add(&cart, &first, 1));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
    for (i = 1; i < US_CART_MAX; ++i) cart.lines[i] = cart.lines[0];
    cart.count = US_CART_MAX;
    before = cart;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_add(&cart, &second, 1));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
}

/* Сценарий состояния: из двух позиций удаляется первая, затем корзина очищается. Ожидается сохранение второй позиции и затем пустая корзина. */
/* Проверяет удаление товара и очистку корзины. */
static void test_cart_unit_remove_and_clear(void) {
    us_product_t first = {.sku = "ONE", .name = "Item", .price_cents = 100, .stock = 1};
    us_product_t second = {.sku = "TWO", .name = "Item", .price_cents = 200, .stock = 1};
    us_cart_t cart = {0};
    cart.lines[0] = (us_cart_line_t){&first, 1};
    cart.lines[1] = (us_cart_line_t){&second, 2};
    cart.count = 2;
    MT_ASSERT_INT_EQ(US_OK, us_cart_remove(&cart, "ONE"));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &second && cart.lines[0].quantity == 2);
    us_cart_clear(&cart);
    MT_ASSERT_INT_EQ(0, cart.count);
    us_cart_clear(NULL);
}

/* Таблица граничных значений цены и количества: ожидается точная сумма либо US_ERR_RANGE без изменения корзины и товара. */
/* Проверяет граничные значения суммы корзины. */
static void test_cart_unit_subtotal_boundaries(void) {
    static const struct { int64_t price; int quantity; int64_t expected; } cases[] = {
        /* Обычное умножение. */ {100, 2, 200},
        /* Точное максимальное значение представимо. */ {INT64_MAX, 1, INT64_MAX},
        /* Переполнение умножения отклоняется. */ {INT64_MAX, 2, US_ERR_RANGE},
        /* Отрицательная цена отклоняется. */ {-1, 1, US_ERR_RANGE},
        /* Отрицательное количество отклоняется. */ {100, -1, US_ERR_RANGE}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {.sku = "ONE", .name = "Item", .stock = 1};
        us_cart_t cart = {0};
        product.price_cents = cases[i].price;
        cart.lines[0] = (us_cart_line_t){&product, cases[i].quantity};
        cart.count = 1;
        MT_ASSERT_TRUE(us_cart_subtotal(&cart) == cases[i].expected);
        MT_ASSERT_TRUE(cart.lines[0].product == &product && cart.lines[0].quantity == cases[i].quantity);
        MT_ASSERT_TRUE(product.price_cents == cases[i].price);
    }
    MT_ASSERT_INT_EQ(0, us_cart_subtotal(NULL));
}

/* Проверка по известному результату: PBKDF2-HMAC-SHA-256, фиксированная соль, 600000 итераций и пароль abc12345. Верный пароль принимается, неверный отклоняется. */
/* Проверяет результат функции получения ключа пароля по известному примеру. */
static void test_auth_password_kdf_known_answer(void) {
    us_auth_t auth = {0};
    strcpy(auth.users[0].username, "alice");
    strcpy(auth.users[0].password_hash,
           "$p5$600000$000102030405060708090a0b0c0d0e0f$"
           "82e48f857fb927bb47d24f71564998f6c2c28d71c64db4e2dff62fbb3ffe1186");
    auth.count = 1;
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "alice", "abc12345", 100));
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "wrong123", 101));
}

/* Сценарий безопасности: два пользователя с одинаковыми паролями входят в систему, затем первый сбрасывает пароль на тот же. Ожидаются успешные операции и три различных сохранённых хеша. */
/* Проверяет использование независимой соли при хешировании паролей. */
static void test_auth_password_hash_uses_independent_salts(void) {
    us_auth_t auth = {0};
    char first[sizeof(auth.users[0].password_hash)], token[US_TOKEN_MAX];
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "first", "abc12345", "a@example.invalid"));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "second", "abc12345", "b@example.invalid"));
    memcpy(first, auth.users[0].password_hash, sizeof(first));
    MT_ASSERT_TRUE(strcmp(first, auth.users[1].password_hash) != 0);
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "first", "abc12345", 100));
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "second", "abc12345", 100));
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "first", 100, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "first", token, "abc12345", 101));
    MT_ASSERT_TRUE(strcmp(first, auth.users[0].password_hash) != 0);
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "first", "abc12345", 102));
}

/* Интеграционный сценарий отказа ресурса: существующий файл и сохранение других данных при ограничении размера файла дочернего процесса до 1 байта. Ожидается US_ERR_IO и сохранность исходного файла. */
/* Проверяет сохранность файла хранилища при ошибке записи. */
static void test_repository_save_preserves_file_on_write_failure(void) {
    us_repository_t original = {0}, replacement = {0}, loaded = {0};
    char path[512];
    const char *directory = getenv("TMPDIR");
    int fd, child_status, load_status;
    pid_t child, waited;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-write-failure-XXXXXX", directory) < (int)sizeof(path));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&original.products[0], "ORIGINAL", "Original", 100, 1));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&replacement.products[0], "NEW", "Replacement", 200, 2));
    original.count = 1;
    replacement.count = 1;
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    close(fd);
    if (us_repository_save(&original, path) != US_OK) { unlink(path); MT_ASSERT_TRUE(0); }
    child = fork();
    if (child == 0) {
        struct rlimit limit = {1, 1};
        if (signal(SIGXFSZ, SIG_IGN) == SIG_ERR || setrlimit(RLIMIT_FSIZE, &limit) != 0) _exit(2);
        _exit(us_repository_save(&replacement, path) == US_ERR_IO ? 0 : 1);
    }
    if (child < 0) { unlink(path); MT_ASSERT_TRUE(0); }
    waited = waitpid(child, &child_status, 0);
    load_status = us_repository_load(&loaded, path);
    unlink(path);
    MT_ASSERT_TRUE(waited == child && WIFEXITED(child_status) && WEXITSTATUS(child_status) == 0);
    MT_ASSERT_INT_EQ(US_OK, load_status);
    MT_ASSERT_INT_EQ(1, loaded.count);
    MT_ASSERT_TRUE(strcmp(loaded.products[0].sku, "ORIGINAL") == 0);
    MT_ASSERT_INT_EQ(100, loaded.products[0].price_cents);
}

/* Таблица повреждений: в сохранённом файле изменяется один байт заголовка или записи. Ожидается US_ERR_FORMAT и неизменное хранилище. */
/* Проверяет обнаружение повреждений файла хранилища. */
static void test_repository_storage_rejects_corruption(void) {
    static const struct { long offset; unsigned char value; } cases[] = {
        /* Неподдерживаемая версия. */ {4, 2},
        /* Число записей превышает ёмкость. */ {5, US_PRODUCTS_MAX + 1},
        /* Неверная длина записи. */ {6, 0},
        /* Длина артикула превышает размер буфера. */ {8, US_SKU_MAX},
        /* Цена превышает INT64_MAX. */ {17, 0x80},
        /* Символ NUL внутри артикула. */ {22, 0}
    };
    us_repository_t source = {0}, loaded, before;
    char path[512];
    const char *directory = getenv("TMPDIR");
    size_t i;
    int fd;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-corrupt-XXXXXX", directory) < (int)sizeof(path));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&source.products[0], "SKU", "Product", 100, 1));
    source.count = 1;
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    close(fd);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        FILE *file;
        int status, write_status;
        MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
        file = fopen(path, "r+b");
        if (!file) { unlink(path); MT_ASSERT_TRUE(0); }
        write_status = fseek(file, cases[i].offset, SEEK_SET) == 0 &&
                       fputc(cases[i].value, file) != EOF;
        if (fclose(file) != 0) write_status = 0;
        if (!write_status) { unlink(path); MT_ASSERT_TRUE(0); }
        loaded = source;
        before = loaded;
        status = us_repository_load(&loaded, path);
        if (status != US_ERR_FORMAT || memcmp(&loaded, &before, sizeof(loaded)) != 0) {
            unlink(path);
            MT_ASSERT_TRUE(0);
        }
    }
    unlink(path);
}

/* Интеграционный сценарий: сохранение и загрузка двух товаров в формате с версией и длинами полей. Ожидаются корректный заголовок, сохранение товаров и поиск без изменения защитной области. */
/* Проверяет сохранение и последующую загрузку данных хранилища. */
static void test_repository_storage_round_trip(void) {
    us_repository_t source = {0}, loaded = {0};
    struct { us_product_t items[2]; unsigned long guard; } found = {0};
    char path[512], header[4];
    const char *directory = getenv("TMPDIR");
    FILE *file;
    int fd, save_status, load_status;
    size_t read_count;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-roundtrip-XXXXXX", directory) < (int)sizeof(path));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&source.products[0], "SKU1", "First", 100, 1));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&source.products[1], "SKU2", "Second", INT64_MAX, INT_MAX));
    source.count = 2;
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    close(fd);
    save_status = us_repository_save(&source, path);
    file = fopen(path, "rb");
    if (!file) { unlink(path); MT_ASSERT_TRUE(0); }
    read_count = fread(header, 1, sizeof(header), file);
    fclose(file);
    load_status = us_repository_load(&loaded, path);
    unlink(path);
    MT_ASSERT_INT_EQ(US_OK, save_status);
    MT_ASSERT_INT_EQ(4, read_count);
    MT_ASSERT_TRUE(memcmp(header, "USHP", 4) == 0);
    MT_ASSERT_INT_EQ(US_OK, load_status);
    MT_ASSERT_INT_EQ(2, loaded.count);
    MT_ASSERT_TRUE(strcmp(loaded.products[0].sku, "SKU1") == 0);
    MT_ASSERT_TRUE(strcmp(loaded.products[1].name, "Second") == 0);
    MT_ASSERT_TRUE(loaded.products[1].price_cents == INT64_MAX);
    MT_ASSERT_INT_EQ(INT_MAX, loaded.products[1].stock);
    found.guard = 0x1234UL;
    MT_ASSERT_INT_EQ(2, us_repository_search(&loaded, "", found.items, 2));
    MT_ASSERT_STR_EQ("SKU1", found.items[0].sku);
    MT_ASSERT_STR_EQ("SKU2", found.items[1].sku);
    MT_ASSERT_INT_EQ(0x1234UL, found.guard);
}

/* Повреждённые данные: заполненный нулями файл без сигнатуры. Ожидается US_ERR_FORMAT и неизменное хранилище. */
/* Проверяет отклонение файла хранилища с неверной сигнатурой. */
static void test_repository_load_rejects_bad_magic(void) {
    us_repository_t repo = {0}, before, invalid = {0};
    char path[512];
    const char *directory = getenv("TMPDIR");
    int fd, status;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-invalid-XXXXXX", directory) < (int)sizeof(path));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&repo.products[0], "SKU", "Product", 100, 1));
    repo.count = 1;
    before = repo;
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    if (write(fd, &invalid, sizeof(invalid)) != (ssize_t)sizeof(invalid)) {
        close(fd);
        unlink(path);
        MT_ASSERT_TRUE(0);
    }
    close(fd);
    status = us_repository_load(&repo, path);
    unlink(path);
    MT_ASSERT_INT_EQ(US_ERR_FORMAT, status);
    MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
}

/* Неполные данные: файл из одного байта. Ожидается US_ERR_IO и неизменное хранилище. */
/* Проверяет отклонение усечённого файла хранилища. */
static void test_repository_load_rejects_truncated_file(void) {
    us_repository_t repo = {0};
    us_repository_t before;
    char path[512];
    const char *directory = getenv("TMPDIR");
    int fd;
    int status;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-truncated-XXXXXX", directory) < (int)sizeof(path));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&repo.products[0], "SKU", "Product", 100, 1));
    repo.count = 1;
    before = repo;
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    if (write(fd, "X", 1) != 1) {
        close(fd);
        unlink(path);
        MT_ASSERT_TRUE(0);
    }
    close(fd);
    status = us_repository_load(&repo, path);
    unlink(path);
    MT_ASSERT_INT_EQ(US_ERR_IO, status);
    MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
}

/* Граничный сценарий: выдача токена при максимальном знаковом значении time_t. Ожидается US_ERR_RANGE без изменения пользователя и выходного буфера. */
/* Проверяет отклонение переполнения времени истечения токена сброса. */
static void test_auth_reset_rejects_expiry_overflow(void) {
    us_auth_t auth = {0};
    us_user_t before;
    char token[US_TOKEN_MAX];
    char original[US_TOKEN_MAX];
    time_t now = (time_t)(UINTMAX_MAX >>
        ((sizeof(uintmax_t) - sizeof(time_t)) * CHAR_BIT + 1));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    before = auth.users[0];
    memset(token, 'x', sizeof(token));
    memcpy(original, token, sizeof(token));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_auth_issue_reset(&auth, "alice", now, token, sizeof(token)));
    MT_ASSERT_TRUE(memcmp(&auth.users[0], &before, sizeof(before)) == 0);
    MT_ASSERT_TRUE(memcmp(token, original, sizeof(token)) == 0);
}

/* Сценарий безопасности: перед каждым из двух запросов токена rand() инициализируется одинаково. Ожидаются успешные запросы и разные токены. */
/* Проверяет, что токены сброса не повторяются при одинаковой инициализации rand. */
static void test_auth_reset_token_does_not_repeat_with_rand_seed(void) {
    us_auth_t auth = {0};
    char first[US_TOKEN_MAX], second[US_TOKEN_MAX];
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    srand(1234);
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "alice", 100, first, sizeof(first)));
    srand(1234);
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "alice", 100, second, sizeof(second)));
    MT_ASSERT_TRUE(strcmp(first, second) != 0);
}

/* Сценарий безопасности: регистрация и поиск имени в разном регистре, затем попытка регистрации дубликата. Ожидаются нормализация имени, успешный вход и сброс, отказ для дубликата. */
/* Проверяет нормализацию регистра имени пользователя. */
static void test_auth_username_case_normalization(void) {
    us_auth_t auth = {0};
    char token[US_TOKEN_MAX];
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "Alice", "abc12345", "a@example.invalid"));
    MT_ASSERT_TRUE(strcmp(auth.users[0].username, "alice") == 0);
    MT_ASSERT_INT_EQ(US_ERR_STATE, us_auth_register(&auth, "ALICE", "abc12345", "b@example.invalid"));
    MT_ASSERT_INT_EQ(1, auth.count);
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "aLiCe", "abc12345", 100));
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "ALIce", 100, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "ALICE", token, "xyz98765", 101));
}

/* Граничный сценарий: регистрация в заполненном хранилище. Ожидается US_ERR_RANGE без изменения хранилища и защитной области. */
/* Проверяет отказ в регистрации при заполненном хранилище пользователей. */
static void test_auth_register_rejects_full_store(void) {
    struct { us_auth_t auth; unsigned char guard[sizeof(us_user_t) + 32]; } state = {0};
    unsigned char before[sizeof(state)];
    size_t i;
    char name[US_USER_MAX];
    memset(state.guard, 0x5a, sizeof(state.guard));
    for (i = 0; i < US_USERS_MAX; ++i) {
        snprintf(name, sizeof(name), "user%zu", i);
        MT_ASSERT_INT_EQ(US_OK, us_auth_register(&state.auth, name, "abc12345", "a@example.invalid"));
    }
    memcpy(before, &state, sizeof(state));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_auth_register(&state.auth, "extra", "abc12345", "a@example.invalid"));
    MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
}

/* Граничный сценарий: имя пользователя достигает размера массива. Ожидается US_ERR_RANGE и неизменное хранилище. */
/* Проверяет отклонение слишком длинного имени пользователя при регистрации. */
static void test_auth_register_rejects_oversized_username(void) {
    struct { unsigned char left[16]; us_auth_t auth; unsigned char right[16]; } state = {0};
    unsigned char before[sizeof(state)];
    char username[US_USER_MAX + 1];
    memset(state.left, 0x5a, sizeof(state.left));
    memset(state.right, 0x5a, sizeof(state.right));
    memcpy(before, &state, sizeof(state));
    memset(username, 'u', sizeof(username) - 1);
    username[sizeof(username) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_auth_register(&state.auth, username, "abc12345", "a@example.invalid"));
    MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
}

/* Граничный сценарий: имя и адрес электронной почты на байт короче размера массивов. Ожидается US_OK, точное сохранение полей и неизменные защитные области. */
/* Проверяет регистрацию с максимально допустимой длиной полей. */
static void test_auth_register_accepts_maximum_fields(void) {
    struct { unsigned char before[16]; us_auth_t auth; unsigned char after[16]; } state = {0};
    unsigned char guard[16];
    char username[US_USER_MAX];
    char email[US_EMAIL_MAX];
    memset(guard, 0x5a, sizeof(guard));
    memcpy(state.before, guard, sizeof(guard));
    memcpy(state.after, guard, sizeof(guard));
    memset(username, 'u', sizeof(username) - 1);
    username[sizeof(username) - 1] = '\0';
    memset(email, 'e', sizeof(email) - 1);
    email[sizeof(email) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&state.auth, username, "abc12345", email));
    MT_ASSERT_INT_EQ(1, state.auth.count);
    MT_ASSERT_TRUE(strcmp(username, state.auth.users[0].username) == 0);
    MT_ASSERT_TRUE(strcmp(email, state.auth.users[0].email) == 0);
    MT_ASSERT_TRUE(memcmp(state.before, guard, sizeof(guard)) == 0);
    MT_ASSERT_TRUE(memcmp(state.after, guard, sizeof(guard)) == 0);
}

/* Граничный сценарий: длина адреса электронной почты равна размеру массива. Ожидается US_ERR_RANGE и неизменное хранилище. */
/* Проверяет отклонение слишком длинного адреса электронной почты. */
static void test_auth_register_rejects_oversized_email(void) {
    struct { unsigned char left[16]; us_auth_t auth; unsigned char right[16]; } state = {0};
    unsigned char before[sizeof(state)];
    char email[US_EMAIL_MAX + 1];
    memset(state.left, 0x5a, sizeof(state.left));
    memset(state.right, 0x5a, sizeof(state.right));
    memcpy(before, &state, sizeof(state));
    memset(email, 'e', sizeof(email) - 1);
    email[sizeof(email) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_auth_register(&state.auth, "alice", "abc12345", email));
    MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
}

/* Таблица C-004: длина артикула равна US_SKU_MAX или длина имени равна US_NAME_MAX. Ожидается US_ERR_RANGE без изменения товара и защитных байтов. */
/* Проверяет защитные области памяти при слишком длинных строках товара. */
static void test_product_oversized_strings_preserve_guards(void) {
    struct { unsigned char left[16]; us_product_t product; unsigned char right[16]; } state = {0};
    unsigned char before[sizeof(state)];
    char sku[US_SKU_MAX + 1], name[US_NAME_MAX + 1];
    memset(state.left, 0x5a, sizeof(state.left));
    memset(state.right, 0x5a, sizeof(state.right));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&state.product, "A", "Item", 100, 1));
    memcpy(before, &state, sizeof(state));
    memset(sku, 'A', sizeof(sku) - 1); sku[sizeof(sku) - 1] = '\0';
    memset(name, 'N', sizeof(name) - 1); name[sizeof(name) - 1] = '\0';
    /* Артикул длиной с буфер отклоняется. */
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_init(&state.product, sku, "Item", 100, 1));
    MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
    /* Имя длиной с буфер отклоняется. */
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_init(&state.product, "A", name, 100, 1));
    MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
}

/* Граничный сценарий: выходной буфер токена размером четыре байта с защитными байтами. Ожидается US_ERR_RANGE без изменения пользователя, буфера и защиты. */
/* Проверяет отказ в выдаче токена сброса при недостаточном размере буфера. */
static void test_auth_issue_reset_rejects_small_output(void) {
    us_auth_t auth = {0};
    us_user_t before;
    struct { unsigned char guard_before[8]; char token[4]; unsigned char guard_after[16]; } output;
    unsigned char snapshot[sizeof(output)];
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    memset(&output, 0x5a, sizeof(output));
    memcpy(snapshot, &output, sizeof(output));
    before = auth.users[0];
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_auth_issue_reset(&auth, "alice", 100, output.token, sizeof(output.token)));
    MT_ASSERT_TRUE(memcmp(&auth.users[0], &before, sizeof(before)) == 0);
    MT_ASSERT_TRUE(memcmp(&output, snapshot, sizeof(output)) == 0);
}

/* Граничный сценарий: токен выдан во время 100 и проверяется во время 999, 1000 и 1001 для разных учётных записей. Ожидается успех в 999 и истечение срока в 1000 и 1001 без изменения пользователей при отказе. */
/* Проверяет срок действия токена сброса на границе истечения. */
static void test_auth_reset_token_expiration_boundary(void) {
    us_auth_t auth = {0};
    us_user_t before;
    char first[US_TOKEN_MAX], second[US_TOKEN_MAX], third[US_TOKEN_MAX];
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "first", "abc12345", "a@example.invalid"));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "second", "abc12345", "b@example.invalid"));
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "third", "abc12345", "c@example.invalid"));
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "first", 100, first, sizeof(first)));
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "second", 100, second, sizeof(second)));
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "third", 100, third, sizeof(third)));
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "first", first, "xyz98765", 999));
    before = auth.users[1];
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_reset_password(&auth, "second", second, "xyz98765", 1000));
    MT_ASSERT_TRUE(memcmp(&auth.users[1], &before, sizeof(before)) == 0);
    before = auth.users[2];
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_reset_password(&auth, "third", third, "xyz98765", 1001));
    MT_ASSERT_TRUE(memcmp(&auth.users[2], &before, sizeof(before)) == 0);
}

/* Сценарий безопасности: один токен используется дважды. Первый сброс успешен, второй возвращает US_ERR_AUTH и сохраняет изменённый пароль. */
/* Проверяет, что токен сброса можно использовать только один раз. */
static void test_auth_reset_token_is_single_use(void) {
    us_auth_t auth = {0};
    us_user_t after_first;
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    strcpy(auth.users[0].reset_token, "dummy-token");
    auth.users[0].reset_expires = 1000;
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "alice", "dummy-token", "xyz98765", 100));
    after_first = auth.users[0];
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_reset_password(&auth, "alice", "dummy-token", "other123", 101));
    MT_ASSERT_TRUE(memcmp(&auth.users[0], &after_first, sizeof(after_first)) == 0);
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_reset_password(&auth, "alice", "", "other123", 0));
    MT_ASSERT_TRUE(memcmp(&auth.users[0], &after_first, sizeof(after_first)) == 0);
}

/* Сценарий безопасности C-043: регистрация, вход, выдача токена и сброс с тестовыми данными. Ожидаются соответствующие коды и отсутствие пароля и токена в перехваченном выводе. */
/* Проверяет, что неудачная аутентификация не записывает пароль в журнал. */
static void test_auth_failure_does_not_log_password(void) {
    us_auth_t auth = {0};
    FILE *capture;
    int saved_stdout, saved_stderr, status[6];
    int capture_fd;
    size_t count;
    char output[1024] = {0};
    char path[512];
    char token[US_TOKEN_MAX] = {0};
    const char *directory = getenv("TMPDIR");
    const char *dummy = "dummy-secret-4827";
    const char *initial = "initial-secret-4827";
    const char *replacement = "replacement-secret-4827";
    const char *bad_token = "dummy-token-4827";
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/unishop-capture-XXXXXX", directory) < (int)sizeof(path));
    capture_fd = mkstemp(path);
    MT_ASSERT_TRUE(capture_fd >= 0);
    capture = fdopen(capture_fd, "w+");
    unlink(path);
    if (!capture) close(capture_fd);
    MT_ASSERT_TRUE(capture != NULL);
    fflush(stdout);
    fflush(stderr);
    saved_stdout = dup(STDOUT_FILENO);
    saved_stderr = dup(STDERR_FILENO);
    if (saved_stdout < 0 || saved_stderr < 0) {
        if (saved_stdout >= 0) close(saved_stdout);
        if (saved_stderr >= 0) close(saved_stderr);
        fclose(capture);
        MT_ASSERT_TRUE(0);
    }
    if (dup2(fileno(capture), STDOUT_FILENO) < 0 ||
        dup2(fileno(capture), STDERR_FILENO) < 0) {
        dup2(saved_stdout, STDOUT_FILENO);
        dup2(saved_stderr, STDERR_FILENO);
        close(saved_stdout);
        close(saved_stderr);
        fclose(capture);
        MT_ASSERT_TRUE(0);
    }
    status[0] = us_auth_register(&auth, "alice", initial, "a@example.invalid");
    status[1] = us_auth_login(&auth, "alice", dummy, 100);
    status[2] = us_auth_login(&auth, "alice", initial, 100);
    status[3] = us_auth_issue_reset(&auth, "alice", 100, token, sizeof(token));
    status[4] = us_auth_reset_password(&auth, "alice", bad_token, replacement, 101);
    status[5] = us_auth_reset_password(&auth, "alice", token, replacement, 101);
    fflush(stdout);
    fflush(stderr);
    dup2(saved_stdout, STDOUT_FILENO);
    dup2(saved_stderr, STDERR_FILENO);
    close(saved_stdout);
    close(saved_stderr);
    if (fseek(capture, 0, SEEK_SET) != 0) {
        fclose(capture);
        MT_ASSERT_TRUE(0);
    }
    count = fread(output, 1, sizeof(output) - 1, capture);
    status[0] = status[0] == US_OK && !ferror(capture) && feof(capture) ? US_OK : US_ERR_IO;
    fclose(capture);
    output[count] = '\0';
    MT_ASSERT_INT_EQ(US_OK, status[0]);
    MT_ASSERT_INT_EQ(US_ERR_AUTH, status[1]);
    MT_ASSERT_INT_EQ(US_OK, status[2]);
    MT_ASSERT_INT_EQ(US_OK, status[3]);
    MT_ASSERT_INT_EQ(US_ERR_AUTH, status[4]);
    MT_ASSERT_INT_EQ(US_OK, status[5]);
    MT_ASSERT_TRUE(token[0] != '\0');
    MT_ASSERT_TRUE(strstr(output, dummy) == NULL);
    MT_ASSERT_TRUE(strstr(output, initial) == NULL);
    MT_ASSERT_TRUE(strstr(output, replacement) == NULL);
    MT_ASSERT_TRUE(strstr(output, bad_token) == NULL);
    MT_ASSERT_TRUE(strstr(output, token) == NULL);
}

/* Сценарий состояния: четыре ошибки входа, успешный вход и ещё одна ошибка. Ожидается обнуление счётчика после успеха и отсутствие блокировки после новой ошибки. */
/* Проверяет сброс числа неудачных попыток после успешной аутентификации. */
static void test_auth_success_resets_failed_attempts(void) {
    us_auth_t auth = {0};
    int i;
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    for (i = 0; i < 4; ++i) {
        MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "wrong123", 100));
    }
    MT_ASSERT_INT_EQ(4, auth.users[0].failed_attempts);
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "alice", "abc12345", 101));
    MT_ASSERT_INT_EQ(0, auth.users[0].failed_attempts);
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "wrong123", 102));
    MT_ASSERT_INT_EQ(1, auth.users[0].failed_attempts);
    MT_ASSERT_INT_EQ(0, auth.users[0].locked_until);
}

/* Граничный сценарий: пять неверных попыток во время 100 и верный пароль во время 699 и 700. Ожидается блокировка до 700 и успешный вход в 700. */
/* Проверяет блокировку на десять минут после пятой неудачной попытки. */
static void test_auth_locks_on_fifth_failure_for_ten_minutes(void) {
    us_auth_t auth = {0};
    int i;
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    for (i = 0; i < 5; ++i) {
        MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "wrong123", 100));
    }
    MT_ASSERT_INT_EQ(700, auth.users[0].locked_until);
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "abc12345", 699));
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "alice", "abc12345", 700));
}

/* Негативный граничный сценарий: действительный токен и недопустимые новые пароли. Ожидается US_ERR_ARGUMENT без изменения пользователя. */
/* Проверяет отклонение недопустимых новых паролей при сбросе. */
static void test_auth_reset_rejects_invalid_passwords(void) {
    static const char *invalid[] = {
        "123",     /* Три цифры: слишком короткий пароль и нет букв. */
        "abc1234",  /* Семь символов: слишком короткий пароль. */
        "abcdefgh", /* Восемь букв: нет цифр. */
        "12345678"  /* Восемь цифр: нет букв. */
    };
    us_auth_t auth = {0};
    us_user_t before;
    size_t i;
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "alice", "abc12345", "a@example.invalid"));
    strcpy(auth.users[0].reset_token, "dummy-token");
    auth.users[0].reset_expires = 1000;
    before = auth.users[0];
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(&auth, "alice", "dummy-token", invalid[i], 100));
        MT_ASSERT_TRUE(memcmp(&auth.users[0], &before, sizeof(before)) == 0);
    }
    /* Восемь символов с буквами и цифрами принимаются. */
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "alice", "dummy-token", "xyz98765", 100));
    MT_ASSERT_TRUE(strcmp(auth.users[0].password_hash, before.password_hash) != 0);
}

/* Негативный сценарий: пароли из восьми букв или восьми цифр. Ожидается US_ERR_ARGUMENT и отсутствие зарегистрированных пользователей. */
/* Проверяет требование букв и цифр в пароле при регистрации. */
static void test_auth_registration_requires_letters_and_digits(void) {
    us_auth_t auth = {0};
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "first", "abcdefgh", "a@example.invalid"));
    MT_ASSERT_INT_EQ(0, auth.count);
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "second", "12345678", "b@example.invalid"));
    MT_ASSERT_INT_EQ(0, auth.count);
}

/* Граничный сценарий: пароль длиной семь и восемь буквенно-цифровых символов. Первый отклоняется, второй принимается. */
/* Проверяет граничные значения длины пароля при регистрации. */
static void test_auth_registration_password_length_boundary(void) {
    us_auth_t auth = {0};
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "first", "abc1234", "a@example.invalid"));
    MT_ASSERT_INT_EQ(0, auth.count);
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "second", "abc12345", "b@example.invalid"));
    MT_ASSERT_INT_EQ(1, auth.count);
}

/* Граничный сценарий: имя пользователя длиннее буфера заказа и корзина с одной позицией. Ожидается US_ERR_RANGE без изменения заказа, корзины и товара. */
/* Проверяет отклонение имени пользователя, не помещающегося в буфер заказа. */
static void test_order_rejects_username_beyond_buffer(void) {
    char username[US_USER_MAX + 2];
    us_product_t product = {0}, product_before;
    us_cart_t cart = {0}, cart_before;
    us_order_t order = {0}, order_before;
    memset(username, 'U', sizeof(username) - 1);
    username[sizeof(username) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    product_before = product;
    cart_before = cart;
    order_before = order;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_order_create(&order, 1, username, &cart, NULL, 0, 0));
    MT_ASSERT_TRUE(memcmp(&product, &product_before, sizeof(product)) == 0);
    MT_ASSERT_TRUE(memcmp(&cart, &cart_before, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(memcmp(&order, &order_before, sizeof(order)) == 0);
}

/* Граничный сценарий: каталог длиной 125 и имя файла длиной 2 образуют путь длиной 128 символов. Ожидается US_ERR_RANGE, поскольку завершающий NUL не помещается. */
/* Проверяет отклонение пути экспорта длиной ровно с размер буфера. */
static void test_export_rejects_path_exactly_buffer_size(void) {
    us_repository_t repo = {0};
    char directory[126];
    memset(directory, 'x', sizeof(directory) - 1);
    directory[sizeof(directory) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_export_csv(&repo, directory, "ab"));
}

/* Граничный сценарий: добавление нулевого количества в пустую корзину. Ожидается US_OK и одна позиция с количеством 0. */
/* Проверяет добавление товара с нулевым количеством в корзину. */
static void test_cart_accepts_zero_quantity(void) {
    us_cart_t cart = {0};
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 0));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(0, cart.lines[0].quantity);
}

/* Граничный сценарий: к количеству INT_MAX-1 добавляется 1. Ожидается US_OK и одна позиция с количеством INT_MAX. */
/* Проверяет, что суммарное количество товара может достигать INT_MAX. */
static void test_cart_accumulation_allows_exact_int_max(void) {
    us_cart_t cart = {0};
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 1, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, INT_MAX - 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_INT_EQ(INT_MAX, cart.lines[0].quantity);
}

/* Негативный сценарий: из корзины с одним товаром дважды удаляется другой артикул. Ожидаются одинаковые результаты и неизменная позиция. */
/* Проверяет, что повторное удаление отсутствующего товара даёт одинаковый результат и не меняет корзину. */
static void test_cart_remove_missing_is_idempotent(void) {
    us_cart_t cart = {0};
    us_product_t product;
    int first, second;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    first = us_cart_remove(&cart, "B");
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
    second = us_cart_remove(&cart, "B");
    MT_ASSERT_INT_EQ(first, second);
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
}

/* Граничный сценарий: из трёх товаров удаляется первый. Ожидается US_OK и сохранение двух остальных позиций и их количества. */
/* Проверяет сохранение остальных позиций и их порядка при удалении первой. */
static void test_cart_remove_first_preserves_remaining_lines(void) {
    us_cart_t cart = {0};
    us_product_t products[3];
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&products[0], "A", "A", 1, 5));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&products[1], "B", "B", 1, 5));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&products[2], "C", "C", 1, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &products[0], 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &products[1], 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &products[2], 3));
    MT_ASSERT_INT_EQ(US_OK, us_cart_remove(&cart, "A"));
    MT_ASSERT_INT_EQ(2, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &products[1]);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
    MT_ASSERT_TRUE(cart.lines[1].product == &products[2]);
    MT_ASSERT_INT_EQ(3, cart.lines[1].quantity);
}

/* Граничный сценарий: артикул az. Ожидается US_OK и нормализованный артикул AZ. */
/* Проверяет преобразование крайних букв алфавита в артикуле к верхнему регистру. */
static void test_product_normalizes_alphabet_endpoints(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "az", "item", 0, 0));
    MT_ASSERT_STR_EQ("AZ", product.sku);
}

/* Граничный сценарий: к остатку INT_MAX-1 возвращается одна единица. Ожидается US_OK и остаток INT_MAX. */
/* Проверяет увеличение остатка товара до значения INT_MAX. */
static void test_product_release_allows_exact_int_max(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "item", 0, INT_MAX - 1));
    MT_ASSERT_INT_EQ(US_OK, us_product_release(&product, 1));
    MT_ASSERT_INT_EQ(INT_MAX, product.stock);
}

/* Сценарий безопасности: имена начинаются с =, +, - и @. Ожидается US_OK и защитный апостроф перед каждым именем в CSV. */
/* Проверяет защиту экспортируемых полей от интерпретации как формул. */
static void test_export_escapes_formula_prefixes(void) {
    static const char *names[] = {
        "=1+1", /* '=': добавить апостроф в начало. */
        "+cmd", /* '+': добавить апостроф в начало. */
        "-cmd", /* '-': добавить апостроф в начало. */
        "@cmd"  /* '@': добавить апостроф в начало. */
    };
    static const char expected[] = "sku,name,price_cents,stock\n"
        "SKU0,'=1+1,100,1\nSKU1,'+cmd,100,1\n"
        "SKU2,'-cmd,100,1\nSKU3,'@cmd,100,1\n";
    us_repository_t repo = {0};
    const char *directory = getenv("TMPDIR");
    char filename[64], path[512], sku[16], actual[512] = {0};
    FILE *file;
    size_t i, count;
    int status;
    if (!directory) directory = ".";
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        MT_ASSERT_TRUE(snprintf(sku, sizeof(sku), "SKU%zu", i) < (int)sizeof(sku));
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&repo.products[i], sku, names[i], 100, 1));
    }
    repo.count = sizeof(names) / sizeof(names[0]);
    MT_ASSERT_TRUE(snprintf(filename, sizeof(filename), "unishop-formula-%ld.csv", (long)getpid()) < (int)sizeof(filename));
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/%s", directory, filename) < (int)sizeof(path));
    status = us_export_csv(&repo, directory, filename);
    file = fopen(path, "rb");
    count = file ? fread(actual, 1, sizeof(actual) - 1, file) : 0;
    if (file) fclose(file);
    remove(path);
    MT_ASSERT_INT_EQ(US_OK, status);
    MT_ASSERT_TRUE(count > 0);
    MT_ASSERT_STR_EQ(expected, actual);
}

/* Специальные символы: имя товара содержит запятую, кавычку и перевод строки. Ожидается US_OK и поле CSV в кавычках с удвоенной внутренней кавычкой. */
/* Проверяет заключение специальных полей CSV в кавычки и экранирование. */
static void test_export_quotes_special_csv_fields(void) {
    us_repository_t repo = {0};
    const char *directory = getenv("TMPDIR");
    char filename[64];
    char path[512];
    char actual[256] = {0};
    FILE *file;
    size_t count;
    int status;
    if (!directory) directory = ".";
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&repo.products[0], "SKU", "Tea, \"green\"\nleaf", 123, 2));
    repo.count = 1;
    MT_ASSERT_TRUE(snprintf(filename, sizeof(filename), "unishop-csv-%ld.csv", (long)getpid()) < (int)sizeof(filename));
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/%s", directory, filename) < (int)sizeof(path));
    status = us_export_csv(&repo, directory, filename);
    file = fopen(path, "rb");
    count = file ? fread(actual, 1, sizeof(actual) - 1, file) : 0;
    if (file) fclose(file);
    remove(path);
    MT_ASSERT_INT_EQ(US_OK, status);
    MT_ASSERT_TRUE(count > 0);
    MT_ASSERT_STR_EQ("sku,name,price_cents,stock\nSKU,\"Tea, \"\"green\"\"\nleaf\",123,2\n", actual);
}

/* Сценарий безопасности: имя файла экспорта указывает в родительский каталог. Ожидается US_ERR_ARGUMENT без создания файла вне выбранного каталога. */
/* Проверяет отклонение имени файла экспорта с переходом в родительский каталог. */
static void test_export_rejects_parent_directory_filename(void) {
    us_repository_t repo = {0};
    const char *directory = getenv("TMPDIR");
    char outside[512];
    char filename[128];
    FILE *file;
    int result;
    if (!directory) {
        directory = ".";
    }
    MT_ASSERT_TRUE(snprintf(filename, sizeof(filename), "../unishop-traversal-%ld.csv",
                            (long)getpid()) < (int)sizeof(filename));
    MT_ASSERT_TRUE(snprintf(outside, sizeof(outside), "%s/%s", directory,
                            filename) < (int)sizeof(outside));
    file = fopen(outside, "rb");
    if (file) {
        fclose(file);
    }
    MT_ASSERT_TRUE(file == NULL);
    result = us_export_csv(&repo, directory, filename);
    file = fopen(outside, "rb");
    if (file) {
        fclose(file);
        remove(outside);
    }
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, result);
    MT_ASSERT_TRUE(file == NULL);
}

/* Граничный сценарий: каталог длиной 127 символов и имя файла длиной один символ. Ожидается US_ERR_RANGE без переполнения буфера пути. */
/* Проверяет отклонение слишком длинного пути экспорта. */
static void test_export_rejects_oversized_path(void) {
    us_repository_t repo = {0};
    char directory[128];
    memset(directory, 'a', sizeof(directory) - 1);
    directory[sizeof(directory) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_export_csv(&repo, directory, "x"));
}

/* Сценарий совпадающих путей: исходный файл и назначение указывают на один файл через разные пути. Ожидается US_ERR_ARGUMENT и сохранность исходного содержимого. */
/* Проверяет отказ резервного копирования, если назначение совпадает с исходным файлом. */
static void test_backup_rejects_source_path_alias(void) {
    const char *directory = getenv("TMPDIR");
    char source[512];
    char alias[512];
    const char contents[] = "backup source";
    char actual[sizeof(contents)] = {0};
    FILE *file;
    size_t count;
    int result;
    if (!directory) {
        directory = ".";
    }
    MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/unishop-alias.bin", directory) <
                   (int)sizeof(source));
    MT_ASSERT_TRUE(snprintf(alias, sizeof(alias), "%s/./unishop-alias.bin", directory) <
                   (int)sizeof(alias));
    file = fopen(source, "wb");
    MT_ASSERT_TRUE(file != NULL);
    count = fwrite(contents, 1, sizeof(contents), file);
    MT_ASSERT_INT_EQ(0, fclose(file));
    MT_ASSERT_INT_EQ(sizeof(contents), count);
    result = us_backup_file(source, alias);
    file = fopen(source, "rb");
    count = file ? fread(actual, 1, sizeof(actual), file) : 0;
    if (file) {
        fclose(file);
    }
    remove(source);
    MT_ASSERT_INT_EQ(sizeof(contents), count);
    MT_ASSERT_TRUE(memcmp(contents, actual, sizeof(contents)) == 0);
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, result);
}

/* Сценарий специальных символов: копирование двоичного файла с пробелами и метасимволами оболочки в пути. Ожидается US_OK и точная копия без интерпретации имён. */
/* Проверяет копирование двоичного файла по пути с пробелами. */
static void test_backup_copies_binary_file_with_spaces(void) {
    const char *directory = getenv("TMPDIR");
    char source[512];
    char destination[512];
    const unsigned char contents[] = {0x00, 0x41, 0xff, 0x0a};
    unsigned char actual[sizeof(contents)] = {0};
    FILE *file;
    int result;
    size_t count;
    if (!directory) {
        directory = ".";
    }
    MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/unishop backup ;$source.bin",
                            directory) < (int)sizeof(source));
    MT_ASSERT_TRUE(snprintf(destination, sizeof(destination),
                            "%s/unishop backup &[x].bin", directory) <
                   (int)sizeof(destination));
    file = fopen(source, "wb");
    MT_ASSERT_TRUE(file != NULL);
    count = fwrite(contents, 1, sizeof(contents), file);
    MT_ASSERT_INT_EQ(0, fclose(file));
    MT_ASSERT_INT_EQ(sizeof(contents), count);
    result = us_backup_file(source, destination);
    file = fopen(destination, "rb");
    count = file ? fread(actual, 1, sizeof(actual), file) : 0;
    if (file) {
        fclose(file);
    }
    remove(source);
    remove(destination);
    MT_ASSERT_INT_EQ(US_OK, result);
    MT_ASSERT_INT_EQ(sizeof(contents), count);
    MT_ASSERT_TRUE(memcmp(contents, actual, sizeof(contents)) == 0);
}

/* Граничный сценарий: вход длиной 96 байт и инициализированный товар. Ожидается US_ERR_RANGE без изменения товара и ошибок памяти. */
/* Проверяет отклонение слишком длинной входной строки парсером. */
static void test_parser_rejects_oversized_input(void) {
    uint8_t input[96];
    us_product_t product = {0};
    us_product_t before;
    memset(input, 'A', sizeof(input));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "SAFE", "Item", 10, 1));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_parse_product_line(input, sizeof(input), &product));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
}

/* Граничный сценарий: корректная запись длиной 95 байт с максимальными длинами артикула и имени. Ожидается US_OK и сохранение всех полей. */
/* Проверяет разбор самой длинной записи, помещающейся в буфер. */
static void test_parser_accepts_largest_fitting_record(void) {
    const char input[] = "ABCDEFGHIJKLMNO,"
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789X,"
        "1234567890,1234";
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(95, sizeof(input) - 1);
    MT_ASSERT_INT_EQ(US_OK, us_parse_product_line((const uint8_t *)input,
                                                 sizeof(input) - 1, &product));
    MT_ASSERT_STR_EQ("ABCDEFGHIJKLMNO", product.sku);
    MT_ASSERT_STR_EQ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789X",
                     product.name);
    MT_ASSERT_INT_EQ(1234567890LL, product.price_cents);
    MT_ASSERT_INT_EQ(1234, product.stock);
}

/* Обычный сценарий: товар A-1, Keyboard, цена 2000, остаток 5. Ожидается US_OK и совпадение артикула и цены с входными данными. */
/* Проверяет обычную инициализацию товара. */
static void test_product_regular_initialization(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A-1", "Keyboard", 2000, 5));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_INT_EQ(2000, product.price_cents);
}

/* Сценарий PROD-01, C-001: артикул « a-1 » и корректные поля. Ожидается US_OK, артикул A-1 и сохранение остальных полей. */
/* Проверяет нормализацию артикула товара. */
static void test_product_normalizes_sku(void) {
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, " a-1 ", "Item", 100, 2));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_STR_EQ("Item", product.name);
    MT_ASSERT_INT_EQ(100, product.price_cents);
    MT_ASSERT_INT_EQ(2, product.stock);
}

/* Таблица PROD-01, C-002: пустой артикул и артикул из пробелов. Ожидается US_ERR_ARGUMENT без изменения товара. */
/* Проверяет отклонение пустого артикула. */
static void test_product_rejects_empty_sku(void) {
    static const char *cases[] = {
        /* Пустой артикул: отказ без изменения товара. */
        "",
        /* Артикул из пробелов: отказ без изменения товара. */
        "   "
    };
    us_product_t product = {0};
    us_product_t before;
    size_t i;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 2));
    before = product;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        MT_ASSERT_INT_EQ(US_ERR_ARGUMENT,
                         us_product_init(&product, cases[i], "Other", 1, 1));
        MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
    }
}

/* Граничный сценарий: цена 0 и -1 при остальных корректных полях. Нулевая цена принимается, отрицательная возвращает US_ERR_ARGUMENT без изменения товара. */
/* Проверяет граничные значения цены при создании товара. */
static void test_product_init_price_boundary(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 0, 5));
    MT_ASSERT_INT_EQ(0, product.price_cents);
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, "B", "Other", -1, 1));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
}

/* Граничный сценарий STR-01, C-003/C-004: длины артикула и имени равны размеру буфера минус один и размеру буфера. Первые принимаются, вторые возвращают US_ERR_RANGE без изменения товара. */
/* Проверяет граничные длины строк при создании товара. */
static void test_product_init_string_boundaries(void) {
    char sku[US_SKU_MAX + 1];
    char name[US_NAME_MAX + 1];
    us_product_t product = {0};
    us_product_t before;
    memset(sku, 'A', sizeof(sku));
    memset(name, 'N', sizeof(name));
    sku[US_SKU_MAX - 1] = '\0';
    name[US_NAME_MAX - 1] = '\0';
    /* Обе строки имеют максимальную допустимую длину. */
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, sku, name, 100, 1));
    MT_ASSERT_STR_EQ(sku, product.sku);
    MT_ASSERT_STR_EQ(name, product.name);
    before = product;
    /* Длина артикула равна размеру буфера. */
    sku[US_SKU_MAX - 1] = 'A';
    sku[US_SKU_MAX] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_init(&product, sku, "Item", 100, 1));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
}

/* Граничный сценарий STR-01, C-004: длина имени равна US_NAME_MAX. Ожидается US_ERR_RANGE и неизменный товар. */
/* Проверяет отклонение слишком длинного названия товара. */
static void test_product_init_rejects_long_name(void) {
    char name[US_NAME_MAX + 1];
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 1));
    before = product;
    memset(name, 'N', sizeof(name));
    name[US_NAME_MAX - 1] = 'N';
    name[US_NAME_MAX] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_init(&product, "A", name, 100, 1));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
}

/* Обычный сценарий: сумма корзины 2*1000 + 1*500. Ожидается 2500. */
/* Проверяет расчёт суммы обычной корзины. */
static void test_regular_cart_subtotal(void) {
    us_product_t a;
    us_product_t b;
    us_cart_t cart;
    us_product_init(&a, "A", "A", 1000, 5);
    us_product_init(&b, "B", "B", 500, 5);
    us_cart_init(&cart);
    us_cart_add(&cart, &a, 2);
    us_cart_add(&cart, &b, 1);
    MT_ASSERT_INT_EQ(2500, us_cart_subtotal(&cart));
}

/* Обычный сценарий: сумма товаров 1000, налог 2000 базисных пунктов, скидок нет. Ожидается US_OK и итог 1699. */
/* Проверяет расчёт итоговой стоимости с налогом и доставкой. */
static void test_regular_total(void) {
    us_product_t product;
    us_cart_t cart;
    us_price_t price;
    us_product_init(&product, "A", "A", 1000, 5);
    us_cart_init(&cart);
    us_cart_add(&cart, &product, 1);
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 2000, &price));
    MT_ASSERT_INT_EQ(1699, price.total);
}

/* Таблица PRICE-01, C-021: суммы ниже, на уровне и выше 10000 центов без налога и VIP. Ожидается US_OK и скидки 0, 1000 и 1000 соответственно. */
/* Проверяет применение скидки SAVE10 ниже, на уровне и выше порога. */
static void test_save10_threshold(void) {
    static const struct { int64_t subtotal; int64_t discount; } cases[] = {
        /* Ниже порога: скидки нет. */
        {9999, 0},
        /* На пороге: скидка 1000. */
        {10000, 1000},
        /* Выше порога: скидка 1000. */
        {10001, 1000}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_cart_t cart = {0};
        us_price_t price = {0};
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", cases[i].subtotal, 1));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
        MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "SAVE10", 0, 0, &price));
        MT_ASSERT_TRUE(price.subtotal == cases[i].subtotal);
        MT_ASSERT_TRUE(price.discount == cases[i].discount);
    }
}

/* Таблица PRICE-02, C-022: суммы 0, 499, 500 и 501 с FIXED5, без налога и VIP. Ожидается US_OK, скидка не больше суммы товаров и итоги 499, 499, 499 и 500. */
/* Проверяет, что скидка FIXED5 не уменьшает стоимость товаров ниже нуля. */
static void test_fixed5_clamps_discounted_base(void) {
    static const struct { int64_t subtotal; int64_t discount; int64_t total; } cases[] = {
        /* Товар с нулевой ценой: скидка 0, итог 499. */
        {0, 0, 499},
        /* Ниже номинала купона: скидка 499, итог 499. */
        {499, 499, 499},
        /* Равно номиналу купона: скидка 500, итог 499. */
        {500, 500, 499},
        /* Выше номинала купона: скидка 500, итог 500. */
        {501, 500, 500}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_cart_t cart = {0};
        us_price_t price = {0};
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", cases[i].subtotal, 1));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
        MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "FIXED5", 0, 0, &price));
        MT_ASSERT_TRUE(price.subtotal == cases[i].subtotal);
        MT_ASSERT_TRUE(price.discount == cases[i].discount);
        MT_ASSERT_TRUE(price.total == cases[i].total);
    }
}

/* Интеграционный сценарий PRICE-03, C-023: сумма 20000, SAVE10, VIP, налог 0. Ожидается US_OK, скидка 2900, доставка 0 и итог 17100. */
/* Проверяет применение скидки VIP после купона. */
static void test_vip_applies_after_coupon(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_price_t price = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 20000, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "SAVE10", 1, 0, &price));
    MT_ASSERT_INT_EQ(20000, price.subtotal);
    MT_ASSERT_INT_EQ(2900, price.discount);
    MT_ASSERT_INT_EQ(0, price.tax);
    MT_ASSERT_INT_EQ(0, price.shipping);
    MT_ASSERT_INT_EQ(17100, price.total);
}

/* Интеграционный сценарий PRICE-04, C-024: сумма 20000, SAVE10, налог 2000 базисных пунктов. Ожидается US_OK, скидка 2000, налог 3600, доставка 0 и итог 21600. */
/* Проверяет начисление налога после применения скидок. */
static void test_tax_applies_after_discounts(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_price_t price = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 20000, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "SAVE10", 0, 2000, &price));
    MT_ASSERT_INT_EQ(20000, price.subtotal);
    MT_ASSERT_INT_EQ(2000, price.discount);
    MT_ASSERT_INT_EQ(3600, price.tax);
    MT_ASSERT_INT_EQ(0, price.shipping);
    MT_ASSERT_INT_EQ(21600, price.total);
}

/* Таблица PRICE-04, C-025/C-026: сумма 1000 и ставки -1, 0, 10000 и 10001 базисных пунктов. Недопустимые ставки возвращают US_ERR_ARGUMENT без изменения результата; граничные принимаются с точными налогом и итогом. */
/* Проверяет граничные значения налоговой ставки в базисных пунктах. */
static void test_tax_basis_points_boundaries(void) {
    static const struct { int rate; int status; int tax; int total; } cases[] = {
        /* Ниже диапазона: отказ без изменения результата. */
        {-1, US_ERR_ARGUMENT, 0, 0},
        /* Нижняя граница: налог отсутствует, итог включает доставку. */
        {0, US_OK, 0, 1499},
        /* Верхняя граница: налог 100%, итог включает доставку. */
        {10000, US_OK, 1000, 2499},
        /* Выше диапазона: отказ без изменения результата. */
        {10001, US_ERR_ARGUMENT, 0, 0}
    };
    us_product_t product = {0};
    us_cart_t cart = {0};
    size_t i;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 1000, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_price_t price = {1, 2, 3, 4, 5};
        us_price_t before = price;
        MT_ASSERT_INT_EQ(cases[i].status,
                         us_calculate_total(&cart, NULL, 0, cases[i].rate, &price));
        if (cases[i].status != US_OK) {
            MT_ASSERT_TRUE(memcmp(&price, &before, sizeof(price)) == 0);
        } else {
            MT_ASSERT_INT_EQ(cases[i].tax, price.tax);
            MT_ASSERT_INT_EQ(cases[i].total, price.total);
        }
    }
}

/* Таблица PRICE-06, C-028: суммы 4, 5 и 6 центов, налог 1000 базисных пунктов, скидок нет. Ожидается US_OK, налог 0, 1 и 1 и итоги 503, 505 и 506. */
/* Проверяет округление налога до ближайшего целого при половинном значении. */
static void test_tax_rounds_half_up(void) {
    static const struct { int subtotal; int tax; int total; } cases[] = {
        /* 0,4 цента округляется вниз. */
        {4, 0, 503},
        /* 0,5 цента округляется вверх. */
        {5, 1, 505},
        /* 0,6 цента округляется вверх. */
        {6, 1, 506}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_cart_t cart = {0};
        us_price_t price = {0};
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", cases[i].subtotal, 1));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
        MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 1000, &price));
        MT_ASSERT_INT_EQ(cases[i].tax, price.tax);
        MT_ASSERT_INT_EQ(cases[i].total, price.total);
    }
}

/* Граничный сценарий NUM-01: сумма INT64_MAX без купона, налог 0 и затем 10000 базисных пунктов. Нулевой налог даёт итог INT64_MAX; налог 100% возвращает US_ERR_RANGE без изменения результата и корзины. */
/* Проверяет обнаружение переполнения при сложении итоговой стоимости. */
static void test_total_rejects_addition_overflow(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_cart_t cart_before;
    us_price_t price = {0};
    us_price_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "MAX", "Item", INT64_MAX, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    cart_before = cart;
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_TRUE(price.total == INT64_MAX);
    before = price;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_calculate_total(&cart, NULL, 0, 10000, &price));
    MT_ASSERT_TRUE(memcmp(&price, &before, sizeof(price)) == 0);
    MT_ASSERT_TRUE(memcmp(&cart, &cart_before, sizeof(cart)) == 0);
}

/* Таблица PRICE-05, C-027: суммы 5499, 5500 и 5501 с FIXED5, без VIP и налога. Ожидается US_OK, доставка 499, 0 и 0 и итоги 5498, 5000 и 5001. */
/* Проверяет стоимость доставки на границе пороговой суммы. */
static void test_shipping_threshold(void) {
    static const struct { int subtotal; int shipping; int total; } cases[] = {
        /* Сумма после скидки 4999: платная доставка. */
        {5499, 499, 5498},
        /* Сумма после скидки 5000: бесплатная доставка. */
        {5500, 0, 5000},
        /* Сумма после скидки 5001: бесплатная доставка. */
        {5501, 0, 5001}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_cart_t cart = {0};
        us_price_t price = {0};
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", cases[i].subtotal, 1));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
        MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "FIXED5", 0, 0, &price));
        MT_ASSERT_INT_EQ(500, price.discount);
        MT_ASSERT_INT_EQ(cases[i].shipping, price.shipping);
        MT_ASSERT_INT_EQ(cases[i].total, price.total);
    }
}

/* Таблица ORDER-01, C-044/C-045: оплата в каждом из четырёх состояний. NEW переходит в PAID с US_OK; остальные возвращают US_ERR_STATE без изменения заказа и остатков. */
/* Проверяет допустимые и недопустимые переходы состояния при оплате заказа. */
static void test_order_pay_transitions(void) {
    static const struct { us_order_status_t initial; int status; us_order_status_t final; } cases[] = {
        /* NEW -> PAID разрешён. */
        {US_ORDER_NEW, US_OK, US_ORDER_PAID},
        /* PAID -> PAID запрещён. */
        {US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID},
        /* SHIPPED -> PAID запрещён. */
        {US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED},
        /* CANCELLED -> PAID запрещён. */
        {US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_order_t order = {0};
        us_order_t before;
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
        order.cart.lines[0].product = &product;
        order.cart.lines[0].quantity = 1;
        order.cart.count = 1;
        order.status = cases[i].initial;
        before = order;
        MT_ASSERT_INT_EQ(cases[i].status, us_order_pay(&order));
        MT_ASSERT_INT_EQ(cases[i].final, order.status);
        MT_ASSERT_INT_EQ(5, product.stock);
        if (cases[i].status != US_OK) {
            MT_ASSERT_TRUE(memcmp(&order, &before, sizeof(order)) == 0);
        }
    }
}

/* Таблица ORDER-01, C-044/C-045: отправка в каждом из четырёх состояний. PAID переходит в SHIPPED с US_OK; остальные возвращают US_ERR_STATE без изменения заказа и товара. */
/* Проверяет допустимые и недопустимые переходы состояния при отправке заказа. */
static void test_order_ship_transitions(void) {
    static const struct { us_order_status_t initial; int status; us_order_status_t final; } cases[] = {
        /* NEW -> SHIPPED запрещён. */
        {US_ORDER_NEW, US_ERR_STATE, US_ORDER_NEW},
        /* PAID -> SHIPPED разрешён. */
        {US_ORDER_PAID, US_OK, US_ORDER_SHIPPED},
        /* SHIPPED -> SHIPPED запрещён. */
        {US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED},
        /* CANCELLED -> SHIPPED запрещён. */
        {US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_order_t order = {0};
        us_order_t before;
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
        order.cart.lines[0].product = &product;
        order.cart.lines[0].quantity = 1;
        order.cart.count = 1;
        order.status = cases[i].initial;
        before = order;
        MT_ASSERT_INT_EQ(cases[i].status, us_order_ship(&order));
        MT_ASSERT_INT_EQ(cases[i].final, order.status);
        MT_ASSERT_INT_EQ(5, product.stock);
        if (cases[i].status != US_OK) {
            MT_ASSERT_TRUE(memcmp(&order, &before, sizeof(order)) == 0);
        }
    }
}

/* Таблица ORDER-01, C-044/C-045: отмена в каждом из четырёх состояний с одним зарезервированным товаром. NEW переходит в CANCELLED с US_OK и возвратом товара; остальные возвращают US_ERR_STATE без изменений. */
/* Проверяет допустимые и недопустимые переходы состояния при отмене заказа. */
static void test_order_cancel_transitions(void) {
    static const struct { us_order_status_t initial; int status; us_order_status_t final; int stock; } cases[] = {
        /* NEW -> CANCELLED возвращает остаток. */
        {US_ORDER_NEW, US_OK, US_ORDER_CANCELLED, 6},
        /* PAID -> CANCELLED запрещён. */
        {US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID, 5},
        /* SHIPPED -> CANCELLED запрещён. */
        {US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED, 5},
        /* CANCELLED -> CANCELLED запрещён. */
        {US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED, 5}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_order_t order = {0};
        us_order_t before;
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
        order.cart.lines[0].product = &product;
        order.cart.lines[0].quantity = 1;
        order.cart.count = 1;
        order.status = cases[i].initial;
        before = order;
        MT_ASSERT_INT_EQ(cases[i].status, us_order_cancel(&order));
        MT_ASSERT_INT_EQ(cases[i].final, order.status);
        MT_ASSERT_INT_EQ(cases[i].stock, product.stock);
        if (cases[i].status != US_OK) {
            MT_ASSERT_TRUE(memcmp(&order, &before, sizeof(order)) == 0);
        }
    }
}

/* Интеграционный сценарий ORDER-02, C-046: две позиции, первой хватает остатка, у второй остаток 0 при количестве 1. Ожидается US_ERR_STOCK и откат изменений товаров, корзины и заказа. */
/* Проверяет откат частичного резервирования товаров при ошибке оформления. */
static void test_order_rolls_back_partial_reservation(void) {
    us_product_t first = {0};
    us_product_t second = {0};
    us_product_t first_before;
    us_product_t second_before;
    us_cart_t cart = {0};
    us_cart_t cart_before;
    us_order_t order = {0};
    us_order_t order_before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&first, "A", "Item A", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&second, "B", "Item B", 100, 0));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &first, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &second, 1));
    order.id = 42;
    order.status = US_ORDER_SHIPPED;
    first_before = first;
    second_before = second;
    cart_before = cart;
    order_before = order;
    MT_ASSERT_INT_EQ(US_ERR_STOCK, us_order_create(&order, 1, "user", &cart, NULL, 0, 0));
    MT_ASSERT_TRUE(memcmp(&first, &first_before, sizeof(first)) == 0);
    MT_ASSERT_TRUE(memcmp(&second, &second_before, sizeof(second)) == 0);
    MT_ASSERT_TRUE(memcmp(&cart, &cart_before, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(memcmp(&order, &order_before, sizeof(order)) == 0);
}

/* Интеграционный сценарий: заказ резервирует две единицы A, корзина очищается и используется для B, заказ отменяется дважды. Заказ сохраняет A, корзина содержит B; первая отмена возвращает остаток A, вторая отклоняется. */
/* Проверяет сохранность снимка заказа при повторном использовании корзины и отмене. */
static void test_order_snapshot_survives_cart_reuse_and_cancel(void) {
    us_product_t first = {0}, second = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&first, "A", "First", 1000, 5));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&second, "B", "Second", 500, 7));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &first, 2));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 42, "alice", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(3, first.stock);
    MT_ASSERT_INT_EQ(0, cart.count);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &second, 1));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &second);
    MT_ASSERT_INT_EQ(1, cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(1, order.cart.count);
    MT_ASSERT_TRUE(order.cart.lines[0].product == &first);
    MT_ASSERT_INT_EQ(2, order.cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(US_OK, us_order_cancel(&order));
    MT_ASSERT_INT_EQ(5, first.stock);
    MT_ASSERT_INT_EQ(7, second.stock);
    MT_ASSERT_INT_EQ(US_ERR_STATE, us_order_cancel(&order));
    MT_ASSERT_INT_EQ(5, first.stock);
    MT_ASSERT_INT_EQ(US_ORDER_CANCELLED, order.status);
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &second);
}

/* Интеграционный сценарий ORDER-02, C-048: корректная корзина и остаток, налог -1. Ожидается US_ERR_ARGUMENT без изменения товара, корзины и заказа. */
/* Проверяет откат резервирования при ошибке расчёта стоимости заказа. */
static void test_order_rolls_back_pricing_failure(void) {
    us_product_t product = {0};
    us_product_t product_before;
    us_cart_t cart = {0};
    us_cart_t cart_before;
    us_order_t order = {0};
    us_order_t order_before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    order.id = 42;
    order.status = US_ORDER_SHIPPED;
    product_before = product;
    cart_before = cart;
    order_before = order;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_create(&order, 1, "user", &cart, NULL, 0, -1));
    MT_ASSERT_TRUE(memcmp(&product, &product_before, sizeof(product)) == 0);
    MT_ASSERT_TRUE(memcmp(&cart, &cart_before, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(memcmp(&order, &order_before, sizeof(order)) == 0);
}

/* Граничный сценарий STR-01: имя длиной US_USER_MAX и корректная корзина. Ожидается US_ERR_RANGE без изменения товара, корзины и заказа. */
/* Проверяет отклонение слишком длинного имени пользователя в заказе. */
static void test_order_rejects_long_username(void) {
    char username[US_USER_MAX + 1];
    us_product_t product = {0};
    us_product_t product_before;
    us_cart_t cart = {0};
    us_cart_t cart_before;
    us_order_t order = {0};
    us_order_t order_before;
    memset(username, 'U', US_USER_MAX);
    username[US_USER_MAX] = '\0';
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    order.id = 42;
    order.status = US_ORDER_SHIPPED;
    product_before = product;
    cart_before = cart;
    order_before = order;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_order_create(&order, 1, username, &cart, NULL, 0, 0));
    MT_ASSERT_TRUE(memcmp(&product, &product_before, sizeof(product)) == 0);
    MT_ASSERT_TRUE(memcmp(&cart, &cart_before, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(memcmp(&order, &order_before, sizeof(order)) == 0);
}

/* Таблица STR-01, C-053: добавление 32 товаров, обновление существующего и добавление 33-го. Заполнение и обновление успешны; новая запись возвращает US_ERR_RANGE без изменения хранилища и защитных областей. */
/* Проверяет ограничение количества записей в хранилище. */
static void test_repository_enforces_capacity(void) {
    struct guarded_repository {
        unsigned long before;
        us_repository_t repo;
        unsigned long after;
    } guarded = {0};
    us_product_t product = {0};
    us_repository_t snapshot;
    char sku[US_SKU_MAX];
    size_t i;
    guarded.before = 123456UL;
    guarded.after = 654321UL;
    for (i = 0; i < US_PRODUCTS_MAX; ++i) {
        (void)snprintf(sku, sizeof(sku), "P%zu", i);
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, sku, "Item", 100, 5));
        MT_ASSERT_INT_EQ(US_OK, us_repository_put(&guarded.repo, &product));
        MT_ASSERT_INT_EQ(i + 1, guarded.repo.count);
    }
    MT_ASSERT_INT_EQ(US_PRODUCTS_MAX, guarded.repo.count);
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "P0", "Updated", 200, 4));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&guarded.repo, &product));
    MT_ASSERT_STR_EQ("Updated", guarded.repo.products[0].name);
    snapshot = guarded.repo;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "EXTRA", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_repository_put(&guarded.repo, &product));
    MT_ASSERT_TRUE(memcmp(&guarded.repo, &snapshot, sizeof(snapshot)) == 0);
    MT_ASSERT_INT_EQ(123456UL, guarded.before);
    MT_ASSERT_INT_EQ(654321UL, guarded.after);
}

/* Граничный сценарий: два подходящих товара и один слот результата. Ожидается одна запись без изменения соседней защитной области. */
/* Проверяет соблюдение ёмкости выходного массива при поиске в хранилище. */
static void test_repository_search_respects_capacity(void) {
    us_repository_t repo = {0};
    us_product_t product = {0};
    struct { us_product_t result; unsigned long canary; } output = {0};
    output.canary = 123456UL;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 1));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &product));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "B", "Item", 200, 1));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &product));
    MT_ASSERT_INT_EQ(1, us_repository_search(&repo, "Item", &output.result, 1));
    MT_ASSERT_STR_EQ("A", output.result.sku);
    MT_ASSERT_INT_EQ(123456UL, output.canary);
}

/* Таблица STOCK-01, C-007/C-008/C-009: различные остатки и запрашиваемые количества. Проверяются точный код и остаток; при отказе товар не меняется. */
/* Проверяет граничные случаи резервирования товара. */
static void test_product_reserve_boundaries(void) {
    static const struct {
        int stock;
        int quantity;
        int expected_status;
        int expected_stock;
    } cases[] = {
        /* Обычный случай: остаток 5, количество 2; US_OK, остаток 3. */
        {5, 2, US_OK, 3},
        /* Граница: остаток 5, количество 5; US_OK, остаток 0. */
        {5, 5, US_OK, 0},
        /* Граница: остаток 0, количество 0; US_OK, остаток 0. */
        {0, 0, US_OK, 0},
        /* Граница: остаток 5, количество 6; US_ERR_STOCK, без изменений. */
        {5, 6, US_ERR_STOCK, 5},
        /* Некорректное значение: остаток 5, количество -1; US_ERR_ARGUMENT, без изменений. */
        {5, -1, US_ERR_ARGUMENT, 5}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_product_t before;
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100,
                                               cases[i].stock));
        before = product;
        MT_ASSERT_INT_EQ(cases[i].expected_status,
                         us_product_reserve(&product, cases[i].quantity));
        MT_ASSERT_INT_EQ(cases[i].expected_stock, product.stock);
        if (cases[i].expected_status != US_OK) {
            MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
        }
    }
}

/* Негативный сценарий STOCK-01, C-010: остаток 5, возвращаемое количество -1. Ожидается US_ERR_ARGUMENT без изменения товара. */
/* Проверяет отклонение отрицательного количества при возврате товара на склад. */
static void test_product_release_rejects_negative_quantity(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_release(&product, -1));
    MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
}

/* Граничный сценарий STOCK-01, C-011: остаток INT_MAX, возвращается одна единица. Ожидается US_ERR_RANGE без изменения товара и переполнения. */
/* Проверяет предотвращение переполнения остатка при возврате товара на склад. */
static void test_product_release_rejects_stock_overflow(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, INT_MAX));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_release(&product, 1));
    MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
}

/* Обычный сценарий CART-01, C-013: товар A добавляется в количестве 2 и 3. Ожидаются два US_OK и одна позиция с количеством 5. */
/* Проверяет суммирование количества товара с уже имеющимся артикулом в корзине. */
static void test_cart_accumulates_existing_sku(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 10));
    us_cart_init(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 3));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(5, cart.lines[0].quantity);
}

/* Граничный сценарий CART-01: к количеству INT_MAX добавляется 1. Ожидается US_ERR_RANGE без изменения корзины и товара. */
/* Проверяет отклонение переполнения количества товара в корзине. */
static void test_cart_rejects_quantity_overflow(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_cart_t before;
    us_product_t product_before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 10));
    us_cart_init(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, INT_MAX));
    before = cart;
    product_before = product;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_add(&cart, &product, 1));
    MT_ASSERT_TRUE(memcmp(&before, &cart, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(memcmp(&product_before, &product, sizeof(product)) == 0);
}

/* Граничный сценарий CART-01, C-014/C-015/C-016: 16 различных товаров, затем существующий и новый артикул. Последний слот и существующий артикул принимаются; новый возвращает US_ERR_RANGE без изменения корзины и защитных областей. */
/* Проверяет заполнение корзины и добавление товара с уже имеющимся артикулом. */
static void test_cart_capacity_and_existing_item(void) {
    struct guarded_cart {
        unsigned long before;
        us_cart_t cart;
        unsigned long after;
    } guarded = {0};
    us_product_t products[US_CART_MAX + 1] = {0};
    us_cart_t snapshot;
    char sku[US_SKU_MAX];
    size_t i;
    guarded.before = 123456UL;
    guarded.after = 654321UL;
    us_cart_init(&guarded.cart);
    for (i = 0; i < US_CART_MAX + 1; ++i) {
        (void)snprintf(sku, sizeof(sku), "P%zu", i);
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&products[i], sku, "Item", 100, 5));
    }
    for (i = 0; i < US_CART_MAX; ++i) {
        /* Перед последним добавлением занято ровно 15 мест (C-014). */
        if (i == US_CART_MAX - 1) MT_ASSERT_INT_EQ(US_CART_MAX - 1, guarded.cart.count);
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&guarded.cart, &products[i], 1));
    }
    MT_ASSERT_INT_EQ(US_CART_MAX, guarded.cart.count);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&guarded.cart, &products[0], 1));
    MT_ASSERT_INT_EQ(2, guarded.cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(US_CART_MAX, guarded.cart.count);
    snapshot = guarded.cart;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_add(&guarded.cart, &products[US_CART_MAX], 1));
    MT_ASSERT_TRUE(memcmp(&snapshot, &guarded.cart, sizeof(snapshot)) == 0);
    MT_ASSERT_INT_EQ(123456UL, guarded.before);
    MT_ASSERT_INT_EQ(654321UL, guarded.after);
}

/* Граничный сценарий: из полной корзины удаляется последняя позиция. Ожидается US_OK, уменьшение количества позиций, сохранение остальных и отсутствие чтения за границами массива. */
/* Проверяет удаление последней позиции из полной корзины. */
static void test_cart_remove_last_from_full_cart(void) {
    us_cart_t cart = {0};
    us_product_t products[US_CART_MAX] = {0};
    char sku[US_SKU_MAX];
    size_t i;
    for (i = 0; i < US_CART_MAX; ++i) {
        (void)snprintf(sku, sizeof(sku), "P%zu", i);
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&products[i], sku, "Item", 100, 5));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &products[i], 1));
    }
    MT_ASSERT_INT_EQ(US_OK, us_cart_remove(&cart, products[US_CART_MAX - 1].sku));
    MT_ASSERT_INT_EQ(US_CART_MAX - 1, cart.count);
    for (i = 0; i < cart.count; ++i) {
        MT_ASSERT_TRUE(cart.lines[i].product == &products[i]);
        MT_ASSERT_INT_EQ(1, cart.lines[i].quantity);
    }
}

/* Интеграционный граничный сценарий C-018: из полной корзины удаляется первая позиция. Ожидается US_OK, 15 позиций и сохранение их порядка. */
/* Проверяет удаление первой позиции из полной корзины. */
static void test_cart_remove_first_from_full_cart(void) {
    us_cart_t cart = {0};
    us_product_t products[US_CART_MAX] = {0};
    char sku[US_SKU_MAX];
    size_t i;
    for (i = 0; i < US_CART_MAX; ++i) {
        MT_ASSERT_TRUE(snprintf(sku, sizeof(sku), "P%zu", i) < (int)sizeof(sku));
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&products[i], sku, "Item", 100, 5));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &products[i], 1));
    }
    MT_ASSERT_INT_EQ(US_OK, us_cart_remove(&cart, "P0"));
    MT_ASSERT_INT_EQ(US_CART_MAX - 1, cart.count);
    for (i = 0; i < cart.count; ++i) {
        MT_ASSERT_TRUE(cart.lines[i].product == &products[i + 1]);
        MT_ASSERT_INT_EQ(1, cart.lines[i].quantity);
    }
}

/* Граничный сценарий: две единицы по 1500000000 центов. Ожидается сумма 3000000000 без изменения корзины и товара. */
/* Проверяет расчёт суммы корзины, превышающей INT_MAX. */
static void test_cart_subtotal_above_int_max(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_cart_t before;
    us_product_t product_before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "LARGE", "Item", INT64_C(1500000000), 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    before = cart;
    product_before = product;
    MT_ASSERT_TRUE(us_cart_subtotal(&cart) == INT64_C(3000000000));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(memcmp(&product, &product_before, sizeof(product)) == 0);
}

/* Граничный сценарий: цена INT64_MAX и количество 2. Ожидается US_ERR_RANGE без изменения корзины и выходной цены. */
/* Проверяет обнаружение переполнения при умножении цены на количество. */
static void test_cart_subtotal_rejects_multiplication_overflow(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_price_t price = {1, 2, 3, 4, 5};
    us_price_t before = price;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "MAX", "Item", INT64_MAX, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_subtotal(&cart));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_TRUE(memcmp(&price, &before, sizeof(price)) == 0);
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
}

/* Граничный сценарий: цена INT64_MAX и ещё один цент. Ожидается US_ERR_RANGE без изменения обеих позиций корзины. */
/* Проверяет обнаружение переполнения при сложении стоимости позиций корзины. */
static void test_cart_subtotal_rejects_addition_overflow(void) {
    us_product_t a = {0};
    us_product_t b = {0};
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&a, "MAX", "Item", INT64_MAX, 1));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&b, "ONE", "Item", 1, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &a, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &b, 1));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_subtotal(&cart));
    MT_ASSERT_INT_EQ(2, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &a && cart.lines[1].product == &b);
}

int main(void) {
#ifdef UNISHOP_WRAP_CRYPTO
    MT_RUN_UNIT(test_auth_reset_random_failures_and_retries);
    MT_RUN_UNIT(test_auth_crypto_creation_failure_preserves_state);
    MT_RUN_UNIT(test_auth_crypto_verification_failure_preserves_state);
#endif
    MT_RUN(test_integration_import_then_export_formula);
    MT_RUN(test_integration_import_then_export_quoted_name);
    MT_RUN_UNIT(test_auth_unit_exact_name_and_password_conditions);
    MT_RUN_UNIT(test_auth_unit_token_tiny_output_sizes);
    MT_RUN_UNIT(test_cart_unit_add_two_to_empty);
    MT_RUN(test_integration_checkout_complete);
    MT_RUN(test_integration_auth_lockout_and_recovery);
    MT_RUN_UNIT(test_repository_unit_missing_file_preserves_data);
    MT_RUN_UNIT(test_product_unit_rejects_negative_initial_stock);
    MT_RUN_UNIT(test_cart_unit_repeated_remove_from_empty);
    MT_RUN_UNIT(test_cart_unit_subtotal_six_billion);
    MT_RUN_UNIT(test_auth_unit_rejects_missing_arguments);
    MT_RUN_UNIT(test_public_api_remaining_null_arguments);
    MT_RUN_UNIT(test_store_initializers_reset_counts);
    MT_RUN_UNIT(test_cart_unit_rejects_subtotal_addition_overflow);
    MT_RUN_UNIT(test_repository_unit_rejects_invalid_count);
    MT_RUN_UNIT(test_auth_unit_rejects_malformed_password_hash);
    MT_RUN_UNIT(test_repository_unit_empty_storage_round_trip);
    MT_RUN_UNIT(test_repository_unit_rejects_bad_empty_storage);
    MT_RUN_UNIT(test_auth_lockout_rejects_time_overflow);
    MT_RUN_UNIT(test_cart_unit_add_and_missing_remove);
    MT_RUN_UNIT(test_order_unit_empty_state_transitions);
    MT_RUN_UNIT(test_export_unit_rejects_invalid_filenames);
    MT_RUN_UNIT(test_repository_unit_put_update_and_capacity);
    MT_RUN_UNIT(test_repository_unit_search_capacity);
    MT_RUN_UNIT(test_cart_unit_rejects_invalid_additions);
    MT_RUN_UNIT(test_cart_unit_rejects_overflow_and_full_capacity);
    MT_RUN_UNIT(test_cart_unit_remove_and_clear);
    MT_RUN_UNIT(test_cart_unit_subtotal_boundaries);
    MT_RUN_UNIT(test_auth_password_kdf_known_answer);
    MT_RUN_UNIT(test_auth_password_hash_uses_independent_salts);
    MT_RUN(test_repository_save_preserves_file_on_write_failure);
    MT_RUN(test_repository_storage_rejects_corruption);
    MT_RUN(test_repository_storage_round_trip);
    MT_RUN(test_repository_load_rejects_bad_magic);
    MT_RUN(test_repository_load_rejects_truncated_file);
    MT_RUN_UNIT(test_auth_reset_rejects_expiry_overflow);
    MT_RUN_UNIT(test_auth_reset_token_does_not_repeat_with_rand_seed);
    MT_RUN_UNIT(test_auth_username_case_normalization);
    MT_RUN_UNIT(test_auth_register_rejects_full_store);
    MT_RUN_UNIT(test_auth_register_rejects_oversized_username);
    MT_RUN_UNIT(test_auth_register_accepts_maximum_fields);
    MT_RUN_UNIT(test_auth_register_rejects_oversized_email);
    MT_RUN_UNIT(test_auth_issue_reset_rejects_small_output);
    MT_RUN_UNIT(test_auth_reset_token_expiration_boundary);
    MT_RUN_UNIT(test_auth_reset_token_is_single_use);
    MT_RUN(test_auth_failure_does_not_log_password);
    MT_RUN_UNIT(test_auth_success_resets_failed_attempts);
    MT_RUN_UNIT(test_auth_locks_on_fifth_failure_for_ten_minutes);
    MT_RUN_UNIT(test_auth_reset_rejects_invalid_passwords);
    MT_RUN_UNIT(test_auth_registration_requires_letters_and_digits);
    MT_RUN_UNIT(test_auth_registration_password_length_boundary);
    MT_RUN(test_order_rejects_username_beyond_buffer);
    MT_RUN(test_export_rejects_path_exactly_buffer_size);
    MT_RUN(test_cart_accepts_zero_quantity);
    MT_RUN(test_cart_accumulation_allows_exact_int_max);
    MT_RUN(test_cart_remove_missing_is_idempotent);
    MT_RUN(test_cart_remove_first_preserves_remaining_lines);
    MT_RUN_UNIT(test_product_normalizes_alphabet_endpoints);
    MT_RUN_UNIT(test_product_release_allows_exact_int_max);
    MT_RUN(test_export_escapes_formula_prefixes);
    MT_RUN(test_export_quotes_special_csv_fields);
    MT_RUN(test_export_rejects_parent_directory_filename);
    MT_RUN(test_export_rejects_oversized_path);
    MT_RUN(test_backup_rejects_source_path_alias);
    MT_RUN(test_backup_copies_binary_file_with_spaces);
    MT_RUN(test_parser_rejects_oversized_input);
    MT_RUN(test_parser_accepts_largest_fitting_record);
    MT_RUN_UNIT(test_product_regular_initialization);
    MT_RUN_UNIT(test_product_normalizes_sku);
    MT_RUN_UNIT(test_product_rejects_empty_sku);
    MT_RUN_UNIT(test_product_init_price_boundary);
    MT_RUN_UNIT(test_product_init_string_boundaries);
    MT_RUN_UNIT(test_product_oversized_strings_preserve_guards);
    MT_RUN_UNIT(test_product_init_rejects_long_name);
    MT_RUN(test_regular_cart_subtotal);
    MT_RUN(test_regular_total);
    MT_RUN(test_save10_threshold);
    MT_RUN(test_fixed5_clamps_discounted_base);
    MT_RUN(test_vip_applies_after_coupon);
    MT_RUN(test_tax_applies_after_discounts);
    MT_RUN(test_tax_basis_points_boundaries);
    MT_RUN(test_tax_rounds_half_up);
    MT_RUN(test_total_rejects_addition_overflow);
    MT_RUN(test_shipping_threshold);
    MT_RUN(test_order_pay_transitions);
    MT_RUN(test_order_ship_transitions);
    MT_RUN(test_order_cancel_transitions);
    MT_RUN(test_order_rolls_back_partial_reservation);
    MT_RUN(test_order_snapshot_survives_cart_reuse_and_cancel);
    MT_RUN(test_order_rolls_back_pricing_failure);
    MT_RUN(test_order_rejects_long_username);
    MT_RUN(test_repository_enforces_capacity);
    MT_RUN(test_repository_search_respects_capacity);
    MT_RUN_UNIT(test_product_reserve_boundaries);
    MT_RUN_UNIT(test_product_release_rejects_negative_quantity);
    MT_RUN_UNIT(test_product_release_rejects_stock_overflow);
    MT_RUN(test_cart_accumulates_existing_sku);
    MT_RUN(test_cart_rejects_quantity_overflow);
    MT_RUN(test_cart_capacity_and_existing_item);
    MT_RUN(test_cart_remove_last_from_full_cart);
    MT_RUN(test_cart_remove_first_from_full_cart);
    MT_RUN(test_cart_subtotal_above_int_max);
    MT_RUN(test_cart_subtotal_rejects_multiplication_overflow);
    MT_RUN(test_cart_subtotal_rejects_addition_overflow);
    return MT_RESULT();
}
