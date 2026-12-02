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

/* Requirement: reset token generation handles interrupted and failed entropy reads.
 * Category: module/failure injection, table. Input: registered user, dummy
 * token buffer, then EIO, zero bytes, partial data followed by EIO, or EINTR
 * followed by several partial reads. Expected: errors preserve store and buffer;
 * the interrupted case retries and produces the complete token and expiry. */
static void test_auth_reset_random_failures_and_retries(void) {
    static const struct { int mode; int expected; int calls; } cases[] = {
        /* Immediate read error. */ {1, US_ERR_IO, 1},
        /* No random bytes returned. */ {2, US_ERR_IO, 1},
        /* Partial data then read error. */ {3, US_ERR_IO, 2},
        /* EINTR then four short reads to fill the 15-byte token input. */ {4, US_OK, 5}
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

/* Requirement: crypto failures must not partially register or reset an account.
 * Category: module/failure injection, table. Inputs: valid registration and
 * reset, with RAND_bytes or PBKDF2 forced to fail on each operation.
 * Expected: US_ERR_IO and unchanged authentication store for each case. */
static void test_auth_crypto_creation_failure_preserves_state(void) {
    static const struct { int reset; int fail_salt; } cases[] = {
        /* Registration: salt generation fails. */ {0, 1},
        /* Registration: password derivation fails. */ {0, 0},
        /* Password reset: salt generation fails. */ {1, 1},
        /* Password reset: password derivation fails. */ {1, 0}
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

/* Requirement: password verification failures are not failed login attempts.
 * Category: module/failure injection. Input: registered user with two failed
 * attempts and valid password; PBKDF2 is forced to fail during verification.
 * Expected: US_ERR_IO and unchanged authentication store and counter. */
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

/* Requirement: imported records can be exported with formula protection (C-068).
 * Category: integration/security. Input: valid parser record with name =1+1.
 * Expected: parsed product and repository insertion succeed; CSV contains
 * the exact apostrophe-escaped field, and the temporary file is removed. */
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

/* Requirement: imported product fields are escaped correctly in CSV (C-068).
 * Category: integration/normal. Input: parsed record with a quote in its name.
 * Expected: parsing and repository insertion succeed; CSV doubles the quote,
 * encloses the name in quotes and preserves the other logical field values. */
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

/* Requirement: normalize usernames and enforce password policy (C-029–C-032).
 * Category: module/security and boundary. Input: Student/Abcd1234, duplicate
 * student/Student, then the three explicitly invalid passwords. Expected:
 * lowercase name, duplicate rejection and unchanged user count for failures. */
static void test_auth_unit_exact_name_and_password_conditions(void) {
    static const char *invalid[] = {
        /* Seven characters. */ "Abcd123",
        /* Letters without digits. */ "abcdefghi",
        /* Digits without letters. */ "123456789"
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

/* Requirement: token generation rejects undersized output (C-038).
 * Category: module/boundary, table. Input: sizes 0, 1 and 4 with guard bytes.
 * Expected: US_ERR_RANGE with unchanged user, output and guards for each. */
static void test_auth_unit_token_tiny_output_sizes(void) {
    static const size_t sizes[] = {
        /* No available bytes. */ 0,
        /* Space for only the terminator. */ 1,
        /* More space but still insufficient. */ 4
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

/* Requirement: an empty cart accepts a new SKU and quantity (C-012).
 * Category: module/normal. Input: empty cart, SKU A, quantity 2.
 * Expected: US_OK and exactly one line pointing to A with quantity 2. */
static void test_cart_unit_add_two_to_empty(void) {
    us_product_t product = {.sku = "A", .name = "Item", .price_cents = 100, .stock = 5};
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
}

/* Requirement: checkout reserves goods, calculates price and permits shipping (C-064).
 * Category: integration/normal and state. Input: product 1000 cents, stock 5,
 * quantity 2, tax 2000 bps. Expected: stock 3; subtotal 2000, tax 400,
 * shipping 499, total 2899; NEW -> PAID -> SHIPPED succeeds. */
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

/* Requirement: account lockout and one-time recovery are consistent (C-067).
 * Category: integration/security and state. Input: five incorrect logins at
 * 100, correct login at 699 and 700, then reset token used twice.
 * Expected: locked at 699, success at 700, first reset succeeds and second
 * fails; new password authenticates. All credentials are dummy values. */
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

/* Requirement: failed loading must preserve existing repository data (C-052).
 * Category: module/failure. Input: missing file and one initialized record.
 * Expected: US_ERR_IO and unchanged count, SKU, name, price and stock. */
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

/* Requirement: stock must be nonnegative (C-006).
 * Category: module/boundary. Input: price 0, stock -1 and an initialized
 * destination. Expected: US_ERR_ARGUMENT and unchanged product fields. */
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

/* Requirement: removing a missing SKU is idempotent (C-017).
 * Category: module/negative. Input: empty cart and two removals of SKU A.
 * Expected: both calls return the same result and cart remains empty. */
static void test_cart_unit_repeated_remove_from_empty(void) {
    us_cart_t cart = {0};
    int first = us_cart_remove(&cart, "A");
    int second = us_cart_remove(&cart, "A");
    MT_ASSERT_INT_EQ(first, second);
    MT_ASSERT_INT_EQ(0, cart.count);
}

/* Requirement: cart subtotal uses int64_t (C-019).
 * Category: module/boundary. Input: one line priced 3000000000, quantity 2.
 * Expected: 6000000000, and product and cart line retain their fields. */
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

/* Requirement: auth API rejects missing mandatory arguments and users.
 * Category: module/negative. Input: NULL for each required argument and an
 * absent username. Expected: documented error and unchanged authentication data. */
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

/* Requirement: public functions handle missing mandatory pointers safely (C-063).
 * Category: negative. Inputs: NULL product, SKU, name, repository or order.
 * Expected: product operations reject arguments without changing the product;
 * lookup returns NULL, void initializers return safely, and order actions fail. */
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

/* Requirement: initialization creates empty authentication and repository stores.
 * Category: module/state transition. Input: stores with nonzero counts.
 * Expected: both counts become zero and neither initializer dereferences NULL. */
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

/* Requirement: summing valid nonnegative lines must reject int64 overflow.
 * Category: module/boundary. Input: prices INT64_MAX and 1, each quantity 1.
 * Expected: US_ERR_RANGE; both lines and products remain unchanged. */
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

/* Requirement: repository capacity must be enforced before accessing records.
 * Category: module/invalid state. Input: count one beyond US_PRODUCTS_MAX.
 * Expected: US_ERR_RANGE; repository and candidate product remain unchanged. */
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

/* Requirement: malformed stored password hashes must not authenticate.
 * Category: module/security, table. Input: short encoding, wrong prefix or
 * separator, non-hexadecimal salt and key. Expected: US_ERR_AUTH and one
 * recorded failed attempt without changing the stored encoding. */
static void test_auth_unit_rejects_malformed_password_hash(void) {
    static const char valid[] = "$p5$600000$000102030405060708090a0b0c0d0e0f$"
        "82e48f857fb927bb47d24f71564998f6c2c28d71c64db4e2dff62fbb3ffe1186";
    static const struct { size_t offset; char replacement; } cases[] = {
        /* Truncated encoding. */ {10, '\0'},
        /* Wrong scheme. */ {1, 'x'},
        /* Missing separator. */ {43, 'x'},
        /* Non-hexadecimal high salt digit. */ {11, 'z'},
        /* Non-hexadecimal low salt digit. */ {12, 'z'},
        /* Non-hexadecimal key digit. */ {44, 'z'}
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

/* Requirement: an empty repository can be saved and loaded in version 1.
 * Category: module/boundary. Input: zero records and a temporary path.
 * Expected: US_OK, exact six-byte header and an empty loaded repository. */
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

/* Requirement: malformed or incomplete storage must preserve repository data.
 * Category: module/malformed, table. Input: empty file, invalid magic, version
 * or count, trailing byte and truncated header. Expected: US_ERR_IO for empty
 * or truncated input, US_ERR_FORMAT otherwise; entire repository unchanged. */
static void test_repository_unit_rejects_bad_empty_storage(void) {
    static const struct { unsigned char bytes[7]; size_t size; int status; } cases[] = {
        /* Empty file. */ {{0}, 0, US_ERR_IO},
        /* Invalid magic. */ {{'B', 'A', 'D', '!', 1, 0}, 6, US_ERR_FORMAT},
        /* Unsupported version. */ {{'U', 'S', 'H', 'P', 2, 0}, 6, US_ERR_FORMAT},
        /* Count exceeds capacity. */ {{'U', 'S', 'H', 'P', 1, US_PRODUCTS_MAX + 1}, 6, US_ERR_FORMAT},
        /* Unexpected trailing byte. */ {{'U', 'S', 'H', 'P', 1, 0, 'X'}, 7, US_ERR_FORMAT},
        /* Missing count. */ {{'U', 'S', 'H', 'P', 1}, 5, US_ERR_IO}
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

/* Requirement: lockout arithmetic must not overflow time_t.
 * Category: boundary. Input: fifth failed login at the largest signed time_t.
 * Expected: US_ERR_RANGE and unchanged user state. */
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
    /* Boundary: the latest representable lock expiry is accepted. */
    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "alice", "wrong123", now - (time_t)600));
    MT_ASSERT_INT_EQ(5, auth.users[0].failed_attempts);
    MT_ASSERT_TRUE(auth.users[0].locked_until == now);
}

/* Requirement: adding the same SKU accumulates quantity; removal preserves
 * unrelated entries. Category: module/normal and negative. Input: direct
 * records for two SKUs and a missing SKU. Expected: accumulated quantity,
 * missing removal returns US_ERR_NOT_FOUND unchanged, NULL args rejected. */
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

/* Requirement: only NEW -> PAID -> SHIPPED and NEW -> CANCELLED are allowed.
 * Category: module/state transitions, table. Input: every status and each
 * operation on an empty order; no other UniShop module is invoked.
 * Expected: specified transitions succeed, others return US_ERR_STATE and
 * preserve the original order. */
static void test_order_unit_empty_state_transitions(void) {
    static const struct { int action; us_order_status_t from; int status; us_order_status_t to; } cases[] = {
        /* Pay NEW; reject PAID, SHIPPED and CANCELLED. */
        {0, US_ORDER_NEW, US_OK, US_ORDER_PAID}, /* NEW -> PAID: accept. */
        {0, US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID}, /* PAID -> PAID: reject. */
        {0, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED}, /* SHIPPED -> PAID: reject. */
        {0, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED}, /* CANCELLED -> PAID: reject. */
        /* Ship PAID; reject NEW, SHIPPED and CANCELLED. */
        {1, US_ORDER_NEW, US_ERR_STATE, US_ORDER_NEW}, /* NEW -> SHIPPED: reject. */
        {1, US_ORDER_PAID, US_OK, US_ORDER_SHIPPED}, /* PAID -> SHIPPED: accept. */
        {1, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED}, /* SHIPPED -> SHIPPED: reject. */
        {1, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED}, /* CANCELLED -> SHIPPED: reject. */
        /* Cancel NEW; reject PAID, SHIPPED and CANCELLED. */
        {2, US_ORDER_NEW, US_OK, US_ORDER_CANCELLED}, /* NEW -> CANCELLED: accept. */
        {2, US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID}, /* PAID -> CANCELLED: reject. */
        {2, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED}, /* SHIPPED -> CANCELLED: reject. */
        {2, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED} /* CANCELLED -> CANCELLED: reject. */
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

/* Requirement: export rejects invalid names before touching the filesystem.
 * Category: module/negative, table. Input: empty, dot, dot-dot and path separator.
 * Expected: US_ERR_ARGUMENT and unchanged repository for each case. */
static void test_export_unit_rejects_invalid_filenames(void) {
    static const char *names[] = {
        /* Empty filename. */ "",
        /* Current directory. */ ".",
        /* Parent directory. */ "..",
        /* Embedded path separator. */ "sub/file"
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

/* Requirement: repository update and capacity preserve bounded state.
 * Category: module/boundary. Input: direct product records, duplicate SKU and
 * a full repository. Expected: update succeeds; extra item returns US_ERR_RANGE
 * and leaves repository unchanged. */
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

/* Requirement: repository search returns at most the provided capacity.
 * Category: module/boundary. Input: two direct matching records, capacity one.
 * Expected: one written result; zero capacity and NULL inputs return zero. */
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

/* Requirement: cart addition rejects invalid arguments without changing state.
 * Category: module/negative, table. Inputs: NULL cart, NULL product, quantity -1.
 * Expected: US_ERR_ARGUMENT and unchanged cart for every case. */
static void test_cart_unit_rejects_invalid_additions(void) {
    us_cart_t cart = {0}, before = {0};
    us_product_t product = {.sku = "SKU", .name = "Item", .price_cents = 100, .stock = 1};
    /* NULL cart is rejected. */
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(NULL, &product, 1));
    /* NULL product leaves the cart unchanged. */
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(&cart, NULL, 1));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
    /* Negative quantity leaves the cart unchanged. */
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(&cart, &product, -1));
    MT_ASSERT_TRUE(memcmp(&cart, &before, sizeof(cart)) == 0);
}

/* Requirement: duplicate SKUs accumulate and capacity must not be exceeded.
 * Category: module/boundary. Input: an existing SKU at INT_MAX, then a full cart
 * and a new SKU. Expected: US_ERR_RANGE and unchanged cart in both cases. */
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

/* Requirement: removing a position preserves other positions.
 * Category: module/state transition. Input: two directly constructed lines,
 * remove the first, then clear. Expected: second remains, then cart is empty. */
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

/* Requirement: cart subtotal must not overflow and invalid values are rejected.
 * Category: module/boundary, table. Input: constructed product/quantity pairs.
 * Expected: exact subtotal or US_ERR_RANGE; cart and product remain unchanged. */
static void test_cart_unit_subtotal_boundaries(void) {
    static const struct { int64_t price; int quantity; int64_t expected; } cases[] = {
        /* Regular multiplication. */ {100, 2, 200},
        /* Exact maximum is representable. */ {INT64_MAX, 1, INT64_MAX},
        /* Multiplication overflow is rejected. */ {INT64_MAX, 2, US_ERR_RANGE},
        /* Negative price is rejected. */ {-1, 1, US_ERR_RANGE},
        /* Negative quantity is rejected. */ {100, -1, US_ERR_RANGE}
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

/* Requirement: password verification uses PBKDF2-HMAC-SHA-256.
 * Category: known-answer/negative. Input: fixed salt, 600000 iterations,
 * password abc12345 and a separately calculated derived key.
 * Expected: correct password succeeds, a wrong password is rejected. */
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

/* Requirement: passwords must be stored using a KDF with independent salts.
 * Category: security/integration. Input: two users register with the same
 * password, then each logs in; the first resets to the same password.
 * Expected: both logins and reset succeed; all three stored encodings differ. */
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

/* Requirement: storage failures must preserve existing data.
 * Category: resource failure/integration. Input: an existing valid file,
 * then save a different repository with the child's file size limited to 1 byte.
 * Expected: US_ERR_IO; original file remains loadable and unchanged. */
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

/* Requirement: invalid header and record fields do not change the repository.
 * Category: table-driven malformed input. Each case corrupts one saved byte.
 * Expected: US_ERR_FORMAT; repository remains unchanged. */
static void test_repository_storage_rejects_corruption(void) {
    static const struct { long offset; unsigned char value; } cases[] = {
        /* Unsupported version. */ {4, 2},
        /* More records than capacity. */ {5, US_PRODUCTS_MAX + 1},
        /* Wrong record length. */ {6, 0},
        /* SKU length exceeds its buffer. */ {8, US_SKU_MAX},
        /* Price exceeds INT64_MAX. */ {17, 0x80},
        /* Embedded NUL in the SKU. */ {22, 0}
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

/* Requirement: storage uses a versioned, length-prefixed format.
 * Category: positive/integration. Input: two distinct valid products.
 * Expected: header is present, products survive save/load and both fit in a
 * two-element search result without changing its adjacent guard. */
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

/* Requirement: corrupted storage must not replace current data.
 * Category: malformed input. Input: a full-size zero-filled file with no magic.
 * Expected: US_ERR_FORMAT and unchanged repository. */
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

/* Requirement: incomplete storage data must not replace current data.
 * Category: malformed input. Input: a file containing only one byte.
 * Expected: US_ERR_IO and unchanged repository. */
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

/* Requirement: reset expiry must be representable without undefined behavior.
 * Category: boundary. Input: issuance at the maximum signed time_t.
 * Expected: US_ERR_RANGE; the user and output buffer remain unchanged. */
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

/* Requirement: reset tokens must be unpredictable. Category: security.
 * Input: reset rand() to the same seed before each of two token requests.
 * Expected: both succeed and their tokens differ; repetition exposes rand()-based generation. */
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

/* Requirement: usernames are normalized to lower-case and unique.
 * Category: normal/security. Input: mixed-case registration and lookups,
 * followed by a duplicate differing only in case.
 * Expected: normalized stored name, successful login/reset and duplicate rejection. */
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

/* Requirement: fixed-size stores must not write past their capacity.
 * Category: boundary. Input: register a new user in a full store.
 * Expected: US_ERR_RANGE and the store and adjacent guard remain unchanged. */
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

/* Requirement: oversized strings are rejected without buffer overflow.
 * Category: boundary. Input: username or email at its array capacity.
 * Expected: US_ERR_RANGE and the entire authentication store is unchanged. */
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

/* Requirement: maximum fitting authentication fields are accepted safely.
 * Category: boundary. Input: username and email one byte below array capacity.
 * Expected: US_OK, exact stored values, one user and unchanged adjacent guards. */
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

/* Requirement: oversized strings are rejected without buffer overflow.
 * Category: boundary. Input: email length equals its array capacity.
 * Expected: US_ERR_RANGE and the authentication store is unchanged. */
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

/* Requirement: oversized product strings do not modify destination or guards (C-004).
 * Category: boundary, table. Inputs: SKU length US_SKU_MAX or name length US_NAME_MAX.
 * Expected: US_ERR_RANGE and the destination and adjacent guard bytes unchanged. */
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
    /* SKU at capacity must be rejected. */
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_init(&state.product, sku, "Item", 100, 1));
    MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
    /* Name at capacity must be rejected. */
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_init(&state.product, "A", name, 100, 1));
    MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
}

/* Requirement: strings never overflow caller buffers. Category: boundary.
 * Input: reset token output buffer of four bytes with guard bytes.
 * Expected: US_ERR_RANGE, unchanged user, output buffer and guards. */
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

/* Requirement: reset token is valid for 15 minutes. Category: boundary.
 * Input: issued at time 100, requests at 999, 1000 and 1001 in separate accounts.
 * Expected: accepted at 999, expired at 1000 and 1001; expired users unchanged. */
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

/* Requirement: reset tokens are single-use. Category: security/state.
 * Input: valid dummy token, two successive reset requests. Expected: first
 * succeeds; second returns US_ERR_AUTH and preserves the changed password. */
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

/* Requirement: passwords and reset tokens do not appear in output (C-043).
 * Category: security. Input: registration, successful and failed login, token
 * issuance, failed and successful reset using dummy credentials. Expected:
 * the appropriate status for each operation and no secret in captured streams. */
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

/* Requirement: successful authentication resets failed attempts.
 * Category: state transition. Input: four failures, successful login, then
 * one failure. Expected: success resets counter; new failure does not lock. */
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

/* Requirement: the fifth failed login locks the account for ten minutes.
 * Category: state transition/boundary. Input: five incorrect attempts at time
 * 100, followed by a correct password at times 699 and 700. Expected: blocked
 * before time 700, then allowed at time 700. All credentials are dummy data. */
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

/* Requirement: reset passwords obey the same length and composition rules.
 * Category: boundary/negative. Input: valid, unexpired dummy reset token and
 * invalid candidate passwords. Expected: US_ERR_ARGUMENT and unchanged user. */
static void test_auth_reset_rejects_invalid_passwords(void) {
    static const char *invalid[] = {
        "123",     /* Three digits: too short and no letter. */
        "abc1234",  /* Seven characters: too short. */
        "abcdefgh", /* Eight letters: no digit. */
        "12345678"  /* Eight digits: no letter. */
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
    /* Eight characters with both a letter and a digit are accepted. */
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "alice", "dummy-token", "xyz98765", 100));
    MT_ASSERT_TRUE(strcmp(auth.users[0].password_hash, before.password_hash) != 0);
}

/* Requirement: passwords contain letters and digits. Category: negative.
 * Inputs: eight letters only and eight digits only. Expected: US_ERR_ARGUMENT
 * for each and no registered users. */
static void test_auth_registration_requires_letters_and_digits(void) {
    us_auth_t auth = {0};
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "first", "abcdefgh", "a@example.invalid"));
    MT_ASSERT_INT_EQ(0, auth.count);
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "second", "12345678", "b@example.invalid"));
    MT_ASSERT_INT_EQ(0, auth.count);
}

/* Requirement: password minimum length is eight characters.
 * Category: boundary. Input: seven and eight alphanumeric characters.
 * Expected: seven is rejected without adding a user; eight is accepted. */
static void test_auth_registration_password_length_boundary(void) {
    us_auth_t auth = {0};
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "first", "abc1234", "a@example.invalid"));
    MT_ASSERT_INT_EQ(0, auth.count);
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "second", "abc12345", "b@example.invalid"));
    MT_ASSERT_INT_EQ(1, auth.count);
}

/* Requirement: oversized input is rejected without modifying state.
 * Category: boundary. Input: username one character longer than the entire
 * destination buffer and a one-line cart. Expected: US_ERR_RANGE; the order,
 * cart, and product retain their previous states. */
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

/* Requirement: paths that do not fit with a terminating NUL are rejected.
 * Category: boundary. Input: directory length 125 and filename length 2,
 * making the formatted path exactly 128 characters. Expected: US_ERR_RANGE. */
static void test_export_rejects_path_exactly_buffer_size(void) {
    us_repository_t repo = {0};
    char directory[126];
    memset(directory, 'x', sizeof(directory) - 1);
    directory[sizeof(directory) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_export_csv(&repo, directory, "ab"));
}

/* Requirement: quantity is nonnegative. Category: boundary.
 * Input: empty cart and quantity zero. Expected: US_OK and one line with
 * the requested product and quantity zero. */
static void test_cart_accepts_zero_quantity(void) {
    us_cart_t cart = {0};
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 0));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(0, cart.lines[0].quantity);
}

/* Requirement: existing SKU quantities are added without int overflow.
 * Category: boundary. Input: INT_MAX-1 followed by 1. Expected: US_OK,
 * one line with quantity exactly INT_MAX. */
static void test_cart_accumulation_allows_exact_int_max(void) {
    us_cart_t cart = {0};
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 1, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, INT_MAX - 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_INT_EQ(INT_MAX, cart.lines[0].quantity);
}

/* Requirement: removing an absent SKU is idempotent. Category: negative.
 * Input: one-item cart, remove a different SKU twice. Expected: identical
 * results and the original line and quantity remain unchanged each time. */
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

/* Requirement: removing a position preserves the order of other positions.
 * Category: normal/boundary. Input: three distinct products, remove the first.
 * Expected: US_OK and exactly the other two lines retain their quantities. */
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

/* Requirement: SKU letters normalize to uppercase. Category: boundary.
 * Input: SKU "az". Expected: US_OK and normalized SKU "AZ". */
static void test_product_normalizes_alphabet_endpoints(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "az", "item", 0, 0));
    MT_ASSERT_STR_EQ("AZ", product.sku);
}

/* Requirement: nonnegative stock must not overflow. Category: boundary.
 * Input: stock INT_MAX-1, release 1. Expected: US_OK and stock INT_MAX. */
static void test_product_release_allows_exact_int_max(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "item", 0, INT_MAX - 1));
    MT_ASSERT_INT_EQ(US_OK, us_product_release(&product, 1));
    MT_ASSERT_INT_EQ(INT_MAX, product.stock);
}

/* Requirement: CSV formula prefixes must be escaped. Category: security.
 * Inputs: names beginning with =, +, -, and @. Expected: US_OK and each
 * exported name is prefixed with an apostrophe to prevent formula evaluation. */
static void test_export_escapes_formula_prefixes(void) {
    static const char *names[] = {
        "=1+1", /* '=': prefix with apostrophe. */
        "+cmd", /* '+': prefix with apostrophe. */
        "-cmd", /* '-': prefix with apostrophe. */
        "@cmd"  /* '@': prefix with apostrophe. */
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

/* Requirement: CSV fields preserve commas, quotes and newlines.
 * Category: malformed/special characters. Input: product name with all three.
 * Expected: US_OK and a quoted CSV field with doubled embedded quotes. */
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

/* Requirement: export filenames cannot escape the selected directory.
 * Category: security. Input: parent-relative filename and valid repository.
 * Expected: US_ERR_ARGUMENT; no file is created outside the directory. */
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

/* Requirement: overly long paths must be rejected without buffer overflow.
 * Category: boundary. Input: 127-character directory and a one-byte filename.
 * Expected: US_ERR_RANGE, with no attempt to write beyond the path buffer. */
static void test_export_rejects_oversized_path(void) {
    us_repository_t repo = {0};
    char directory[128];
    memset(directory, 'a', sizeof(directory) - 1);
    directory[sizeof(directory) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_export_csv(&repo, directory, "x"));
}

/* Requirement: backup must not destroy its source. Category: alias path.
 * Input: source and destination refer to the same file via different paths.
 * Expected: US_ERR_ARGUMENT, and source contents remain unchanged. */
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

/* Requirement: copy files using the file API without shell interpretation.
 * Category: normal, special characters. Input: a binary file whose path
 * contains spaces and shell metacharacters. Expected: US_OK and an exact
 * binary copy at the destination without interpreting the filenames. */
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

/* Requirement: parser must reject input that cannot fit including NUL.
 * Category: boundary. Input: 96 bytes, and an initialized output product.
 * Expected: US_ERR_RANGE with the output unchanged and no memory error. */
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

/* Requirement: accept a valid record that fits in the parser buffer.
 * Category: boundary. Input: a 95-byte record with maximum-length SKU and name.
 * Expected: US_OK and all parsed fields retain their values. */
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

/* Requirement: initialize valid product. Category: normal.
 * Input: A-1, Keyboard, price=2000, stock=5.
 * Expected: US_OK; SKU and price match the input. */
static void test_product_regular_initialization(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A-1", "Keyboard", 2000, 5));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_INT_EQ(2000, product.price_cents);
}

/* Requirement: PROD-01, C-001; trim SKU spaces and uppercase letters.
 * Category: normal. Input: SKU " a-1 ", valid product fields.
 * Expected: US_OK; stored SKU is "A-1" and other fields retain their values. */
static void test_product_normalizes_sku(void) {
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, " a-1 ", "Item", 100, 2));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_STR_EQ("Item", product.name);
    MT_ASSERT_INT_EQ(100, product.price_cents);
    MT_ASSERT_INT_EQ(2, product.stock);
}

/* Requirement: PROD-01, C-002; normalized SKU cannot be empty.
 * Category: malformed, table T01. Inputs: empty and spaces-only SKU.
 * Expected: US_ERR_ARGUMENT; existing product is unchanged for each case. */
static void test_product_rejects_empty_sku(void) {
    static const char *cases[] = {
        /* Empty SKU: reject without changing product. */
        "",
        /* Spaces-only SKU: reject without changing product. */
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

/* Requirement: product price is nonnegative. Category: boundary/malformed.
 * Input: prices 0 and -1, otherwise valid product fields.
 * Expected: zero succeeds; -1 returns US_ERR_ARGUMENT and preserves the product. */
static void test_product_init_price_boundary(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 0, 5));
    MT_ASSERT_INT_EQ(0, product.price_cents);
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, "B", "Other", -1, 1));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
}

/* Requirement: STR-01, C-003/C-004; reject strings that do not fit.
 * Category: boundary. Inputs: SKU and name at capacity minus one and capacity.
 * Expected: maximum fitting strings succeed; oversized strings return
 * US_ERR_RANGE and leave the entire destination unchanged. */
static void test_product_init_string_boundaries(void) {
    char sku[US_SKU_MAX + 1];
    char name[US_NAME_MAX + 1];
    us_product_t product = {0};
    us_product_t before;
    memset(sku, 'A', sizeof(sku));
    memset(name, 'N', sizeof(name));
    sku[US_SKU_MAX - 1] = '\0';
    name[US_NAME_MAX - 1] = '\0';
    /* Both strings have the maximum accepted length. */
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, sku, name, 100, 1));
    MT_ASSERT_STR_EQ(sku, product.sku);
    MT_ASSERT_STR_EQ(name, product.name);
    before = product;
    /* SKU length equals its destination capacity. */
    sku[US_SKU_MAX - 1] = 'A';
    sku[US_SKU_MAX] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_init(&product, sku, "Item", 100, 1));
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
}

/* Requirement: STR-01, C-004; reject an oversized name.
 * Category: boundary. Input: name length equals US_NAME_MAX.
 * Expected: US_ERR_RANGE; the destination remains unchanged. */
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

/* Requirement: subtotal sums product price times quantity. Category: normal.
 * Input: 2*1000 + 1*500. Expected: subtotal=2500. */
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

/* Requirement: tax and shipping for a regular cart. Category: normal.
 * Input: subtotal=1000, tax=2000 bps, no discounts.
 * Expected: US_OK; total=1699. */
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

/* Requirement: PRICE-01, C-021; SAVE10 applies at and above 10000 cents.
 * Category: boundary, table T04. Inputs: subtotals immediately below, at and
 * above threshold, with zero tax and no VIP. Expected: US_OK and discounts
 * 0, 1000 and 1000 cents respectively. */
static void test_save10_threshold(void) {
    static const struct { int64_t subtotal; int64_t discount; } cases[] = {
        /* Below threshold: no discount. */
        {9999, 0},
        /* At threshold: discount 1000. */
        {10000, 1000},
        /* Above threshold: discount 1000. */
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

/* Requirement: PRICE-02, C-022; FIXED5 cannot reduce the base below zero.
 * Category: boundary, table T04. Inputs: subtotals 0, 499, 500 and 501;
 * FIXED5, zero tax, no VIP. Expected: US_OK; effective discount is capped at
 * subtotal, with totals 499, 499, 499 and 500 respectively. */
static void test_fixed5_clamps_discounted_base(void) {
    static const struct { int64_t subtotal; int64_t discount; int64_t total; } cases[] = {
        /* Empty-valued item: discount 0, total 499. */
        {0, 0, 499},
        /* Below coupon value: discount 499, total 499. */
        {499, 499, 499},
        /* Equal to coupon value: discount 500, total 499. */
        {500, 500, 499},
        /* Above coupon value: discount 500, total 500. */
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

/* Requirement: PRICE-03, C-023; VIP applies after the coupon.
 * Category: normal/integration. Input: subtotal 20000, SAVE10, VIP, tax 0.
 * Expected: US_OK; discount 2900, shipping 0, total 17100 cents. */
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

/* Requirement: PRICE-04, C-024; tax applies after discounts.
 * Category: normal/integration. Input: subtotal 20000, SAVE10, tax 2000 bps.
 * Expected: US_OK; discount 2000, tax 3600, shipping 0, total 21600 cents. */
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

/* Requirement: PRICE-04, C-025/C-026; tax rate is 0..10000 bps.
 * Category: boundary/malformed, table T04. Input: subtotal 1000, no discount;
 * rates -1, 0, 10000, 10001. Expected: invalid rates return US_ERR_ARGUMENT
 * without changing output; endpoints return US_OK with exact tax and total. */
static void test_tax_basis_points_boundaries(void) {
    static const struct { int rate; int status; int tax; int total; } cases[] = {
        /* Below range: reject without changing output. */
        {-1, US_ERR_ARGUMENT, 0, 0},
        /* Lower endpoint: no tax, total includes shipping. */
        {0, US_OK, 0, 1499},
        /* Upper endpoint: 100% tax, total includes shipping. */
        {10000, US_OK, 1000, 2499},
        /* Above range: reject without changing output. */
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

/* Requirement: PRICE-06, C-028; tax rounds half up to cents.
 * Category: boundary, table T04. Input: subtotals 4, 5, 6 cents, tax 1000 bps,
 * no discounts. Expected: US_OK; tax 0, 1, 1 and totals 503, 505, 506. */
static void test_tax_rounds_half_up(void) {
    static const struct { int subtotal; int tax; int total; } cases[] = {
        /* 0.4 cents rounds down. */
        {4, 0, 503},
        /* 0.5 cents rounds up. */
        {5, 1, 505},
        /* 0.6 cents rounds up. */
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

/* Requirement: NUM-01; total must remain representable in int64_t.
 * Category: boundary. Input: subtotal INT64_MAX, no coupon, tax 0 then 10000 bps.
 * Expected: zero tax succeeds with total INT64_MAX; 100% tax returns
 * US_ERR_RANGE without modifying output or the cart. */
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

/* Requirement: PRICE-05, C-027; free shipping begins at 5000 cents after discounts.
 * Category: boundary, table T04. Inputs: subtotals 5499, 5500, 5501 with FIXED5,
 * no VIP or tax. Expected: US_OK; shipping 499, 0, 0 and totals 5498, 5000, 5001. */
static void test_shipping_threshold(void) {
    static const struct { int subtotal; int shipping; int total; } cases[] = {
        /* Discounted base 4999: paid shipping. */
        {5499, 499, 5498},
        /* Discounted base 5000: free shipping. */
        {5500, 0, 5000},
        /* Discounted base 5001: free shipping. */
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

/* Requirement: ORDER-01, C-044/C-045; payment is allowed only from NEW.
 * Category: state transition, table T06. Inputs: each of four order statuses.
 * Expected: NEW becomes PAID with US_OK; all other statuses return
 * US_ERR_STATE and preserve the entire order and stock. */
static void test_order_pay_transitions(void) {
    static const struct { us_order_status_t initial; int status; us_order_status_t final; } cases[] = {
        /* NEW -> PAID is allowed. */
        {US_ORDER_NEW, US_OK, US_ORDER_PAID},
        /* PAID -> PAID is forbidden. */
        {US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID},
        /* SHIPPED -> PAID is forbidden. */
        {US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED},
        /* CANCELLED -> PAID is forbidden. */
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

/* Requirement: ORDER-01, C-044/C-045; shipping is allowed only from PAID.
 * Category: state transition, table T06. Inputs: all four order statuses.
 * Expected: PAID becomes SHIPPED with US_OK; all other calls return
 * US_ERR_STATE with order and product unchanged. */
static void test_order_ship_transitions(void) {
    static const struct { us_order_status_t initial; int status; us_order_status_t final; } cases[] = {
        /* NEW -> SHIPPED is forbidden. */
        {US_ORDER_NEW, US_ERR_STATE, US_ORDER_NEW},
        /* PAID -> SHIPPED is allowed. */
        {US_ORDER_PAID, US_OK, US_ORDER_SHIPPED},
        /* SHIPPED -> SHIPPED is forbidden. */
        {US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED},
        /* CANCELLED -> SHIPPED is forbidden. */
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

/* Requirement: ORDER-01, C-044/C-045; cancellation is allowed only from NEW.
 * Category: state transition, table T06. Inputs: all four order statuses with
 * one reserved item. Expected: NEW returns US_OK, becomes CANCELLED and restores
 * one item; other statuses return US_ERR_STATE and preserve order and stock. */
static void test_order_cancel_transitions(void) {
    static const struct { us_order_status_t initial; int status; us_order_status_t final; int stock; } cases[] = {
        /* NEW -> CANCELLED restores stock. */
        {US_ORDER_NEW, US_OK, US_ORDER_CANCELLED, 6},
        /* PAID -> CANCELLED is forbidden. */
        {US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID, 5},
        /* SHIPPED -> CANCELLED is forbidden. */
        {US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED, 5},
        /* CANCELLED -> CANCELLED is forbidden. */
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

/* Requirement: ORDER-02, C-046; a failed reservation rolls back earlier ones.
 * Category: failure/integration. Input: two cart lines, first has enough stock,
 * second has stock 0 for quantity 1. Expected: US_ERR_STOCK; both products,
 * cart and previously initialized order remain unchanged. */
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

/* Requirement: an order retains a cart snapshot when the source cart is reused.
 * Category: integration/state transition. Input: order reserves two units of A;
 * the cleared source cart is reused for B; order is cancelled twice.
 * Expected: order retains A and quantity 2, source cart retains B; the first
 * cancellation restores A, the second is rejected without another release. */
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

/* Requirement: ORDER-02, C-048; failed pricing must not publish a partial order.
 * Category: failure/integration. Input: valid cart and stock, tax -1.
 * Expected: US_ERR_ARGUMENT; product, cart and initialized order unchanged. */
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

/* Requirement: STR-01; order username must fit its destination including NUL.
 * Category: boundary/failure. Input: username length US_USER_MAX, valid cart.
 * Expected: US_ERR_RANGE; product, cart and existing order unchanged. */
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

/* Requirement: STR-01, C-053; repository must respect fixed capacity.
 * Category: boundary, table T07. Input: 32 distinct products, then update
 * an existing SKU and insert a 33rd. Expected: fill/update US_OK; new SKU
 * US_ERR_RANGE with repository and surrounding canaries unchanged. */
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

/* Requirement: public API must not write beyond output capacity.
 * Category: boundary. Input: two matching products, one output slot.
 * Expected: one result written and returned; adjacent canary unchanged. */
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

/* Requirement: STOCK-01, C-007/C-008/C-009; reserve nonnegative quantity
 * no greater than stock. Category: normal/boundary/malformed, table T02.
 * Inputs: independently initialized products and quantities below.
 * Expected: exact status and remaining stock; rejection preserves product. */
static void test_product_reserve_boundaries(void) {
    static const struct {
        int stock;
        int quantity;
        int expected_status;
        int expected_stock;
    } cases[] = {
        /* Normal: stock=5, quantity=2; US_OK, stock=3. */
        {5, 2, US_OK, 3},
        /* Boundary: stock=5, quantity=5; US_OK, stock=0. */
        {5, 5, US_OK, 0},
        /* Boundary: stock=0, quantity=0; US_OK, stock=0. */
        {0, 0, US_OK, 0},
        /* Boundary: stock=5, quantity=6; US_ERR_STOCK, unchanged. */
        {5, 6, US_ERR_STOCK, 5},
        /* Malformed: stock=5, quantity=-1; US_ERR_ARGUMENT, unchanged. */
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

/* Requirement: STOCK-01, C-010; release must reject negative quantity.
 * Category: malformed. Input: product with stock 5, quantity -1.
 * Expected: US_ERR_ARGUMENT; product remains unchanged. */
static void test_product_release_rejects_negative_quantity(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_release(&product, -1));
    MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
}

/* Requirement: STOCK-01, C-011; released stock must remain representable.
 * Category: boundary. Input: stock INT_MAX, release quantity 1.
 * Expected: US_ERR_RANGE; product remains unchanged and no overflow occurs. */
static void test_product_release_rejects_stock_overflow(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, INT_MAX));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_release(&product, 1));
    MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
}

/* Requirement: CART-01, C-013; repeated SKU increases its quantity.
 * Category: normal. Input: product A added with quantities 2 and 3.
 * Expected: both calls return US_OK; one line retains the product with quantity 5. */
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

/* Requirement: CART-01; accumulating quantities must remain representable.
 * Category: boundary. Input: quantity INT_MAX followed by quantity 1.
 * Expected: US_ERR_RANGE; cart and product remain unchanged. */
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

/* Requirement: CART-01, C-014/C-015/C-016; respect cart capacity.
 * Category: boundary. Input: 16 distinct products, then existing and new SKU.
 * Expected: last slot and existing SKU succeed; new SKU returns US_ERR_RANGE
 * with cart and adjacent canaries unchanged. */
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
        /* At the final insertion exactly 15 slots are occupied (C-014). */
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

/* Requirement: removing a cart item must stay within the cart array.
 * Category: boundary. Input: a full cart, remove its last SKU.
 * Expected: US_OK, count decreases by one, preceding lines stay intact,
 * and no out-of-bounds read occurs. */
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

/* Requirement: removal at capacity stays within the array (C-018).
 * Category: integration/boundary. Input: full cart, remove the first SKU.
 * Expected: US_OK, count 15 and the remaining positions stay in order. */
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

/* Requirement: cart prices and representable subtotals use int64_t.
 * Category: boundary. Input: two units at 1500000000 cents each.
 * Expected: subtotal 3000000000 cents; the cart and product remain unchanged. */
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

/* Requirement: subtotal arithmetic must not overflow int64_t.
 * Category: boundary. Input: INT64_MAX cents with quantity two.
 * Expected: US_ERR_RANGE; cart and output price remain unchanged. */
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

/* Requirement: subtotal arithmetic must not overflow int64_t.
 * Category: boundary. Input: INT64_MAX cents plus one cent.
 * Expected: US_ERR_RANGE; both cart lines remain unchanged. */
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
    MT_RUN_UNIT(test_public_api_remaining_null_arguments);
    MT_RUN_UNIT(test_repository_unit_rejects_invalid_count);
    MT_RUN(test_repository_save_preserves_file_on_write_failure);
    return MT_RESULT();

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
