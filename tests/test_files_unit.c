#define _POSIX_C_SOURCE 200809L
#include "minitest.h"
#include "unishop/files.h"
#include <stdlib.h>
#include <unistd.h>

/* Test double: exercise the parser independently of the product module. */
static unsigned int product_init_calls;
int us_product_init(us_product_t *product, const char *sku, const char *name,
                    int64_t price_cents, int stock) {
    ++product_init_calls;
    if (price_cents < 0 || stock < 0) return US_ERR_ARGUMENT;
    strcpy(product->sku, sku);
    strcpy(product->name, name);
    product->price_cents = price_cents;
    product->stock = stock;
    return US_OK;
}

/* Requirement: parser passes the four parsed fields to product initialization.
 * Category: module/normal. Input: SKU, name, price and stock record.
 * Expected: US_OK and exactly one initialization with matching fields. */
static void test_parser_unit_valid_record(void) {
    static const char input[] = "SKU,Item,123,4";
    us_product_t product = {0};
    product_init_calls = 0;
    MT_ASSERT_INT_EQ(US_OK, us_parse_product_line((const uint8_t *)input, sizeof(input) - 1, &product));
    MT_ASSERT_INT_EQ(1, product_init_calls);
    MT_ASSERT_STR_EQ("SKU", product.sku);
    MT_ASSERT_STR_EQ("Item", product.name);
    MT_ASSERT_TRUE(product.price_cents == 123 && product.stock == 4);
}

/* Requirement: NULL, oversized and incomplete inputs are rejected safely.
 * Category: module/negative and boundary. Input: NULL pointers, 96-byte data,
 * and missing stock. Expected: error, no initializer call and unchanged output. */
static void test_parser_unit_rejects_bad_inputs(void) {
    static const char incomplete[] = "SKU,Item,123";
    uint8_t oversized[96] = {0};
    us_product_t product = {0}, before = product;
    product_init_calls = 0;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_parse_product_line(NULL, 0, &product));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_parse_product_line(oversized, 1, NULL));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_parse_product_line(oversized, sizeof(oversized), &product));
    MT_ASSERT_INT_EQ(US_ERR_FORMAT, us_parse_product_line((const uint8_t *)incomplete,
                     sizeof(incomplete) - 1, &product));
    MT_ASSERT_INT_EQ(0, product_init_calls);
    MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
}

/* Requirement: parser rejects empty and oversized records without writing output (C-061).
 * Category: boundary, table. Input: non-NULL data with lengths 0, 96, 99 and 128.
 * Expected: US_ERR_FORMAT for zero, US_ERR_RANGE otherwise; no initializer call
 * and destination and adjacent guards remain unchanged for every case. */
static void test_parser_unit_size_boundaries_preserve_guards(void) {
    static const struct { size_t size; int status; } cases[] = {
        /* Empty record. */ {0, US_ERR_FORMAT},
        /* Exactly the internal buffer capacity. */ {96, US_ERR_RANGE},
        /* Slightly above capacity. */ {99, US_ERR_RANGE},
        /* Larger input. */ {128, US_ERR_RANGE}
    };
    struct { unsigned char left[16]; us_product_t product; unsigned char right[16]; } state = {0};
    unsigned char before[sizeof(state)];
    uint8_t input[128];
    size_t i;
    memset(input, 'A', sizeof(input));
    memset(state.left, 0x5a, sizeof(state.left));
    memset(state.right, 0x5a, sizeof(state.right));
    memcpy(before, &state, sizeof(state));
    product_init_calls = 0;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        MT_ASSERT_INT_EQ(cases[i].status, us_parse_product_line(input, cases[i].size, &state.product));
        MT_ASSERT_TRUE(memcmp(&state, before, sizeof(state)) == 0);
        MT_ASSERT_INT_EQ(0, product_init_calls);
    }
}

/* Requirement: negative price and stock are rejected by product validation.
 * Category: module/negative, table. Input: valid syntax with negative values.
 * Expected: US_ERR_ARGUMENT, one call per case and unchanged product. */
static void test_parser_unit_propagates_validation_errors(void) {
    static const char *inputs[] = {
        /* Negative price. */ "SKU,Item,-1,4",
        /* Negative stock. */ "SKU,Item,1,-1"
    };
    us_product_t product = {0}, before = product;
    size_t i;
    product_init_calls = 0;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_parse_product_line((const uint8_t *)inputs[i],
                         strlen(inputs[i]), &product));
        MT_ASSERT_TRUE(memcmp(&product, &before, sizeof(product)) == 0);
    }
    MT_ASSERT_INT_EQ(2, product_init_calls);
}

/* Requirement: export produces CSV with quoted fields and formula protection.
 * Category: module/normal and security. Input: one directly populated product.
 * Expected: US_OK and the exact header and escaped record in the file. */
static void test_export_unit_writes_escaped_record(void) {
    char directory[128];
    char path[128], actual[256] = {0};
    const char *temporary = getenv("TMPDIR");
    const char expected[] = "sku,name,price_cents,stock\nSKU,\"'=x,\"\"quoted\"\"\",123,4\n";
    us_repository_t repo = {0};
    FILE *file;
    size_t count;
    int read_error, close_status;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/unishop-export-XXXXXX", temporary) > 0);
    MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/out.csv", directory) > 0);
    repo.count = 1;
    strcpy(repo.products[0].sku, "SKU");
    strcpy(repo.products[0].name, "=x,\"quoted\"");
    repo.products[0].price_cents = 123;
    repo.products[0].stock = 4;
    MT_ASSERT_INT_EQ(US_OK, us_export_csv(&repo, directory, "out.csv"));
    file = fopen(path, "rb");
    MT_ASSERT_TRUE(file != NULL);
    count = fread(actual, 1, sizeof(actual), file);
    read_error = ferror(file);
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(0, read_error);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_INT_EQ(sizeof(expected) - 1, count);
    MT_ASSERT_TRUE(memcmp(actual, expected, count) == 0);
    MT_ASSERT_INT_EQ(0, unlink(path));
    MT_ASSERT_INT_EQ(0, rmdir(directory));
}

/* Requirement: backup copies file bytes and rejects a missing source.
 * Category: module/normal and negative. Input: temporary binary source and
 * destination, followed by a missing source. Expected: identical copied bytes;
 * US_ERR_IO for the missing source, with existing destination unchanged. */
static void test_backup_unit_copies_binary_and_rejects_missing(void) {
    char directory[128];
    char source[128], destination[128];
    const char *temporary = getenv("TMPDIR");
    static const unsigned char expected[] = {0, 1, 255, 10, 0};
    unsigned char actual[sizeof(expected)] = {0};
    FILE *file;
    size_t count;
    int next_byte, close_status;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/unishop-backup-XXXXXX", temporary) > 0);
    MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
    MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/source", directory) > 0);
    MT_ASSERT_TRUE(snprintf(destination, sizeof(destination), "%s/destination", directory) > 0);
    file = fopen(source, "wb");
    MT_ASSERT_TRUE(file != NULL);
    count = fwrite(expected, 1, sizeof(expected), file);
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(sizeof(expected), count);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_INT_EQ(US_OK, us_backup_file(source, destination));
    MT_ASSERT_INT_EQ(0, unlink(source));
    MT_ASSERT_INT_EQ(US_ERR_IO, us_backup_file(source, destination));
    file = fopen(destination, "rb");
    MT_ASSERT_TRUE(file != NULL);
    count = fread(actual, 1, sizeof(actual), file);
    next_byte = count == sizeof(actual) ? fgetc(file) : EOF;
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(sizeof(actual), count);
    MT_ASSERT_INT_EQ(EOF, next_byte);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_TRUE(memcmp(expected, actual, sizeof(actual)) == 0);
    MT_ASSERT_INT_EQ(0, unlink(destination));
    MT_ASSERT_INT_EQ(0, rmdir(directory));
}

/* Requirement: invalid or inaccessible export paths are rejected safely.
 * Category: module/negative and boundary. Input: an oversized directory and a
 * missing directory. Expected: US_ERR_RANGE and US_ERR_IO respectively. */
static void test_export_unit_rejects_unusable_paths(void) {
    us_repository_t repo = {0};
    char directory[140];
    memset(directory, 'x', sizeof(directory) - 1);
    directory[sizeof(directory) - 1] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_export_csv(&repo, directory, "out.csv"));
    MT_ASSERT_INT_EQ(US_ERR_IO, us_export_csv(&repo, "/no-such-unishop-directory", "out.csv"));
}

/* Requirement: backup rejects aliases without changing the source.
 * Category: module/security and negative. Input: NULL, identical names and a
 * hard link to the source. Expected: US_ERR_ARGUMENT and unchanged contents. */
static void test_backup_unit_rejects_source_aliases(void) {
    const char *temporary = getenv("TMPDIR");
    char directory[128], source[160], alias[160], data[4] = {0};
    FILE *file;
    size_t count;
    int close_status;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/unishop-alias-XXXXXX", temporary) < (int)sizeof(directory));
    MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
    MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/source", directory) < (int)sizeof(source));
    MT_ASSERT_TRUE(snprintf(alias, sizeof(alias), "%s/alias", directory) < (int)sizeof(alias));
    file = fopen(source, "wb");
    MT_ASSERT_TRUE(file != NULL);
    count = fwrite("KEEP", 1, sizeof(data), file);
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(sizeof(data), count);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_INT_EQ(0, link(source, alias));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_backup_file(NULL, alias));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_backup_file(source, NULL));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_backup_file(source, source));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_backup_file(source, alias));
    file = fopen(source, "rb");
    MT_ASSERT_TRUE(file != NULL);
    count = fread(data, 1, sizeof(data), file);
    close_status = fclose(file);
    MT_ASSERT_INT_EQ(sizeof(data), count);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_TRUE(memcmp(data, "KEEP", sizeof(data)) == 0);
    MT_ASSERT_INT_EQ(0, unlink(alias));
    MT_ASSERT_INT_EQ(0, unlink(source));
    MT_ASSERT_INT_EQ(0, rmdir(directory));
}

/* Requirement: backup reports an unavailable destination.
 * Category: module/failure. Input: existing source and a path below a missing
 * directory. Expected: US_ERR_IO; source remains readable. */
static void test_backup_unit_rejects_unavailable_destination(void) {
    const char *temporary = getenv("TMPDIR");
    char source[128], destination[160];
    int fd;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/unishop-source-XXXXXX", temporary) < (int)sizeof(source));
    fd = mkstemp(source);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    MT_ASSERT_TRUE(snprintf(destination, sizeof(destination), "%s/missing/file", source) < (int)sizeof(destination));
    MT_ASSERT_INT_EQ(US_ERR_IO, us_backup_file(source, destination));
    MT_ASSERT_INT_EQ(0, access(source, F_OK));
    MT_ASSERT_INT_EQ(0, unlink(source));
}

int main(void) {
    MT_RUN_UNIT(test_parser_unit_valid_record);
    MT_RUN_UNIT(test_parser_unit_rejects_bad_inputs);
    MT_RUN_UNIT(test_parser_unit_size_boundaries_preserve_guards);
    MT_RUN_UNIT(test_parser_unit_propagates_validation_errors);
    MT_RUN_UNIT(test_export_unit_writes_escaped_record);
    MT_RUN_UNIT(test_backup_unit_copies_binary_and_rejects_missing);
    MT_RUN_UNIT(test_export_unit_rejects_unusable_paths);
    MT_RUN_UNIT(test_backup_unit_rejects_source_aliases);
    MT_RUN_UNIT(test_backup_unit_rejects_unavailable_destination);
    return MT_RESULT();
}
