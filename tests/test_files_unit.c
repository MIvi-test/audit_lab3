#include "minitest.h"

#include "unishop/files.h"

/* Requirement: import reads a valid product record into the product API.
 * Category: normal. Input: short CSV record with a positive price and zero stock.
 * Expected: US_OK and each parsed field matches its column. */
static void test_import_reads_product_columns(void) {
    static const uint8_t input[] = "A-1,Blue book,1234,0";
    us_product_t product = {0};

    MT_ASSERT_INT_EQ(US_OK, us_parse_product_line(input, sizeof(input) - 1, &product));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_STR_EQ("Blue book", product.name);
    MT_ASSERT_INT_EQ(1234, product.price_cents);
    MT_ASSERT_INT_EQ(0, product.stock);
}

/* Requirement: invalid or missing import data leaves a product unchanged.
 * Category: malformed. Input: short incomplete record and NULL input.
 * Expected: US_ERR_FORMAT and US_ERR_ARGUMENT, original fields retained. */
static void test_import_rejects_incomplete_record(void) {
    static const uint8_t input[] = "B,Pen,100";
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Book", 500, 3));
    MT_ASSERT_INT_EQ(US_ERR_FORMAT, us_parse_product_line(input, sizeof(input) - 1, &product));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_parse_product_line(NULL, 0, &product));
    MT_ASSERT_STR_EQ("A", product.sku);
    MT_ASSERT_STR_EQ("Book", product.name);
    MT_ASSERT_INT_EQ(500, product.price_cents);
    MT_ASSERT_INT_EQ(3, product.stock);
}

/* Requirement: ordinary CSV export writes a header and one row per item.
 * Category: normal. Input: one product in an isolated scratch directory.
 * Expected: US_OK and the exact header and row. */
static void test_export_writes_header_and_product_row(void) {
    static const char path[] = "unishop-files-unit-export.csv";
    us_repository_t repo = {0};
    us_product_t product = {0};
    char content[128] = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Book", 499, 7));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &product));
    MT_ASSERT_INT_EQ(US_OK, us_export_csv(&repo, ".", path));
    FILE *file = fopen(path, "rb");
    MT_ASSERT_TRUE(file != NULL);
    const size_t size = fread(content, 1, sizeof(content) - 1, file);
    const int close_status = fclose(file);
    const int remove_status = remove(path);
    MT_ASSERT_INT_EQ(0, close_status);
    MT_ASSERT_INT_EQ(0, remove_status);
    MT_ASSERT_INT_EQ(sizeof("sku,name,price_cents,stock\nA,Book,499,7\n") - 1, size);
    MT_ASSERT_STR_EQ("sku,name,price_cents,stock\nA,Book,499,7\n", content);
}

/* Requirement: reject an export with invalid arguments or an unusable path.
 * Category: failure injection. Input: NULL directory and an empty filename
 * resolving to the scratch directory. Expected: US_ERR_ARGUMENT and US_ERR_IO. */
static void test_export_rejects_unusable_destination(void) {
    us_repository_t repo = {0};
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_export_csv(&repo, NULL, "unused.csv"));
    MT_ASSERT_INT_EQ(US_ERR_IO, us_export_csv(&repo, ".", ""));
}

int main(void) {
    MT_RUN(test_import_reads_product_columns);
    MT_RUN(test_import_rejects_incomplete_record);
    MT_RUN(test_export_writes_header_and_product_row);
    MT_RUN(test_export_rejects_unusable_destination);
    return MT_RESULT();
}
