#include "minitest.h"
#include "unishop/files.h"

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

int main(void) {
    MT_RUN_UNIT(test_parser_unit_valid_record);
    MT_RUN_UNIT(test_parser_unit_rejects_bad_inputs);
    MT_RUN_UNIT(test_parser_unit_propagates_validation_errors);
    return MT_RESULT();
}
