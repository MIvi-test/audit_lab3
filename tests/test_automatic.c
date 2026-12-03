#include "minitest.h"

#include "unishop/order.h"

/* Requirement: normalize SKU before storing it. Category: normal.
 * Input: lowercase SKU with leading/trailing whitespace.
 * Expected: US_OK, uppercase trimmed SKU, and unchanged name, price and stock. */
static void test_product_normalizes_sku(void) {
    us_product_t product = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "  ab-9 \t", "Book", 100, 4));
    MT_ASSERT_STR_EQ("AB-9", product.sku);
    MT_ASSERT_STR_EQ("Book", product.name);
    MT_ASSERT_INT_EQ(100, product.price_cents);
    MT_ASSERT_INT_EQ(4, product.stock);
}

/* Requirement: reject an empty normalized SKU. Category: malformed.
 * Input: whitespace-only SKU and an existing product.
 * Expected: US_ERR_ARGUMENT and unchanged product fields. */
static void test_product_rejects_blank_sku(void) {
    us_product_t product = {.sku = "OLD", .name = "Book", .price_cents = 100, .stock = 4};

    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, " \t ", "New", 200, 1));
    MT_ASSERT_STR_EQ("OLD", product.sku);
    MT_ASSERT_STR_EQ("Book", product.name);
    MT_ASSERT_INT_EQ(100, product.price_cents);
    MT_ASSERT_INT_EQ(4, product.stock);
}

/* Requirement: the product price must be nonnegative. Category: boundary.
 * Input: a negative price for an existing product.
 * Expected: US_ERR_ARGUMENT and unchanged product fields. */
static void test_product_rejects_negative_price(void) {
    us_product_t product = {.sku = "OLD", .name = "Book", .price_cents = 100, .stock = 4};

    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, "NEW", "New", -1, 1));
    MT_ASSERT_STR_EQ("OLD", product.sku);
    MT_ASSERT_STR_EQ("Book", product.name);
    MT_ASSERT_INT_EQ(100, product.price_cents);
    MT_ASSERT_INT_EQ(4, product.stock);
}

int main(void) {
    MT_RUN(test_product_normalizes_sku);
    MT_RUN(test_product_rejects_blank_sku);
    MT_RUN(test_product_rejects_negative_price);
    return MT_RESULT();
}
