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

/* Requirement: a reservation can consume the available stock.
 * Category: boundary. Input: requested quantity around the stock limit.
 * Expected: US_OK up to the exact limit, otherwise US_ERR_STOCK. */
static void test_reserve_quantity_boundary(void) {
    static const struct {
        int quantity;
        int expected_result;
        int expected_stock;
    } cases[] = {
        /* Below stock: reserve 3 out of 4 and leave 1. */
        {3, US_OK, 1},
        /* At stock: reserve all 4 and leave 0. */
        {4, US_OK, 0},
        /* Above stock: reject 5 and leave all 4. */
        {5, US_ERR_STOCK, 4},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {.stock = 4};
        MT_ASSERT_INT_EQ(cases[i].expected_result, us_product_reserve(&product, cases[i].quantity));
        MT_ASSERT_INT_EQ(cases[i].expected_stock, product.stock);
    }
}

int main(void) {
    MT_RUN(test_product_normalizes_sku);
    MT_RUN(test_product_rejects_blank_sku);
    MT_RUN(test_product_rejects_negative_price);
    MT_RUN(test_reserve_quantity_boundary);
    return MT_RESULT();
}
