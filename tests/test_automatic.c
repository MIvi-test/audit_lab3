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

/* Requirement: a repeated SKU accumulates rather than replacing quantity.
 * Category: normal. Input: two additions of the same product at 100 cents.
 * Expected: US_OK, one line with 5 units and a 500-cent subtotal. */
static void test_cart_accumulates_same_product(void) {
    us_product_t product = {.sku = "BOOK", .price_cents = 100, .stock = 10};
    us_cart_t cart = {0};

    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 3));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_INT_EQ(5, cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(500, us_cart_subtotal(&cart));
}

/* Requirement: apply tax after discounts and round half-up.
 * Category: normal/boundary. Input: fixed rebate and tax amounts around half a cent.
 * Expected: US_OK and the discounted base taxed to the nearest cent, ties up. */
static void test_tax_uses_discounted_base_and_rounds_half_up(void) {
    static const struct {
        int64_t subtotal;
        const char *coupon;
        int rate;
        int64_t expected_tax;
        int64_t expected_total;
    } cases[] = {
        /* FIXED5 changes 1000 to 500; 20% tax is 100; delivery 499. */
        {1000, "FIXED5", 2000, 100, 1099},
        /* 10% of 4 rounds to 0; delivery 499. */
        {4, NULL, 1000, 0, 503},
        /* 10% of 5 rounds up to 1; delivery 499. */
        {5, NULL, 1000, 1, 505},
        /* 10% of 6 rounds to 1; delivery 499. */
        {6, NULL, 1000, 1, 506},
    };
    int64_t observed_tax[sizeof(cases) / sizeof(cases[0])];
    int64_t observed_total[sizeof(cases) / sizeof(cases[0])];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {.sku = "BOOK", .price_cents = cases[i].subtotal};
        us_cart_t cart = {0};
        us_price_t price = {0};
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
        MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, cases[i].coupon, 0, cases[i].rate, &price));
        observed_tax[i] = price.tax;
        observed_total[i] = price.total;
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        MT_ASSERT_INT_EQ(cases[i].expected_tax, observed_tax[i]);
        MT_ASSERT_INT_EQ(cases[i].expected_total, observed_total[i]);
    }
}

int main(void) {
    MT_RUN(test_product_normalizes_sku);
    MT_RUN(test_product_rejects_blank_sku);
    MT_RUN(test_product_rejects_negative_price);
    MT_RUN(test_reserve_quantity_boundary);
    MT_RUN(test_cart_accumulates_same_product);
    MT_RUN(test_tax_uses_discounted_base_and_rounds_half_up);
    return MT_RESULT();
}
