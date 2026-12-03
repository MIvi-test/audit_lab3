#include "minitest.h"
#include <limits.h>

#include "unishop/order.h"
#include "unishop/storage.h"

/* Requirement: adding the same SKU accumulates its quantity.
 * Category: normal. Input: one product added with quantities 2 then 3.
 * Expected: US_OK for both; one cart line with quantity 5. */
static void test_cart_accumulates_repeated_sku(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 3));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_INT_EQ(5, cart.lines[0].quantity);
}

/* Requirement: accumulated quantity must fit in int.
 * Category: boundary. Input: existing quantity INT_MAX and addition 1.
 * Expected: US_ERR_RANGE; the existing cart line is unchanged. */
static void test_cart_rejects_repeated_quantity_overflow(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, INT_MAX));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_INT_EQ(INT_MAX, cart.lines[0].quantity);
}

/* Requirement: stock arithmetic must not exceed the int range.
 * Category: boundary. Input: stock INT_MAX and release quantity 1.
 * Expected: US_ERR_RANGE and unchanged stock without signed overflow. */
static void test_release_rejects_stock_overflow(void) {
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, INT_MAX));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_release(&product, 1));
    MT_ASSERT_INT_EQ(INT_MAX, product.stock);
}

/* Requirement: release rejects negative quantities without changing stock.
 * Category: malformed. Input: stock 5 and quantity -1.
 * Expected: US_ERR_ARGUMENT and stock remains 5. */
static void test_release_rejects_negative_quantity(void) {
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_release(&product, -1));
    MT_ASSERT_INT_EQ(5, product.stock);
}

/* Requirement: reserve a nonnegative amount up to the available stock.
 * Category: boundary. Input: stock 5, quantity 5.
 * Expected: US_OK and stock becomes 0. */
static void test_reserve_exact_stock(void) {
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_product_reserve(&product, 5));
    MT_ASSERT_INT_EQ(0, product.stock);
}

static void test_product_regular_initialization(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A-1", "Keyboard", 2000, 5));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_INT_EQ(2000, product.price_cents);
}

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

int main(void) {
    MT_RUN(test_cart_accumulates_repeated_sku);
    MT_RUN(test_cart_rejects_repeated_quantity_overflow);
    MT_RUN(test_release_rejects_stock_overflow);
    MT_RUN(test_release_rejects_negative_quantity);
    MT_RUN(test_reserve_exact_stock);
    MT_RUN(test_product_regular_initialization);
    MT_RUN(test_regular_cart_subtotal);
    MT_RUN(test_regular_total);
    return MT_RESULT();
}
