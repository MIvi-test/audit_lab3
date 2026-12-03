#include "minitest.h"
#include <limits.h>

#include "unishop/auth.h"
#include "unishop/order.h"
#include "unishop/storage.h"

/* Requirement: cart rejects new SKUs at full capacity without mutation.
 * Category: boundary. Input: 16 distinct products then a 17th.
 * Expected: US_ERR_RANGE, unchanged count, entries and adjacent guards. */
static void test_cart_rejects_new_sku_when_full(void) {
    struct { unsigned long before; us_cart_t cart; unsigned long after; } state = {0};
    us_product_t products[US_CART_MAX + 1] = {{0}};
    size_t i;
    char sku[US_SKU_MAX];
    state.before = 123456UL;
    state.after = 654321UL;
    for (i = 0; i < US_CART_MAX + 1; ++i) {
        MT_ASSERT_TRUE(snprintf(sku, sizeof(sku), "P%zu", i) > 0);
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&products[i], sku, "Item", 100, 5));
        if (i < US_CART_MAX) MT_ASSERT_INT_EQ(US_OK, us_cart_add(&state.cart, &products[i], 1));
    }
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_add(&state.cart, &products[US_CART_MAX], 1));
    MT_ASSERT_INT_EQ(US_CART_MAX, state.cart.count);
    MT_ASSERT_INT_EQ(123456UL, state.before);
    MT_ASSERT_INT_EQ(654321UL, state.after);
    for (i = 0; i < US_CART_MAX; ++i) {
        MT_ASSERT_TRUE(state.cart.lines[i].product == &products[i]);
        MT_ASSERT_INT_EQ(1, state.cart.lines[i].quantity);
    }
}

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

/* Requirement: initialize a valid product. Category: normal.
 * Input: SKU A-1, price 2000, stock 5. Expected: US_OK and the given fields. */
static void test_product_regular_initialization(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A-1", "Keyboard", 2000, 5));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_INT_EQ(2000, product.price_cents);
}

/* Requirement: subtotal adds unit price times quantity. Category: normal.
 * Input: 2 at 1000 cents and 1 at 500 cents. Expected: 2500 cents. */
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

/* Requirement: tax and delivery are included in the total. Category: normal.
 * Input: subtotal 1000 cents, 2000 basis points, no discount.
 * Expected: US_OK and a total of 1699 cents. */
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

/* Requirement: removing a line never reads beyond a full cart.
 * Category: boundary. Input: full cart, remove its final SKU.
 * Expected: US_OK, count decreases and all remaining lines stay intact. */
static void test_cart_remove_last_from_full_cart(void) {
    us_product_t products[US_CART_MAX] = {{0}};
    us_cart_t cart = {0};
    size_t i;
    char sku[32];
    for (i = 0; i < US_CART_MAX; ++i) {
        snprintf(sku, sizeof(sku), "P%zu", i);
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

/* Requirement: removing an absent SKU is idempotent. Category: state transition.
 * Input: a cart with A and B; remove A twice.
 * Expected: the first call succeeds; the repeated call reports absence;
 * B and its quantity remain unchanged after each call. */
static void test_cart_remove_is_idempotent(void) {
    us_product_t a, b;
    us_cart_t cart;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&a, "A", "A", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&b, "B", "B", 200, 5));
    us_cart_init(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &a, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &b, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_remove(&cart, "A"));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &b);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(US_ERR_NOT_FOUND, us_cart_remove(&cart, "A"));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &b);
    MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
}

/* Requirement: SAVE10 applies from 10000 cents inclusive. Category: boundary.
 * Input: subtotal 10000, SAVE10, no VIP or tax.
 * Expected: US_OK, discount 1000 and total 9000. */
static void test_save10_inclusive_threshold(void) {
    us_product_t product;
    us_cart_t cart;
    us_price_t price;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 10000, 1));
    us_cart_init(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "SAVE10", 0, 0, &price));
    MT_ASSERT_INT_EQ(10000, price.subtotal);
    MT_ASSERT_INT_EQ(1000, price.discount);
    MT_ASSERT_INT_EQ(9000, price.total);
}

/* Requirement: FIXED5 does not reduce the price below zero. Category: boundary.
 * Input: subtotal 300 cents, FIXED5, no VIP or tax.
 * Expected: US_OK, discount 300, zero discounted price and total 499 with delivery. */
static void test_fixed5_clamps_discount_to_subtotal(void) {
    us_product_t product;
    us_cart_t cart;
    us_price_t price;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 300, 1));
    us_cart_init(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "FIXED5", 0, 0, &price));
    MT_ASSERT_INT_EQ(300, price.subtotal);
    MT_ASSERT_INT_EQ(300, price.discount);
    MT_ASSERT_INT_EQ(499, price.shipping);
    MT_ASSERT_INT_EQ(499, price.total);
}

/* Requirement: tax rate is between 0 and 10000 basis points inclusive.
 * Category: boundary/negative. Input: valid empty cart and rate -1.
 * Expected: US_ERR_ARGUMENT and output remains unchanged. */
static void test_negative_tax_rate_rejected(void) {
    us_cart_t cart = {0};
    us_price_t price = {1, 2, 3, 4, 5};
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_calculate_total(&cart, NULL, 0, -1, &price));
    MT_ASSERT_INT_EQ(1, price.subtotal);
    MT_ASSERT_INT_EQ(2, price.discount);
    MT_ASSERT_INT_EQ(3, price.tax);
    MT_ASSERT_INT_EQ(4, price.shipping);
    MT_ASSERT_INT_EQ(5, price.total);
}

/* Requirement: delivery is free from 5000 cents after discounts inclusive.
 * Category: boundary. Input: subtotal 5000, no discounts or tax.
 * Expected: US_OK, shipping 0 and total 5000. */
static void test_free_shipping_inclusive_threshold(void) {
    us_product_t product;
    us_cart_t cart = {0};
    us_price_t price;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 5000, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_INT_EQ(0, price.shipping);
    MT_ASSERT_INT_EQ(5000, price.total);
}

/* Requirement: VIP discount is applied after the coupon. Category: normal.
 * Input: subtotal 10000, SAVE10, VIP enabled, tax 0.
 * Expected: discount 1000 + 450, shipping 0, total 8550. */
static void test_vip_discount_after_coupon(void) {
    us_product_t product;
    us_cart_t cart = {0};
    us_price_t price;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 10000, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "SAVE10", 1, 0, &price));
    MT_ASSERT_INT_EQ(1450, price.discount);
    MT_ASSERT_INT_EQ(0, price.shipping);
    MT_ASSERT_INT_EQ(8550, price.total);
}

/* Requirement: tax is calculated after discounts. Category: normal.
 * Input: subtotal 10000, FIXED5, no VIP, tax 1000 basis points.
 * Expected: discount 500, tax 950, free shipping and total 10450. */
static void test_tax_is_calculated_after_coupon(void) {
    us_product_t product;
    us_cart_t cart = {0};
    us_price_t price;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 10000, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "FIXED5", 0, 1000, &price));
    MT_ASSERT_INT_EQ(500, price.discount);
    MT_ASSERT_INT_EQ(950, price.tax);
    MT_ASSERT_INT_EQ(10450, price.total);
}

/* Requirement: percentage amounts use half-up rounding. Category: boundary.
 * Cases: SAVE10 on 10005, VIP on 10 and 10% tax on 5 cents.
 * Expected: rounded respective amounts 1001, 1 and 1 cent. */
static void test_percentage_half_up_rounding(void) {
    us_product_t product;
    us_cart_t cart = {0};
    us_price_t price;
    /* Coupon: 10005 / 10 = 1000.5, rounded to 1001. */
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 10005, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "SAVE10", 0, 0, &price));
    MT_ASSERT_INT_EQ(1001, price.discount);
    /* VIP: 10 / 20 = 0.5, rounded to 1. */
    product.price_cents = 10;
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 1, 0, &price));
    MT_ASSERT_INT_EQ(1, price.discount);
    /* Tax: 5 * 1000 / 10000 = 0.5, rounded to 1. */
    product.price_cents = 5;
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 1000, &price));
    MT_ASSERT_INT_EQ(1, price.tax);
}

/* Requirement: price calculations preserve valid int64_t amounts.
 * Category: boundary. Input: one product costing 3000000000 cents.
 * Expected: cart subtotal is exactly 3000000000 cents. */
static void test_cart_subtotal_exceeds_int_range(void) {
    us_product_t product;
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", INT64_C(3000000000), 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(INT64_C(3000000000), us_cart_subtotal(&cart));
}

/* Requirement: intermediate price arithmetic does not overflow int64_t.
 * Category: boundary. Input: price INT64_MAX and quantity 2.
 * Expected: US_ERR_RANGE, with no change to the output price. */
static void test_price_rejects_subtotal_overflow(void) {
    us_product_t product;
    us_product_t other;
    us_cart_t cart = {0};
    us_price_t price = {1, 2, 3, 4, 5};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", INT64_MAX, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_INT_EQ(1, price.subtotal);
    MT_ASSERT_INT_EQ(2, price.discount);
    MT_ASSERT_INT_EQ(3, price.tax);
    MT_ASSERT_INT_EQ(4, price.shipping);
    MT_ASSERT_INT_EQ(5, price.total);
    /* Addition boundary: INT64_MAX + 1 must also be rejected. */
    us_cart_clear(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&other, "B", "Other", 1, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &other, 1));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_INT_EQ(1, price.subtotal);
}

/* Requirement: final price arithmetic cannot overflow int64_t.
 * Category: boundary. Input: subtotal INT64_MAX and 100% tax.
 * Expected: US_ERR_RANGE; the output is unchanged. */
static void test_price_rejects_final_total_overflow(void) {
    us_product_t product;
    us_cart_t cart = {0};
    us_price_t price = {1, 2, 3, 4, 5};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", INT64_MAX, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_calculate_total(&cart, NULL, 0, 10000, &price));
    MT_ASSERT_INT_EQ(1, price.subtotal);
    MT_ASSERT_INT_EQ(2, price.discount);
    MT_ASSERT_INT_EQ(3, price.tax);
    MT_ASSERT_INT_EQ(4, price.shipping);
    MT_ASSERT_INT_EQ(5, price.total);
}

/* Requirement: a user can register and sign in with valid credentials.
 * Category: normal. Input: one dummy user, then repeat registration.
 * Expected: US_OK on registration and login, US_ERR_STATE on a duplicate. */
static void test_auth_registers_and_signs_in(void) {
    us_auth_t auth = {0};
    us_auth_init(&auth);
    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "student", "example123", "sample@example.test"));
    MT_ASSERT_INT_EQ(US_ERR_STATE,
                     us_auth_register(&auth, "student", "different123", "other@example.test"));
    MT_ASSERT_INT_EQ(1, auth.count);
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "student", "example123", 10));
}

/* Requirement: a valid reset can update a password. Category: normal.
 * Input: dummy account and its issued token during the validity period.
 * Expected: US_OK from issue, reset and login with the new password. */
static void test_auth_resets_registered_password(void) {
    us_auth_t auth = {0};
    char token[US_TOKEN_MAX] = {0};

    MT_ASSERT_INT_EQ(US_OK, us_auth_register(&auth, "student", "example123", "sample@example.test"));
    MT_ASSERT_INT_EQ(US_OK, us_auth_issue_reset(&auth, "student", 30, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_OK, us_auth_reset_password(&auth, "student", token, "updated123", 31));
    MT_ASSERT_INT_EQ(US_OK, us_auth_login(&auth, "student", "updated123", 32));
}

/* Requirement: unknown users cannot sign in or request a reset.
 * Category: negative. Input: empty auth store and a dummy username.
 * Expected: US_ERR_AUTH or US_ERR_NOT_FOUND and no account or token change. */
static void test_auth_rejects_unknown_user(void) {
    us_auth_t auth = {0};
    char token[US_TOKEN_MAX] = "unchanged";

    MT_ASSERT_INT_EQ(US_ERR_AUTH, us_auth_login(&auth, "unknown", "example123", 10));
    MT_ASSERT_INT_EQ(US_ERR_NOT_FOUND,
                     us_auth_issue_reset(&auth, "unknown", 10, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_AUTH,
                     us_auth_reset_password(&auth, "unknown", "dummy", "updated123", 11));
    MT_ASSERT_STR_EQ("unchanged", token);
    MT_ASSERT_INT_EQ(0, auth.count);
}

/* Requirement: auth routines validate their mandatory pointers.
 * Category: negative. Input: one missing argument per call on an empty store.
 * Expected: US_ERR_ARGUMENT, with the auth store and output token unchanged. */
static void test_auth_rejects_missing_arguments(void) {
    us_auth_t auth = {0};
    char token[US_TOKEN_MAX] = "unchanged";

    us_auth_init(NULL);
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(NULL, "user", "dummy1234", "user@example.test"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, NULL, "dummy1234", "user@example.test"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "user", NULL, "user@example.test"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_register(&auth, "user", "dummy1234", NULL));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_login(NULL, "user", "dummy1234", 10));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_login(&auth, NULL, "dummy1234", 10));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_login(&auth, "user", NULL, 10));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_issue_reset(NULL, "user", 10, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_issue_reset(&auth, NULL, 10, token, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_issue_reset(&auth, "user", 10, NULL, sizeof(token)));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(NULL, "user", token, "updated123", 10));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(&auth, NULL, token, "updated123", 10));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(&auth, "user", NULL, "updated123", 10));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_auth_reset_password(&auth, "user", token, NULL, 10));
    MT_ASSERT_STR_EQ("unchanged", token);
    MT_ASSERT_INT_EQ(0, auth.count);
}

/* Requirement: product and cart reject invalid arguments before changing state.
 * Category: malformed. Input: a negative stock or quantity and required NULL
 * arguments. Expected: US_ERR_ARGUMENT or a zero subtotal, unchanged objects. */
static void test_product_and_cart_reject_invalid_arguments(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", 500, 7));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(NULL, "B", "B", 900, 2));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, NULL, "B", 900, 2));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, "B", NULL, 900, 2));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_init(&product, "B", "B", 900, -1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_reserve(NULL, 1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_reserve(&product, -1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_release(NULL, 1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(NULL, &product, 1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(&cart, NULL, 1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_add(&cart, &product, -1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_remove(NULL, "A"));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_cart_remove(&cart, NULL));
    MT_ASSERT_INT_EQ(0, us_cart_subtotal(NULL));
    MT_ASSERT_INT_EQ(0, cart.count);
    MT_ASSERT_INT_EQ(7, product.stock);
    MT_ASSERT_STR_EQ("A", product.sku);
}

int main(void) {
    MT_RUN(test_auth_registers_and_signs_in);
    MT_RUN(test_auth_resets_registered_password);
    MT_RUN(test_auth_rejects_unknown_user);
    MT_RUN(test_auth_rejects_missing_arguments);
    MT_RUN(test_product_and_cart_reject_invalid_arguments);
    MT_RUN(test_price_rejects_final_total_overflow);
    MT_RUN(test_price_rejects_subtotal_overflow);
    MT_RUN(test_cart_subtotal_exceeds_int_range);
    MT_RUN(test_percentage_half_up_rounding);
    MT_RUN(test_tax_is_calculated_after_coupon);
    MT_RUN(test_vip_discount_after_coupon);
    MT_RUN(test_free_shipping_inclusive_threshold);
    MT_RUN(test_negative_tax_rate_rejected);
    MT_RUN(test_fixed5_clamps_discount_to_subtotal);
    MT_RUN(test_save10_inclusive_threshold);
    MT_RUN(test_cart_remove_is_idempotent);
    MT_RUN(test_cart_remove_last_from_full_cart);
    MT_RUN(test_cart_rejects_new_sku_when_full);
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
