#include "minitest.h"
#include "unishop/pricing.h"
#include <stdlib.h>

/* Test double: pricing is exercised without the cart implementation. */
static int64_t supplied_subtotal;
int64_t us_cart_subtotal(const us_cart_t *cart) {
    (void)cart;
    return supplied_subtotal;
}

/* Requirement: SAVE10 starts at 10000 and shipping at 5000 after discount.
 * Category: module/boundary, table. Input: subtotal and coupon in each case.
 * Expected: US_OK and the exact discount and shipping. */
static void test_pricing_unit_coupon_and_shipping_boundaries(void) {
    static const struct { int64_t subtotal; const char *coupon; int64_t discount; int64_t shipping; } cases[] = {
        /* Below SAVE10 threshold; shipping remains free. */ {9999, "SAVE10", 0, 0},
        /* At SAVE10 threshold; 10% discount. */ {10000, "SAVE10", 1000, 0},
        /* FIXED5 leaves 4999; shipping applies. */ {5499, "FIXED5", 500, 499},
        /* FIXED5 leaves 5000; free shipping. */ {5500, "FIXED5", 500, 0},
        /* FIXED5 cannot make the price negative. */ {100, "FIXED5", 100, 499}
    };
    us_cart_t cart = {0};
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_price_t price = {0};
        supplied_subtotal = cases[i].subtotal;
        MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, cases[i].coupon, 0, 0, &price));
        MT_ASSERT_TRUE(price.subtotal == cases[i].subtotal);
        MT_ASSERT_TRUE(price.discount == cases[i].discount);
        MT_ASSERT_TRUE(price.shipping == cases[i].shipping);
        MT_ASSERT_TRUE(price.total == cases[i].subtotal - cases[i].discount + cases[i].shipping);
    }
}

/* Requirement: VIP applies after coupon and tax uses half-up rounding.
 * Category: module/normal and boundary. Input: 10000 with SAVE10 and VIP,
 * then 5 cents at 10% tax. Expected: discount 1450 and tax 1 respectively. */
static void test_pricing_unit_vip_and_tax(void) {
    us_cart_t cart = {0};
    us_price_t price = {0};
    supplied_subtotal = 10000;
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, "SAVE10", 1, 0, &price));
    MT_ASSERT_TRUE(price.discount == 1450 && price.total == 8550);
    supplied_subtotal = 5;
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 1000, &price));
    MT_ASSERT_TRUE(price.tax == 1 && price.total == 505);
}

/* Requirement: bad arguments and subtotal overflow do not mutate output.
 * Category: module/negative. Input: NULL pointers, invalid tax rates and
 * a test double returning US_ERR_RANGE. Expected: matching error and unchanged output. */
static void test_pricing_unit_rejects_bad_inputs(void) {
    us_cart_t cart = {0};
    us_price_t price = {1, 2, 3, 4, 5}, before = price;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_calculate_total(NULL, NULL, 0, 0, &price));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_calculate_total(&cart, NULL, 0, 0, NULL));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_calculate_total(&cart, NULL, 0, -1, &price));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_calculate_total(&cart, NULL, 0, 10001, &price));
    supplied_subtotal = US_ERR_RANGE;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_TRUE(memcmp(&price, &before, sizeof(price)) == 0);
}

/* Requirement: final arithmetic must remain within int64_t.
 * Category: module/boundary. Input: INT64_MAX subtotal and 100% tax.
 * Expected: US_ERR_RANGE and unchanged output. */
static void test_pricing_unit_rejects_total_overflow(void) {
    us_cart_t cart = {0};
    us_price_t price = {1, 2, 3, 4, 5}, before = price;
    supplied_subtotal = INT64_MAX;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_calculate_total(&cart, NULL, 0, 10000, &price));
    MT_ASSERT_TRUE(memcmp(&price, &before, sizeof(price)) == 0);
}

/* Requirement: a representable total at the int64_t limit is accepted.
 * Category: module/boundary. Input: subtotal INT64_MAX, no coupon or tax.
 * Expected: US_OK, zero tax and shipping, and total INT64_MAX. */
static void test_pricing_unit_accepts_maximum_total(void) {
    us_cart_t cart = {0};
    us_price_t price = {0};
    supplied_subtotal = INT64_MAX;
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_TRUE(price.subtotal == INT64_MAX && price.discount == 0);
    MT_ASSERT_TRUE(price.tax == 0 && price.shipping == 0 && price.total == INT64_MAX);
}

/* Requirement: an ordinary order without coupon has the quoted subtotal.
 * Category: module/normal. Input: subtotal 10000, no discount or tax.
 * Expected: US_OK and 10000 cents total. This deliberately small starting
 * suite is also used to measure the effect of the boundary tests below. */
static void test_pricing_unit_regular_price(void) {
    us_cart_t cart = {0};
    us_price_t price = {0};
    supplied_subtotal = 10000;
    MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, NULL, 0, 0, &price));
    MT_ASSERT_INT_EQ(10000, price.total);
}

int main(void) {
    MT_RUN_UNIT(test_pricing_unit_regular_price);
    if (getenv("UNISHOP_MUTATION_BASELINE")) return MT_RESULT();
    MT_RUN_UNIT(test_pricing_unit_coupon_and_shipping_boundaries);
    MT_RUN_UNIT(test_pricing_unit_vip_and_tax);
    MT_RUN_UNIT(test_pricing_unit_rejects_bad_inputs);
    MT_RUN_UNIT(test_pricing_unit_rejects_total_overflow);
    MT_RUN_UNIT(test_pricing_unit_accepts_maximum_total);
    return MT_RESULT();
}
