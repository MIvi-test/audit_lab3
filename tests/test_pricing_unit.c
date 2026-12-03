#include "minitest.h"

#include "unishop/pricing.h"

typedef struct {
    int64_t subtotal;
    const char *coupon;
    int vip;
    int tax_basis_points;
    us_price_t expected;
} price_case_t;

static void check_prices(const price_case_t *cases, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const price_case_t *entry = &cases[i];
        us_product_t product = {0};
        us_cart_t cart = {0};
        us_price_t price = {0};

        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", entry->subtotal, 1));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
        MT_ASSERT_INT_EQ(US_OK, us_calculate_total(&cart, entry->coupon, entry->vip,
                                                 entry->tax_basis_points, &price));
        MT_ASSERT_INT_EQ(entry->subtotal, price.subtotal);
        MT_ASSERT_INT_EQ(entry->expected.discount, price.discount);
        MT_ASSERT_INT_EQ(entry->expected.tax, price.tax);
        MT_ASSERT_INT_EQ(entry->expected.shipping, price.shipping);
        MT_ASSERT_INT_EQ(entry->expected.total, price.total);
    }
}

/* Requirement: SAVE10 starts at 10000 cents. Category: boundary.
 * Input: subtotals at threshold ±1 cent. Expected: US_OK and the listed totals. */
static void test_save10_threshold_table(void) {
    static const price_case_t cases[] = {
        /* 9999 is ineligible; no discount and free shipping. */
        {9999, "SAVE10", 0, 0, {.total = 9999}},
        /* 10000 is eligible; 1000 cents off. */
        {10000, "SAVE10", 0, 0, {.discount = 1000, .total = 9000}},
        /* 10001 is eligible; its discount rounds down to 1000 cents. */
        {10001, "SAVE10", 0, 0, {.discount = 1000, .total = 9001}},
    };
    check_prices(cases, sizeof(cases) / sizeof(cases[0]));
}

/* Requirement: FIXED5 is capped at the subtotal. Category: boundary.
 * Input: zero and subtotals near 500 cents.
 * Expected: US_OK and a nonnegative amount. */
static void test_fixed5_amount_table(void) {
    static const price_case_t cases[] = {
        /* Zero is a valid subtotal; only shipping is due. */
        {0, "FIXED5", 0, 0, {.shipping = 499, .total = 499}},
        /* Cap discount at 499; only shipping remains. */
        {499, "FIXED5", 0, 0, {.discount = 499, .shipping = 499, .total = 499}},
        /* Discount equals the 500-cent subtotal; only shipping remains. */
        {500, "FIXED5", 0, 0, {.discount = 500, .shipping = 499, .total = 499}},
        /* Discount stays 500; charge one cent plus shipping. */
        {501, "FIXED5", 0, 0, {.discount = 500, .shipping = 499, .total = 500}},
    };
    check_prices(cases, sizeof(cases) / sizeof(cases[0]));
}

/* Requirement: free shipping starts at 5000 cents after discounts.
 * Category: boundary. Input: FIXED5 changes eligibility near that threshold,
 * plus a subtotal at the maximum representable total.
 * Expected: US_OK and delivery charged only below the threshold. */
static void test_shipping_after_discount_table(void) {
    static const price_case_t cases[] = {
        /* 4999 after discount; add 499 cents shipping. */
        {5499, "FIXED5", 0, 0, {.discount = 500, .shipping = 499, .total = 5498}},
        /* 5000 after discount; shipping is free. */
        {5500, "FIXED5", 0, 0, {.discount = 500, .total = 5000}},
        /* 5001 after discount; shipping is free. */
        {5501, "FIXED5", 0, 0, {.discount = 500, .total = 5001}},
        /* INT64_MAX fits exactly when there is no tax or delivery charge. */
        {INT64_MAX, NULL, 0, 0, {.total = INT64_MAX}},
    };
    check_prices(cases, sizeof(cases) / sizeof(cases[0]));
}

/* Requirement: VIP applies to the balance after the coupon. Category: normal.
 * Input: the same eligible subtotal without and with VIP.
 * Expected: US_OK, with 5% of the discounted balance off for VIP. */
static void test_vip_after_save10_table(void) {
    static const price_case_t cases[] = {
        /* Non-VIP gets the 1000-cent coupon discount only. */
        {10000, "SAVE10", 0, 0, {.discount = 1000, .total = 9000}},
        /* VIP takes another 450 cents from the 9000-cent balance. */
        {10000, "SAVE10", 1, 0, {.discount = 1450, .total = 8550}},
    };
    check_prices(cases, sizeof(cases) / sizeof(cases[0]));
}

/* Requirement: tax accepts 0 through 10000 basis points and follows discounts.
 * Category: boundary. Input: both endpoints with FIXED5.
 * Expected: US_OK and tax calculated from 5000 cents. */
static void test_tax_endpoints_table(void) {
    static const price_case_t cases[] = {
        /* At 0 basis points, only the discounted balance is due. */
        {5500, "FIXED5", 0, 0, {.discount = 500, .total = 5000}},
        /* At 10000 basis points, tax equals the discounted balance. */
        {5500, "FIXED5", 0, 10000, {.discount = 500, .tax = 5000, .total = 10000}},
    };
    check_prices(cases, sizeof(cases) / sizeof(cases[0]));
}

/* Requirement: half-up rounding applies to VIP percentage amounts.
 * Category: boundary. Input: VIP on amounts around a half-cent discount.
 * Expected: US_OK and discount changes from zero to one cent. */
static void test_vip_rounding_table(void) {
    static const price_case_t cases[] = {
        /* 5% of 9 is 0.45, rounded to zero. */
        {9, NULL, 1, 0, {.shipping = 499, .total = 508}},
        /* 5% of 10 is 0.50, rounded to one cent. */
        {10, NULL, 1, 0, {.discount = 1, .shipping = 499, .total = 508}},
        /* 5% of 11 is 0.55, rounded to one cent. */
        {11, NULL, 1, 0, {.discount = 1, .shipping = 499, .total = 509}},
    };
    check_prices(cases, sizeof(cases) / sizeof(cases[0]));
}

/* Requirement: half-up rounding applies to sales tax. Category: boundary.
 * Input: 10% tax with raw tax around half a cent.
 * Expected: US_OK and tax changes from zero to one cent. */
static void test_tax_rounding_table(void) {
    static const price_case_t cases[] = {
        /* 0.4 cents of raw tax rounds to zero. */
        {4, NULL, 0, 1000, {.shipping = 499, .total = 503}},
        /* 0.5 cents of raw tax rounds up to one. */
        {5, NULL, 0, 1000, {.tax = 1, .shipping = 499, .total = 505}},
        /* 0.6 cents of raw tax rounds to one. */
        {6, NULL, 0, 1000, {.tax = 1, .shipping = 499, .total = 506}},
    };
    check_prices(cases, sizeof(cases) / sizeof(cases[0]));
}

int main(void) {
    MT_RUN(test_save10_threshold_table);
    MT_RUN(test_fixed5_amount_table);
    MT_RUN(test_shipping_after_discount_table);
    MT_RUN(test_vip_after_save10_table);
    MT_RUN(test_tax_endpoints_table);
    MT_RUN(test_vip_rounding_table);
    MT_RUN(test_tax_rounding_table);
    return MT_RESULT();
}
