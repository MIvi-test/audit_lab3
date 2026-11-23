#include "minitest.h"

#include <limits.h>

#include "unishop/order.h"
#include "unishop/storage.h"

/* Requirement: initialize valid product. Category: normal.
 * Input: A-1, Keyboard, price=2000, stock=5.
 * Expected: US_OK; SKU and price match the input. */
static void test_product_regular_initialization(void) {
    us_product_t product;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A-1", "Keyboard", 2000, 5));
    MT_ASSERT_STR_EQ("A-1", product.sku);
    MT_ASSERT_INT_EQ(2000, product.price_cents);
}

/* Requirement: subtotal sums product price times quantity. Category: normal.
 * Input: 2*1000 + 1*500. Expected: subtotal=2500. */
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

/* Requirement: tax and shipping for a regular cart. Category: normal.
 * Input: subtotal=1000, tax=2000 bps, no discounts.
 * Expected: US_OK; total=1699. */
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

/* Requirement: STOCK-01, C-007/C-008/C-009; reserve nonnegative quantity
 * no greater than stock. Category: normal/boundary/malformed, table T02.
 * Inputs: independently initialized products and quantities below.
 * Expected: exact status and remaining stock; rejection preserves product. */
static void test_product_reserve_boundaries(void) {
    static const struct {
        int stock;
        int quantity;
        int expected_status;
        int expected_stock;
    } cases[] = {
        /* Normal: stock=5, quantity=2; US_OK, stock=3. */
        {5, 2, US_OK, 3},
        /* Boundary: stock=5, quantity=5; US_OK, stock=0. */
        {5, 5, US_OK, 0},
        /* Boundary: stock=0, quantity=0; US_OK, stock=0. */
        {0, 0, US_OK, 0},
        /* Boundary: stock=5, quantity=6; US_ERR_STOCK, unchanged. */
        {5, 6, US_ERR_STOCK, 5},
        /* Malformed: stock=5, quantity=-1; US_ERR_ARGUMENT, unchanged. */
        {5, -1, US_ERR_ARGUMENT, 5}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t product = {0};
        us_product_t before;
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100,
                                               cases[i].stock));
        before = product;
        MT_ASSERT_INT_EQ(cases[i].expected_status,
                         us_product_reserve(&product, cases[i].quantity));
        MT_ASSERT_INT_EQ(cases[i].expected_stock, product.stock);
        if (cases[i].expected_status != US_OK) {
            MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
        }
    }
}

/* Requirement: STOCK-01, C-010; release must reject negative quantity.
 * Category: malformed. Input: product with stock 5, quantity -1.
 * Expected: US_ERR_ARGUMENT; product remains unchanged. */
static void test_product_release_rejects_negative_quantity(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 5));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_product_release(&product, -1));
    MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
}

/* Requirement: STOCK-01, C-011; released stock must remain representable.
 * Category: boundary. Input: stock INT_MAX, release quantity 1.
 * Expected: US_ERR_RANGE; product remains unchanged and no overflow occurs. */
static void test_product_release_rejects_stock_overflow(void) {
    us_product_t product = {0};
    us_product_t before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, INT_MAX));
    before = product;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_product_release(&product, 1));
    MT_ASSERT_TRUE(memcmp(&before, &product, sizeof(product)) == 0);
}

/* Requirement: CART-01, C-013; repeated SKU increases its quantity.
 * Category: normal. Input: product A added with quantities 2 and 3.
 * Expected: both calls return US_OK; one line retains the product with quantity 5. */
static void test_cart_accumulates_existing_sku(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 10));
    us_cart_init(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 3));
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_TRUE(cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(5, cart.lines[0].quantity);
}

/* Requirement: CART-01; accumulating quantities must remain representable.
 * Category: boundary. Input: quantity INT_MAX followed by quantity 1.
 * Expected: US_ERR_RANGE; cart and product remain unchanged. */
static void test_cart_rejects_quantity_overflow(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_cart_t before;
    us_product_t product_before;
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "Item", 100, 10));
    us_cart_init(&cart);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, INT_MAX));
    before = cart;
    product_before = product;
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_cart_add(&cart, &product, 1));
    MT_ASSERT_TRUE(memcmp(&before, &cart, sizeof(cart)) == 0);
    MT_ASSERT_TRUE(memcmp(&product_before, &product, sizeof(product)) == 0);
}

int main(void) {
    MT_RUN(test_product_regular_initialization);
    MT_RUN(test_regular_cart_subtotal);
    MT_RUN(test_regular_total);
    MT_RUN(test_product_reserve_boundaries);
    MT_RUN(test_product_release_rejects_negative_quantity);
    MT_RUN(test_product_release_rejects_stock_overflow);
    MT_RUN(test_cart_accumulates_existing_sku);
    MT_RUN(test_cart_rejects_quantity_overflow);
    return MT_RESULT();
}
