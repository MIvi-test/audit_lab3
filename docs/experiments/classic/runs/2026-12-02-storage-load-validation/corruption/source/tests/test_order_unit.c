#include "minitest.h"
#include "unishop/order.h"

/* Test doubles isolate order logic from inventory, pricing and cart modules. */
static int price_status;
static int releases;
int us_product_reserve(us_product_t *product, int quantity) {
    if (product->stock < quantity) return US_ERR_STOCK;
    product->stock -= quantity;
    return US_OK;
}
int us_product_release(us_product_t *product, int quantity) {
    ++releases;
    product->stock += quantity;
    return US_OK;
}
int us_calculate_total(const us_cart_t *cart, const char *coupon, int vip,
                       int tax_basis_points, us_price_t *out) {
    (void)cart; (void)coupon; (void)vip; (void)tax_basis_points;
    if (price_status != US_OK) return price_status;
    *out = (us_price_t){100, 0, 0, 0, 100};
    return US_OK;
}
void us_cart_clear(us_cart_t *cart) { cart->count = 0; }

/* Requirement: creation reserves goods, snapshots the cart and initializes NEW.
 * Category: module/normal and transition. Input: one available product.
 * Expected: US_OK, stock reduced, cart emptied, order snapshot and price set;
 * cancellation restores stock and changes state to CANCELLED. */
static void test_order_unit_create_and_cancel(void) {
    us_product_t product = {.stock = 3};
    us_cart_t cart = {.lines = {{&product, 2}}, .count = 1};
    us_order_t order = {0};
    price_status = US_OK;
    releases = 0;
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 42, "alice", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(1, product.stock);
    MT_ASSERT_INT_EQ(0, cart.count);
    MT_ASSERT_INT_EQ(42, order.id);
    MT_ASSERT_STR_EQ("alice", order.username);
    MT_ASSERT_INT_EQ(US_ORDER_NEW, order.status);
    MT_ASSERT_INT_EQ(1, order.cart.count);
    MT_ASSERT_TRUE(order.cart.lines[0].product == &product);
    MT_ASSERT_INT_EQ(2, order.cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(100, order.price.total);
    MT_ASSERT_INT_EQ(US_OK, us_order_cancel(&order));
    MT_ASSERT_INT_EQ(3, product.stock);
    MT_ASSERT_INT_EQ(1, releases);
    MT_ASSERT_INT_EQ(US_ORDER_CANCELLED, order.status);
}

/* Requirement: failures during creation restore previous reservations.
 * Category: module/failure, table. Input: unavailable second product or
 * pricing failure. Expected: error, both stocks and the original cart intact. */
static void test_order_unit_creation_rolls_back(void) {
    static const struct { int second_stock; int pricing; int expected; int release_count; } cases[] = {
        /* Reserve fails on second item. */ {0, US_OK, US_ERR_STOCK, 1},
        /* Pricing fails after both reservations. */ {3, US_ERR_RANGE, US_ERR_RANGE, 2}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t first = {.stock = 3}, second = {.stock = cases[i].second_stock};
        us_cart_t cart = {.lines = {{&first, 1}, {&second, 1}}, .count = 2};
        us_order_t order = {.id = 77};
        price_status = cases[i].pricing;
        releases = 0;
        MT_ASSERT_INT_EQ(cases[i].expected, us_order_create(&order, 42, "alice", &cart, NULL, 0, 0));
        MT_ASSERT_INT_EQ(3, first.stock);
        MT_ASSERT_INT_EQ(cases[i].second_stock, second.stock);
        MT_ASSERT_INT_EQ(cases[i].release_count, releases);
        MT_ASSERT_INT_EQ(2, cart.count);
        MT_ASSERT_INT_EQ(77, order.id);
    }
}

/* Requirement: invalid creation arguments leave order and cart unchanged.
 * Category: module/negative and boundary. Input: NULL arguments and username
 * too long for the order. Expected: argument/range error and no reservation. */
static void test_order_unit_rejects_bad_creation(void) {
    us_cart_t cart = {0};
    us_order_t order = {.id = 77};
    char name[US_USER_MAX + 1];
    memset(name, 'a', sizeof(name));
    name[US_USER_MAX] = '\0';
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_create(NULL, 1, "a", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_create(&order, 1, NULL, &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_create(&order, 1, "a", NULL, NULL, 0, 0));
    MT_ASSERT_INT_EQ(US_ERR_RANGE, us_order_create(&order, 1, name, &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(77, order.id);
    MT_ASSERT_INT_EQ(0, cart.count);
}

int main(void) {
    MT_RUN_UNIT(test_order_unit_create_and_cancel);
    MT_RUN_UNIT(test_order_unit_creation_rolls_back);
    MT_RUN_UNIT(test_order_unit_rejects_bad_creation);
    return MT_RESULT();
}
