#include "minitest.h"

#include "unishop/order.h"

/* Requirement: failed checkout leaves the reservation and caller objects intact.
 * Category: failure injection/boundary. Input: two lines, with a different
 * controlled failure in each case.
 * Expected: the specific error, no stock change, and unchanged cart and order. */
static void test_checkout_rolls_back_reservations(void) {
    static const struct {
        int second_stock;
        int tax_basis_points;
        int expected_status;
    } cases[] = {
        /* Insufficient stock on the second line returns US_ERR_STOCK.
         * The successfully reserved first line is restored. */
        {1, 0, US_ERR_STOCK},
        /* Both lines can be reserved, but out-of-range tax returns
         * US_ERR_ARGUMENT and restores stock for both products. */
        {3, 10001, US_ERR_ARGUMENT},
    };

    /* Check every failure case even if a different case fails. */
    int observed_first_stock[sizeof(cases) / sizeof(cases[0])];
    int observed_second_stock[sizeof(cases) / sizeof(cases[0])];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        us_product_t first = {0};
        us_product_t second = {0};
        us_cart_t cart = {0};
        us_order_t order = {.id = 17, .price = {.total = 123}, .status = US_ORDER_PAID};

        MT_ASSERT_INT_EQ(US_OK, us_product_init(&first, "A", "A", 500, 5));
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&second, "B", "B", 500, cases[i].second_stock));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &first, 2));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &second, 2));
        MT_ASSERT_INT_EQ(cases[i].expected_status,
                         us_order_create(&order, 18, "student", &cart, NULL, 0,
                                         cases[i].tax_basis_points));
        MT_ASSERT_INT_EQ(2, cart.count);
        MT_ASSERT_TRUE(cart.lines[0].product == &first);
        MT_ASSERT_TRUE(cart.lines[1].product == &second);
        MT_ASSERT_INT_EQ(2, cart.lines[0].quantity);
        MT_ASSERT_INT_EQ(2, cart.lines[1].quantity);
        MT_ASSERT_INT_EQ(17, order.id);
        MT_ASSERT_INT_EQ(123, order.price.total);
        MT_ASSERT_INT_EQ(US_ORDER_PAID, order.status);
        observed_first_stock[i] = first.stock;
        observed_second_stock[i] = second.stock;
    }

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        MT_ASSERT_INT_EQ(5, observed_first_stock[i]);
        MT_ASSERT_INT_EQ(cases[i].second_stock, observed_second_stock[i]);
    }
}

/* Requirement: guard all order transitions, preserving rejected orders.
 * Category: state transition. Input: every operation in each of four states,
 * with two reserved cart lines. Expected: only the three specified state
 * changes succeed, and only successful cancellation restores stock. */
static void test_order_transition_matrix(void) {
    static const struct {
        int (*operation)(us_order_t *);
        us_order_status_t initial;
        int expected_result;
        us_order_status_t expected_state;
        int expected_first_stock;
        int expected_second_stock;
    } cases[] = {
        /* Paying NEW succeeds and retains both reservations. */
        {us_order_pay, US_ORDER_NEW, US_OK, US_ORDER_PAID, 3, 4},
        /* Paying PAID is rejected with state and stock unchanged. */
        {us_order_pay, US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID, 3, 4},
        /* Paying SHIPPED is rejected with state and stock unchanged. */
        {us_order_pay, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED, 3, 4},
        /* Paying CANCELLED is rejected and leaves the released stock intact. */
        {us_order_pay, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED, 5, 7},
        /* Shipping NEW is rejected with state and stock unchanged. */
        {us_order_ship, US_ORDER_NEW, US_ERR_STATE, US_ORDER_NEW, 3, 4},
        /* Shipping PAID succeeds and retains both reservations. */
        {us_order_ship, US_ORDER_PAID, US_OK, US_ORDER_SHIPPED, 3, 4},
        /* Shipping SHIPPED is rejected with state and stock unchanged. */
        {us_order_ship, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED, 3, 4},
        /* Shipping CANCELLED is rejected and leaves released stock intact. */
        {us_order_ship, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED, 5, 7},
        /* Cancelling NEW succeeds and restores both reservations. */
        {us_order_cancel, US_ORDER_NEW, US_OK, US_ORDER_CANCELLED, 5, 7},
        /* Cancelling PAID is rejected with state and stock unchanged. */
        {us_order_cancel, US_ORDER_PAID, US_ERR_STATE, US_ORDER_PAID, 3, 4},
        /* Cancelling SHIPPED is rejected with state and stock unchanged. */
        {us_order_cancel, US_ORDER_SHIPPED, US_ERR_STATE, US_ORDER_SHIPPED, 3, 4},
        /* Cancelling CANCELLED is rejected and leaves released stock intact. */
        {us_order_cancel, US_ORDER_CANCELLED, US_ERR_STATE, US_ORDER_CANCELLED, 5, 7},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const int cancelled = cases[i].initial == US_ORDER_CANCELLED;
        us_product_t first = {0};
        us_product_t second = {0};
        us_order_t order = {
            .id = 17,
            .username = "student",
            .price = {.subtotal = 500, .shipping = 499, .total = 999},
            .status = cases[i].initial,
        };

        MT_ASSERT_INT_EQ(US_OK, us_product_init(&first, "A", "A", 100, cancelled ? 5 : 3));
        MT_ASSERT_INT_EQ(US_OK, us_product_init(&second, "B", "B", 100, cancelled ? 7 : 4));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&order.cart, &first, 2));
        MT_ASSERT_INT_EQ(US_OK, us_cart_add(&order.cart, &second, 3));
        MT_ASSERT_INT_EQ(cases[i].expected_result, cases[i].operation(&order));
        MT_ASSERT_INT_EQ(cases[i].expected_state, order.status);
        MT_ASSERT_INT_EQ(cases[i].expected_first_stock, first.stock);
        MT_ASSERT_INT_EQ(cases[i].expected_second_stock, second.stock);
        MT_ASSERT_INT_EQ(17, order.id);
        MT_ASSERT_STR_EQ("student", order.username);
        MT_ASSERT_INT_EQ(500, order.price.subtotal);
        MT_ASSERT_INT_EQ(0, order.price.discount);
        MT_ASSERT_INT_EQ(0, order.price.tax);
        MT_ASSERT_INT_EQ(499, order.price.shipping);
        MT_ASSERT_INT_EQ(999, order.price.total);
        MT_ASSERT_INT_EQ(2, order.cart.count);
        MT_ASSERT_TRUE(order.cart.lines[0].product == &first);
        MT_ASSERT_TRUE(order.cart.lines[1].product == &second);
        MT_ASSERT_INT_EQ(2, order.cart.lines[0].quantity);
        MT_ASSERT_INT_EQ(3, order.cart.lines[1].quantity);
    }
}

/* Requirement: order operations validate mandatory arguments. Category: negative.
 * Input: missing order, username or cart. Expected: US_ERR_ARGUMENT for
 * create/pay, US_ERR_STATE for ship/cancel, and unchanged caller objects. */
static void test_order_rejects_missing_arguments(void) {
    us_cart_t cart = {0};
    us_order_t order = {.id = 17};

    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_create(NULL, 1, "student", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_create(&order, 1, NULL, &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_create(&order, 1, "student", NULL, NULL, 0, 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_order_pay(NULL));
    MT_ASSERT_INT_EQ(US_ERR_STATE, us_order_ship(NULL));
    MT_ASSERT_INT_EQ(US_ERR_STATE, us_order_cancel(NULL));
    MT_ASSERT_INT_EQ(17, order.id);
    MT_ASSERT_INT_EQ(0, cart.count);
}

/* Requirement: successful checkout saves the new order and clears its source cart.
 * Category: normal. Input: a one-line cart and valid buyer.
 * Expected: US_OK, NEW order, 699-cent total and reserved inventory. */
static void test_order_create_saves_confirmed_checkout(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", 100, 4));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 44, "student", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(44, order.id);
    MT_ASSERT_STR_EQ("student", order.username);
    MT_ASSERT_INT_EQ(US_ORDER_NEW, order.status);
    MT_ASSERT_INT_EQ(1, order.cart.count);
    MT_ASSERT_INT_EQ(2, order.cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(699, order.price.total);
    MT_ASSERT_INT_EQ(2, product.stock);
    MT_ASSERT_INT_EQ(0, cart.count);
}

int main(void) {
    MT_RUN(test_checkout_rolls_back_reservations);
    MT_RUN(test_order_transition_matrix);
    MT_RUN(test_order_rejects_missing_arguments);
    MT_RUN(test_order_create_saves_confirmed_checkout);
    return MT_RESULT();
}
