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

int main(void) {
    MT_RUN(test_checkout_rolls_back_reservations);
    return MT_RESULT();
}
