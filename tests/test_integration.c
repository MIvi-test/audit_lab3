#include "minitest.h"

#include "unishop/order.h"

/* Requirement: checkout saves the cart and calculated price independently.
 * Category: normal. Input: FIXED5, VIP and tax, then reuse the cleared cart.
 * Expected: US_OK, stock reduced, saved quantity and price unchanged. */
static void test_checkout_keeps_cart_and_price_snapshot(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", 2750, 5));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 1, "student", &cart, "FIXED5", 1, 1000));
    MT_ASSERT_INT_EQ(0, cart.count);
    MT_ASSERT_INT_EQ(3, product.stock);
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(1, order.cart.count);
    MT_ASSERT_INT_EQ(2, order.cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(5500, order.price.subtotal);
    MT_ASSERT_INT_EQ(750, order.price.discount);
    MT_ASSERT_INT_EQ(475, order.price.tax);
    MT_ASSERT_INT_EQ(499, order.price.shipping);
    MT_ASSERT_INT_EQ(5724, order.price.total);
}

/* Requirement: fulfill a paid order. Category: state transition.
 * Input: reserve one item, pay and ship. Expected: US_OK for each step,
 * status progresses from NEW to PAID to SHIPPED, stock stays reserved. */
static void test_checkout_pay_and_ship(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", 100, 4));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 1, "student", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(US_ORDER_NEW, order.status);
    MT_ASSERT_INT_EQ(3, product.stock);
    MT_ASSERT_INT_EQ(US_OK, us_order_pay(&order));
    MT_ASSERT_INT_EQ(US_ORDER_PAID, order.status);
    MT_ASSERT_INT_EQ(US_OK, us_order_ship(&order));
    MT_ASSERT_INT_EQ(US_ORDER_SHIPPED, order.status);
    MT_ASSERT_INT_EQ(3, product.stock);
}

/* Requirement: cancelling a new order restores each product's reservation.
 * Category: state transition. Input: two lines with different quantities.
 * Expected: US_OK, CANCELLED, original stocks restored and snapshot retained. */
static void test_checkout_and_cancel_restores_stock(void) {
    us_product_t first = {0};
    us_product_t second = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&first, "A", "A", 100, 5));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&second, "B", "B", 200, 7));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &first, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &second, 3));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 1, "student", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(3, first.stock);
    MT_ASSERT_INT_EQ(4, second.stock);
    MT_ASSERT_INT_EQ(US_OK, us_order_cancel(&order));
    MT_ASSERT_INT_EQ(US_ORDER_CANCELLED, order.status);
    MT_ASSERT_INT_EQ(5, first.stock);
    MT_ASSERT_INT_EQ(7, second.stock);
    MT_ASSERT_INT_EQ(2, order.cart.count);
}

/* Requirement: checkout can be retried after a stock failure.
 * Category: failure injection. Input: second line is short by one, replenish it.
 * Expected: US_ERR_STOCK then US_OK, with each line reserved once. */
static void test_checkout_retry_after_replenishment(void) {
    us_product_t first = {0};
    us_product_t second = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&first, "A", "A", 100, 4));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&second, "B", "B", 200, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &first, 2));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &second, 2));
    MT_ASSERT_INT_EQ(US_ERR_STOCK, us_order_create(&order, 1, "student", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(4, first.stock);
    MT_ASSERT_INT_EQ(2, cart.count);
    MT_ASSERT_INT_EQ(US_OK, us_product_release(&second, 1));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 1, "student", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(2, first.stock);
    MT_ASSERT_INT_EQ(0, second.stock);
    MT_ASSERT_INT_EQ(US_ORDER_NEW, order.status);
}

/* Requirement: checkout can be retried after correcting the tax rate.
 * Category: failure injection. Input: one line, replace rate 10001 by 1000.
 * Expected: US_ERR_ARGUMENT then US_OK, reserve one item and charge 100 tax. */
static void test_checkout_retry_after_tax_correction(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", 1000, 3));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT,
                     us_order_create(&order, 1, "student", &cart, NULL, 0, 10001));
    MT_ASSERT_INT_EQ(3, product.stock);
    MT_ASSERT_INT_EQ(1, cart.count);
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 1, "student", &cart, NULL, 0, 1000));
    MT_ASSERT_INT_EQ(2, product.stock);
    MT_ASSERT_INT_EQ(100, order.price.tax);
    MT_ASSERT_INT_EQ(1599, order.price.total);
}

/* Requirement: merged cart quantities can consume the available stock.
 * Category: boundary. Input: two additions of the same SKU, total equals stock.
 * Expected: US_OK, one line with quantity 3, stock 0, subtotal 300 cents. */
static void test_checkout_uses_combined_cart_quantity(void) {
    us_product_t product = {0};
    us_cart_t cart = {0};
    us_order_t order = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", 100, 3));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 1));
    MT_ASSERT_INT_EQ(US_OK, us_cart_add(&cart, &product, 2));
    MT_ASSERT_INT_EQ(US_OK, us_order_create(&order, 1, "student", &cart, NULL, 0, 0));
    MT_ASSERT_INT_EQ(0, product.stock);
    MT_ASSERT_INT_EQ(1, order.cart.count);
    MT_ASSERT_INT_EQ(3, order.cart.lines[0].quantity);
    MT_ASSERT_INT_EQ(300, order.price.subtotal);
}

int main(void) {
    MT_RUN(test_checkout_keeps_cart_and_price_snapshot);
    MT_RUN(test_checkout_pay_and_ship);
    MT_RUN(test_checkout_and_cancel_restores_stock);
    MT_RUN(test_checkout_retry_after_replenishment);
    MT_RUN(test_checkout_retry_after_tax_correction);
    MT_RUN(test_checkout_uses_combined_cart_quantity);
    return MT_RESULT();
}
