#include "unishop/pricing.h"

#include <string.h>

int us_calculate_total(const us_cart_t *cart, const char *coupon, int vip,
                       int tax_basis_points, us_price_t *out) {
    int64_t discounted;
    int64_t subtotal;
    us_price_t result;
    if (!cart || !out || tax_basis_points < 0 || tax_basis_points > 10000) {
        return US_ERR_ARGUMENT;
    }
    subtotal = us_cart_subtotal(cart);
    if (subtotal == US_ERR_RANGE) {
        return US_ERR_RANGE;
    }
    result.subtotal = subtotal;
    result.discount = 0;
    if (coupon && strcmp(coupon, "SAVE10") == 0 && result.subtotal >= 10000) {
        result.discount += result.subtotal / 10;
    } else if (coupon && strcmp(coupon, "FIXED5") == 0) {
        result.discount += result.subtotal < 500 ? result.subtotal : 500;
    }
    if (vip) {
        result.discount += (result.subtotal - result.discount) / 20;
    }
    discounted = result.subtotal - result.discount;
    result.tax = (discounted / 10000) * tax_basis_points +
               ((discounted % 10000) * tax_basis_points + 5000) / 10000;
    result.shipping = discounted >= 5000 ? 0 : 499;
    if (discounted > INT64_MAX - result.tax ||
        discounted + result.tax > INT64_MAX - result.shipping) {
        return US_ERR_RANGE;
    }
    result.total = discounted + result.tax + result.shipping;
    *out = result;
    return US_OK;
}
