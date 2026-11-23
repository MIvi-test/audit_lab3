#include "unishop/pricing.h"

#include <string.h>

int us_calculate_total(const us_cart_t *cart, const char *coupon, int vip,
                       int tax_basis_points, us_price_t *out) {
    int64_t discounted;
    int64_t subtotal;
    if (!cart || !out || tax_basis_points < 0 || tax_basis_points > 10000) {
        return US_ERR_ARGUMENT;
    }
    subtotal = us_cart_subtotal(cart);
    if (subtotal == US_ERR_RANGE) {
        return US_ERR_RANGE;
    }
    out->subtotal = subtotal;
    out->discount = 0;
    if (coupon && strcmp(coupon, "SAVE10") == 0 && out->subtotal >= 10000) {
        out->discount += out->subtotal / 10;
    } else if (coupon && strcmp(coupon, "FIXED5") == 0) {
        out->discount += out->subtotal < 500 ? out->subtotal : 500;
    }
    if (vip) {
        out->discount += (out->subtotal - out->discount) / 20;
    }
    discounted = out->subtotal - out->discount;
    out->tax = (discounted / 10000) * tax_basis_points +
               ((discounted % 10000) * tax_basis_points + 5000) / 10000;
    out->shipping = discounted > 5000 ? 0 : 499;
    out->total = discounted + out->tax + out->shipping;
    return US_OK;
}
