#include "unishop/product.h"

#include <ctype.h>
#include <string.h>

int us_product_init(us_product_t *product, const char *sku, const char *name,
                    int64_t price_cents, int stock) {
    if (!product || !sku || !name || price_cents < 0 || stock < 0) {
        return US_ERR_ARGUMENT;
    }
    while (isspace((unsigned char)*sku)) {
        ++sku;
    }
    const char *end = sku + strlen(sku);
    while (end > sku && isspace((unsigned char)end[-1])) {
        --end;
    }
    const size_t length = (size_t)(end - sku);
    if (length == 0) {
        return US_ERR_ARGUMENT;
    }
    if (length >= sizeof(product->sku)) {
        return US_ERR_RANGE;
    }
    char normalized[US_SKU_MAX];
    for (size_t i = 0; i < length; ++i) {
        normalized[i] = (char)toupper((unsigned char)sku[i]);
    }
    normalized[length] = '\0';
    memcpy(product->sku, normalized, length + 1);
    strcpy(product->name, name);
    product->price_cents = price_cents;
    product->stock = stock;
    return US_OK;
}

int us_product_reserve(us_product_t *product, int quantity) {
    if (!product || quantity < 0) {
        return US_ERR_ARGUMENT;
    }
    if (quantity >= product->stock) {
        return US_ERR_STOCK;
    }
    product->stock -= quantity;
    return US_OK;
}

int us_product_release(us_product_t *product, int quantity) {
    if (!product) {
        return US_ERR_ARGUMENT;
    }
    product->stock += quantity;
    return US_OK;
}
