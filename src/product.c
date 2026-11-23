#include "unishop/product.h"

#include <limits.h>
#include <string.h>

static int string_fits(const char *value, size_t capacity) {
    size_t i;
    for (i = 0; i < capacity; ++i) {
        if (value[i] == '\0') {
            return 1;
        }
    }
    return 0;
}

int us_product_init(us_product_t *product, const char *sku, const char *name,
                    int64_t price_cents, int stock) {
    char normalized[US_SKU_MAX];
    size_t start = 0;
    size_t end;
    size_t i;
    if (!product || !sku || !name || price_cents < 0 || stock < 0) {
        return US_ERR_ARGUMENT;
    }
    if (!string_fits(sku, sizeof(product->sku)) ||
        !string_fits(name, sizeof(product->name))) {
        return US_ERR_RANGE;
    }
    end = strlen(sku);
    while (start < end && sku[start] == ' ') {
        ++start;
    }
    while (end > start && sku[end - 1] == ' ') {
        --end;
    }
    if (start == end) {
        return US_ERR_ARGUMENT;
    }
    for (i = 0; i < end - start; ++i) {
        char ch = sku[start + i];
        normalized[i] = (ch >= 'a' && ch <= 'z') ? (char)(ch - 'a' + 'A') : ch;
    }
    normalized[i] = '\0';
    strcpy(product->sku, normalized);
    strcpy(product->name, name);
    product->price_cents = price_cents;
    product->stock = stock;
    return US_OK;
}

int us_product_reserve(us_product_t *product, int quantity) {
    if (!product || quantity < 0) {
        return US_ERR_ARGUMENT;
    }
    if (quantity > product->stock) {
        return US_ERR_STOCK;
    }
    product->stock -= quantity;
    return US_OK;
}

int us_product_release(us_product_t *product, int quantity) {
    if (!product || quantity < 0) {
        return US_ERR_ARGUMENT;
    }
    if (product->stock > INT_MAX - quantity) {
        return US_ERR_RANGE;
    }
    product->stock += quantity;
    return US_OK;
}
