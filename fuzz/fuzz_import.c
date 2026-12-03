#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "unishop/files.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    char sku[US_SKU_MAX];
    char line[64];
    const unsigned price = (unsigned)data[1] * 256U + (unsigned)data[2];
    const unsigned stock = data[3];
    const int complete = (data[0] & 1U) != 0;
    const char name[] = "Book";
    us_product_t product = {0};

    snprintf(sku, sizeof(sku), "P%u", (unsigned)data[0]);
    const int length = complete
        ? snprintf(line, sizeof(line), "%s,%s,%u,%u", sku, name, price, stock)
        : snprintf(line, sizeof(line), "%s,%s,%u", sku, name, price);
    if (length < 0 || (size_t)length >= sizeof(line)) {
        abort();
    }

    const int status = us_parse_product_line((const uint8_t *)line, (size_t)length, &product);
    if (complete) {
        if (status != US_OK || strcmp(product.sku, sku) != 0 ||
            strcmp(product.name, name) != 0 || product.price_cents != price ||
            product.stock != (int)stock) {
            abort();
        }
    } else if (status != US_ERR_FORMAT || product.sku[0] != '\0' ||
               product.name[0] != '\0' || product.price_cents != 0 || product.stock != 0) {
        abort();
    }
    return 0;
}
