#include <stddef.h>
#include <stdint.h>
#include <assert.h>
#include <string.h>

#include "unishop/files.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    us_product_t product = {0};
    int status = us_parse_product_line(data, size, &product);
    if (status == US_OK) {
        size_t i;
        assert(memchr(product.sku, '\0', sizeof(product.sku)) != NULL);
        assert(memchr(product.name, '\0', sizeof(product.name)) != NULL);
        assert(product.sku[0] != '\0');
        assert(product.price_cents >= 0 && product.stock >= 0);
        for (i = 0; product.sku[i]; ++i)
            assert(product.sku[i] < 'a' || product.sku[i] > 'z');
    }
    return 0;
}
