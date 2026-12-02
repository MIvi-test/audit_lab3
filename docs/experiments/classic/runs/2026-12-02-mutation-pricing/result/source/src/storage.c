#define _POSIX_C_SOURCE 200809L

#include "unishop/storage.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void us_repository_init(us_repository_t *repo) {
    if (repo) {
        repo->count = 0;
    }
}

int us_repository_put(us_repository_t *repo, const us_product_t *product) {
    us_product_t *existing;
    if (!repo || !product) {
        return US_ERR_ARGUMENT;
    }
    if (repo->count > US_PRODUCTS_MAX) {
        return US_ERR_RANGE;
    }
    existing = us_repository_find(repo, product->sku);
    if (existing) {
        *existing = *product;
        return US_OK;
    }
    if (repo->count == US_PRODUCTS_MAX) {
        return US_ERR_RANGE;
    }
    repo->products[repo->count++] = *product;
    return US_OK;
}

us_product_t *us_repository_find(us_repository_t *repo, const char *sku) {
    size_t i;
    if (!repo || !sku) {
        return NULL;
    }
    for (i = 0; i < repo->count; ++i) {
        if (strcmp(repo->products[i].sku, sku) == 0) {
            return &repo->products[i];
        }
    }
    return NULL;
}

size_t us_repository_search(const us_repository_t *repo, const char *text,
                            us_product_t *results, size_t capacity) {
    size_t i;
    size_t found = 0;
    if (!repo || !text || !results) {
        return 0;
    }
    for (i = 0; i < repo->count; ++i) {
        if (strstr(repo->products[i].name, text) && found < capacity) {
            results[found++] = repo->products[i];
        }
    }
    return found;
}

/* Version 1: magic, version, count; then length-prefixed product records.
 * Integers use little-endian bytes and strings do not include a terminator. */
static int write_number(FILE *file, uint64_t value, unsigned int bytes) {
    unsigned int i;
    for (i = 0; i < bytes; ++i) {
        if (fputc((int)(value & 0xffU), file) == EOF) return 0;
        value >>= 8;
    }
    return 1;
}

static int read_number(FILE *file, uint64_t *value, unsigned int bytes) {
    unsigned int i;
    uint64_t result = 0;
    for (i = 0; i < bytes; ++i) {
        int byte = fgetc(file);
        if (byte == EOF) return 0;
        result |= (uint64_t)(unsigned int)byte << (8U * i);
    }
    *value = result;
    return 1;
}

static int valid_stored_product(const us_product_t *product) {
    us_product_t normalized = {0};
    if (!memchr(product->sku, '\0', sizeof(product->sku)) ||
        !memchr(product->name, '\0', sizeof(product->name))) return 0;
    if (us_product_init(&normalized, product->sku, product->name,
                        product->price_cents, product->stock) != US_OK) return 0;
    return strcmp(product->sku, normalized.sku) == 0;
}

int us_repository_save(const us_repository_t *repo, const char *path) {
    FILE *file;
    char *temporary;
    size_t i, path_length;
    int fd;
    int status = US_OK;
    if (!repo || !path) return US_ERR_ARGUMENT;
    if (repo->count > US_PRODUCTS_MAX) return US_ERR_RANGE;
    for (i = 0; i < repo->count; ++i) {
        size_t j;
        if (!valid_stored_product(&repo->products[i])) return US_ERR_FORMAT;
        for (j = 0; j < i; ++j) {
            if (strcmp(repo->products[j].sku, repo->products[i].sku) == 0) return US_ERR_FORMAT;
        }
    }
    path_length = strlen(path);
    if (path_length > SIZE_MAX - sizeof(".tmp.XXXXXX")) return US_ERR_RANGE;
    temporary = malloc(path_length + sizeof(".tmp.XXXXXX"));
    if (!temporary) return US_ERR_MEMORY;
    memcpy(temporary, path, path_length);
    memcpy(temporary + path_length, ".tmp.XXXXXX", sizeof(".tmp.XXXXXX"));
    fd = mkstemp(temporary);
    if (fd < 0) {
        free(temporary);
        return US_ERR_IO;
    }
    file = fdopen(fd, "wb");
    if (!file) {
        close(fd);
        unlink(temporary);
        free(temporary);
        return US_ERR_IO;
    }
    if (fwrite("USHP", 1, 4, file) != 4 || !write_number(file, 1, 1) ||
        !write_number(file, repo->count, 1)) status = US_ERR_IO;
    for (i = 0; status == US_OK && i < repo->count; ++i) {
        const us_product_t *product = &repo->products[i];
        size_t sku_len = strlen(product->sku), name_len = strlen(product->name);
        if (!write_number(file, 14 + sku_len + name_len, 2) ||
            !write_number(file, sku_len, 1) || !write_number(file, name_len, 1) ||
            !write_number(file, (uint64_t)product->price_cents, 8) ||
            !write_number(file, (uint64_t)product->stock, 4) ||
            fwrite(product->sku, 1, sku_len, file) != sku_len ||
            fwrite(product->name, 1, name_len, file) != name_len) status = US_ERR_IO;
    }
    if (fclose(file) != 0) status = US_ERR_IO;
    if (status == US_OK && rename(temporary, path) != 0) status = US_ERR_IO;
    if (status != US_OK) unlink(temporary);
    free(temporary);
    return status;
}

int us_repository_load(us_repository_t *repo, const char *path) {
    FILE *file;
    us_repository_t loaded = {0};
    unsigned char magic[4];
    uint64_t version, count;
    size_t i;
    int status = US_OK;
    if (!repo || !path) return US_ERR_ARGUMENT;
    file = fopen(path, "rb");
    if (!file) return US_ERR_IO;
    if (fread(magic, 1, sizeof(magic), file) != sizeof(magic) ||
        !read_number(file, &version, 1) || !read_number(file, &count, 1)) {
        status = US_ERR_IO;
    } else if (memcmp(magic, "USHP", 4) != 0 || version != 1 || count > US_PRODUCTS_MAX) {
        status = US_ERR_FORMAT;
    }
    for (i = 0; status == US_OK && i < (size_t)count; ++i) {
        uint64_t length, sku_len, name_len, price, stock;
        char sku[US_SKU_MAX], name[US_NAME_MAX];
        size_t j;
        if (!read_number(file, &length, 2) || !read_number(file, &sku_len, 1) ||
            !read_number(file, &name_len, 1) || !read_number(file, &price, 8) ||
            !read_number(file, &stock, 4)) {
            status = US_ERR_IO;
            break;
        }
        if (sku_len == 0 || sku_len >= sizeof(sku) || name_len >= sizeof(name) ||
            length != 14 + sku_len + name_len || price > INT64_MAX || stock > INT_MAX) {
            status = US_ERR_FORMAT;
            break;
        }
        if (fread(sku, 1, (size_t)sku_len, file) != (size_t)sku_len ||
            fread(name, 1, (size_t)name_len, file) != (size_t)name_len) {
            status = US_ERR_IO;
            break;
        }
        if (memchr(sku, '\0', (size_t)sku_len) || memchr(name, '\0', (size_t)name_len)) {
            status = US_ERR_FORMAT;
            break;
        }
        sku[sku_len] = '\0';
        name[name_len] = '\0';
        if (us_product_init(&loaded.products[i], sku, name, (int64_t)price, (int)stock) != US_OK ||
            strcmp(sku, loaded.products[i].sku) != 0) {
            status = US_ERR_FORMAT;
            break;
        }
        for (j = 0; j < i; ++j) {
            if (strcmp(loaded.products[j].sku, sku) == 0) status = US_ERR_FORMAT;
        }
    }
    if (status == US_OK) {
        int extra = fgetc(file);
        if (extra != EOF) status = US_ERR_FORMAT;
        else if (ferror(file)) status = US_ERR_IO;
    }
    if (fclose(file) != 0) status = US_ERR_IO;
    if (status == US_OK) {
        loaded.count = (size_t)count;
        *repo = loaded;
    }
    return status;
}
