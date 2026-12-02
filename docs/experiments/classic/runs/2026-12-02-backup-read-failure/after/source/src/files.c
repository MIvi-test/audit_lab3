#define _POSIX_C_SOURCE 200809L

#include "unishop/files.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_csv_field(FILE *file, const char *value) {
    int quoted = strpbrk(value, ",\"\r\n") != NULL;
    if (quoted && fputc('"', file) == EOF) return 0;
    if (*value && strchr("=+-@", *value) && fputc('\'', file) == EOF) return 0;
    while (*value) {
        if (*value == '"' && fputc('"', file) == EOF) return 0;
        if (fputc((unsigned char)*value++, file) == EOF) return 0;
    }
    return !quoted || fputc('"', file) != EOF;
}

int us_export_csv(const us_repository_t *repo, const char *directory, const char *filename) {
    char path[128];
    FILE *file;
    size_t i;
    int path_length;
    int status = US_OK;
    if (!repo || !directory || !filename) {
        return US_ERR_ARGUMENT;
    }
    if (filename[0] == '\0' || strcmp(filename, ".") == 0 ||
        strcmp(filename, "..") == 0 || strchr(filename, '/') != NULL) {
        return US_ERR_ARGUMENT;
    }
    path_length = snprintf(path, sizeof(path), "%s/%s", directory, filename);
    if (path_length < 0 || (size_t)path_length >= sizeof(path)) {
        return US_ERR_RANGE;
    }
    file = fopen(path, "w");
    if (!file) {
        return US_ERR_IO;
    }
    if (fputs("sku,name,price_cents,stock\n", file) == EOF) status = US_ERR_IO;
    for (i = 0; i < repo->count; ++i) {
        if (!write_csv_field(file, repo->products[i].sku) ||
            fputc(',', file) == EOF || !write_csv_field(file, repo->products[i].name) ||
            fprintf(file, ",%lld,%d\n", (long long)repo->products[i].price_cents,
                    repo->products[i].stock) < 0) {
            status = US_ERR_IO;
            break;
        }
    }
    if (fclose(file) != 0) status = US_ERR_IO;
    return status;
}

int us_backup_file(const char *source, const char *destination) {
    unsigned char buffer[4096];
    size_t count;
    int status = US_OK;
    int output_fd;
    struct stat input_stat;
    struct stat output_stat;
    FILE *input;
    FILE *output;
    if (!source || !destination) {
        return US_ERR_ARGUMENT;
    }
    if (strcmp(source, destination) == 0) {
        return US_ERR_ARGUMENT;
    }
    input = fopen(source, "rb");
    if (!input) {
        return US_ERR_IO;
    }
    output_fd = open(destination, O_WRONLY | O_CREAT, 0666);
    if (output_fd < 0) {
        fclose(input);
        return US_ERR_IO;
    }
    if (fstat(fileno(input), &input_stat) != 0 ||
        fstat(output_fd, &output_stat) != 0) {
        close(output_fd);
        fclose(input);
        return US_ERR_IO;
    }
    if (input_stat.st_dev == output_stat.st_dev &&
        input_stat.st_ino == output_stat.st_ino) {
        close(output_fd);
        fclose(input);
        return US_ERR_ARGUMENT;
    }
    if (ftruncate(output_fd, 0) != 0) {
        close(output_fd);
        fclose(input);
        return US_ERR_IO;
    }
    output = fdopen(output_fd, "wb");
    if (!output) {
        close(output_fd);
        fclose(input);
        return US_ERR_IO;
    }
    while ((count = fread(buffer, 1, sizeof(buffer), input)) > 0) {
        if (fwrite(buffer, 1, count, output) != count) {
            status = US_ERR_IO;
            break;
        }
        if (ferror(input)) {
            status = US_ERR_IO;
            break;
        }
        if (feof(input)) break;
    }
    if (ferror(input)) {
        status = US_ERR_IO;
    }
    if (fclose(output) != 0) {
        status = US_ERR_IO;
    }
    if (fclose(input) != 0) {
        status = US_ERR_IO;
    }
    return status;
}

int us_parse_product_line(const uint8_t *data, size_t size, us_product_t *product) {
    char buffer[96];
    char sku[US_SKU_MAX];
    char name[US_NAME_MAX];
    long long price;
    int stock;
    if (!data || !product) {
        return US_ERR_ARGUMENT;
    }
    if (size >= sizeof(buffer)) {
        return US_ERR_RANGE;
    }
    memcpy(buffer, data, size);
    buffer[size] = '\0';
    if (sscanf(buffer, "%15[^,],%63[^,],%lld,%d", sku, name, &price, &stock) != 4) {
        return US_ERR_FORMAT;
    }
    return us_product_init(product, sku, name, price, stock);
}
