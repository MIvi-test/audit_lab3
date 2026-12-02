#define _POSIX_C_SOURCE 200809L
#include "minitest.h"
#include "unishop/files.h"
#include <stdlib.h>
#include <unistd.h>

/* Linker wrappers simulate a read that returns a byte and sets the error flag.
 * Other FILE operations use the real libc implementation. */
static FILE *failed_stream;
static int inject_read_error;
static int inject_eof;
static unsigned reads_after_error;
size_t __real_fread(void *, size_t, size_t, FILE *);
int __real_ferror(FILE *);
int __real_feof(FILE *);
size_t __wrap_fread(void *ptr, size_t size, size_t count, FILE *stream) {
    if (!inject_read_error && !inject_eof) return __real_fread(ptr, size, count, stream);
    if (failed_stream) { ++reads_after_error; return 0; }
    if (size != 1 || count == 0) return 0;
    failed_stream = stream;
    ((unsigned char *)ptr)[0] = 'X';
    return 1;
}
int __wrap_ferror(FILE *stream) {
    return stream == failed_stream && inject_read_error ? 1 : __real_ferror(stream);
}
int __wrap_feof(FILE *stream) {
    return stream == failed_stream && inject_eof ? 1 : __real_feof(stream);
}

/* Requirement: successful partial read at EOF completes without another read.
 * Category: module/boundary, injection. Input: one byte returned with EOF set.
 * Expected: US_OK and no subsequent read from that stream. */
static void test_backup_stops_after_partial_read_at_eof(void) {
    const char *temporary = getenv("TMPDIR");
    char source[256], destination[300];
    int fd, result;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/read-eof-XXXXXX", temporary) < (int)sizeof(source));
    fd = mkstemp(source);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    MT_ASSERT_TRUE(snprintf(destination, sizeof(destination), "%s-copy", source) < (int)sizeof(destination));
    failed_stream = NULL;
    reads_after_error = 0;
    inject_eof = 1;
    result = us_backup_file(source, destination);
    inject_eof = 0;
    MT_ASSERT_INT_EQ(US_OK, result);
    MT_ASSERT_INT_EQ(0, reads_after_error);
    MT_ASSERT_INT_EQ(0, unlink(destination));
    MT_ASSERT_INT_EQ(0, unlink(source));
}

/* Satisfy the parser dependency; this test exercises backup only. */
int us_product_init(us_product_t *product, const char *sku, const char *name,
                    int64_t price_cents, int stock) {
    (void)product; (void)sku; (void)name; (void)price_cents; (void)stock;
    return US_ERR_ARGUMENT;
}

/* Requirement: report a failed read without further reads on a failed stream.
 * Category: module/failure injection. Input: backup of an existing source,
 * with fread returning one byte while setting the error indicator.
 * Expected: US_ERR_IO and no second read from that stream. */
static void test_backup_stops_after_partial_read_error(void) {
    const char *temporary = getenv("TMPDIR");
    char source[256], destination[300];
    int fd, result;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/read-fault-XXXXXX", temporary) < (int)sizeof(source));
    fd = mkstemp(source);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    MT_ASSERT_TRUE(snprintf(destination, sizeof(destination), "%s-copy", source) < (int)sizeof(destination));
    failed_stream = NULL;
    reads_after_error = 0;
    inject_read_error = 1;
    result = us_backup_file(source, destination);
    inject_read_error = 0;
    MT_ASSERT_INT_EQ(US_ERR_IO, result);
    MT_ASSERT_INT_EQ(0, reads_after_error);
    MT_ASSERT_INT_EQ(0, unlink(destination));
    MT_ASSERT_INT_EQ(0, unlink(source));
}

int main(void) {
    MT_RUN_UNIT(test_backup_stops_after_partial_read_error);
    MT_RUN_UNIT(test_backup_stops_after_partial_read_at_eof);
    return MT_RESULT();
}
