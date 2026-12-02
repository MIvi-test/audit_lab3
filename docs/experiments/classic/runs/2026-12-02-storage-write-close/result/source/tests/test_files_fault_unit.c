#define _POSIX_C_SOURCE 200809L
#include "minitest.h"
#include "unishop/files.h"
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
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

/* Inject failures into either descriptor check and observe cleanup. */
static int fail_stat_call;
static int stat_calls;
static int closed_input_fd;
static int closed_output_fd;
static int inject_short_write;
static int fail_close_number;
static int stream_close_calls;
static int stream_close_fds[2];
static int short_write_calls;
size_t __real_fwrite(const void *, size_t, size_t, FILE *);
size_t __wrap_fwrite(const void *ptr, size_t size, size_t count, FILE *stream) {
    if (inject_short_write) {
        ++short_write_calls;
        if (size == 1 && count > 1) return __real_fwrite(ptr, size, 1, stream);
        return 0;
    }
    return __real_fwrite(ptr, size, count, stream);
}
int __real_fstat(int, struct stat *);
int __real_close(int);
int __real_fclose(FILE *);
int __wrap_fstat(int fd, struct stat *st) {
    if (fail_stat_call && ++stat_calls == fail_stat_call) {
        errno = EIO;
        return -1;
    }
    return __real_fstat(fd, st);
}
int __wrap_close(int fd) {
    if (fail_stat_call) closed_output_fd = fd;
    return __real_close(fd);
}
int __wrap_fclose(FILE *stream) {
    int result;
    int fail = 0;
    if (fail_stat_call) closed_input_fd = fileno(stream);
    if (inject_short_write || fail_close_number) {
        if (stream_close_calls < 2) stream_close_fds[stream_close_calls] = fileno(stream);
        ++stream_close_calls;
        fail = stream_close_calls == fail_close_number;
    }
    result = __real_fclose(stream);
    if (fail) { errno = EIO; return EOF; }
    return result;
}

/* Requirement: failed metadata checks return an I/O error before truncation.
 * Category: module/failure injection, table. Input: source and destination files,
 * with the first or second fstat forced to fail.
 * Expected: US_ERR_IO, both descriptors closed and destination unchanged. */
static void test_backup_fstat_failures_close_descriptors(void) {
    const char *temporary = getenv("TMPDIR");
    int failure;
    if (!temporary) temporary = "/tmp";
    for (failure = 1; failure <= 2; ++failure) {
        char source[256], destination[300], data[4] = {0};
        int source_fd, destination_fd, result, input_fd, output_fd;
        MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/stat-fault-XXXXXX", temporary) < (int)sizeof(source));
        source_fd = mkstemp(source);
        MT_ASSERT_TRUE(source_fd >= 0);
        MT_ASSERT_INT_EQ(0, close(source_fd));
        MT_ASSERT_TRUE(snprintf(destination, sizeof(destination), "%s-copy", source) < (int)sizeof(destination));
        destination_fd = open(destination, O_WRONLY | O_CREAT | O_EXCL, 0600);
        MT_ASSERT_TRUE(destination_fd >= 0);
        MT_ASSERT_INT_EQ(3, write(destination_fd, "old", 3));
        MT_ASSERT_INT_EQ(0, close(destination_fd));
        stat_calls = 0;
        closed_input_fd = closed_output_fd = -1;
        fail_stat_call = failure;
        result = us_backup_file(source, destination);
        fail_stat_call = 0;
        input_fd = closed_input_fd;
        output_fd = closed_output_fd;
        MT_ASSERT_INT_EQ(US_ERR_IO, result);
        MT_ASSERT_INT_EQ(failure, stat_calls);
        MT_ASSERT_TRUE(input_fd >= 0 && output_fd >= 0 && input_fd != output_fd);
        errno = 0;
        MT_ASSERT_TRUE(fcntl(input_fd, F_GETFD) == -1 && errno == EBADF);
        errno = 0;
        MT_ASSERT_TRUE(fcntl(output_fd, F_GETFD) == -1 && errno == EBADF);
        destination_fd = open(destination, O_RDONLY);
        MT_ASSERT_TRUE(destination_fd >= 0);
        MT_ASSERT_INT_EQ(3, read(destination_fd, data, sizeof(data)));
        MT_ASSERT_TRUE(memcmp(data, "old", 3) == 0);
        MT_ASSERT_INT_EQ(0, close(destination_fd));
        MT_ASSERT_INT_EQ(0, unlink(destination));
        MT_ASSERT_INT_EQ(0, unlink(source));
    }
}

/* Requirement: backup reports write and close failures and closes both streams.
 * Category: module/failure injection, table. Input: source "abc" and three
 * simulated failures: short write, output close and input close. Expected:
 * US_ERR_IO; both descriptors closed and source data unchanged in every case.
 * The destination may be partial because backup is not an atomic replacement. */
static void test_backup_reports_write_and_close_failures(void) {
    static const struct { int short_write; int close_number; } cases[] = {
        /* fwrite reports one of three bytes written. */ {1, 0},
        /* First fclose, of the output, reports an error. */ {0, 1},
        /* Second fclose, of the input, reports an error. */ {0, 2}
    };
    const char *temporary = getenv("TMPDIR");
    size_t i;
    if (!temporary) temporary = "/tmp";
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        char source[256], destination[300], contents[4] = {0};
        int fd, result, input_fd, output_fd;
        MT_ASSERT_TRUE(snprintf(source, sizeof(source), "%s/write-fault-XXXXXX", temporary) < (int)sizeof(source));
        fd = mkstemp(source);
        MT_ASSERT_TRUE(fd >= 0);
        MT_ASSERT_INT_EQ(3, write(fd, "abc", 3));
        MT_ASSERT_INT_EQ(0, close(fd));
        MT_ASSERT_TRUE(snprintf(destination, sizeof(destination), "%s-copy", source) < (int)sizeof(destination));
        stream_close_calls = short_write_calls = 0;
        stream_close_fds[0] = stream_close_fds[1] = -1;
        inject_short_write = cases[i].short_write;
        fail_close_number = cases[i].close_number;
        result = us_backup_file(source, destination);
        inject_short_write = fail_close_number = 0;
        output_fd = stream_close_fds[0];
        input_fd = stream_close_fds[1];
        MT_ASSERT_INT_EQ(US_ERR_IO, result);
        MT_ASSERT_INT_EQ(2, stream_close_calls);
        MT_ASSERT_INT_EQ(cases[i].short_write, short_write_calls);
        MT_ASSERT_TRUE(input_fd >= 0 && output_fd >= 0 && input_fd != output_fd);
        errno = 0;
        MT_ASSERT_TRUE(fcntl(input_fd, F_GETFD) == -1 && errno == EBADF);
        errno = 0;
        MT_ASSERT_TRUE(fcntl(output_fd, F_GETFD) == -1 && errno == EBADF);
        fd = open(source, O_RDONLY);
        MT_ASSERT_TRUE(fd >= 0);
        MT_ASSERT_INT_EQ(3, read(fd, contents, sizeof(contents)));
        MT_ASSERT_TRUE(memcmp(contents, "abc", 3) == 0);
        MT_ASSERT_INT_EQ(0, close(fd));
        MT_ASSERT_INT_EQ(0, unlink(destination));
        MT_ASSERT_INT_EQ(0, unlink(source));
    }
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
    MT_RUN_UNIT(test_backup_reports_write_and_close_failures);
    MT_RUN_UNIT(test_backup_fstat_failures_close_descriptors);
    MT_RUN_UNIT(test_backup_stops_after_partial_read_error);
    MT_RUN_UNIT(test_backup_stops_after_partial_read_at_eof);
    return MT_RESULT();
}
