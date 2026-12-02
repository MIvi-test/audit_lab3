#define _POSIX_C_SOURCE 200809L
#include "minitest.h"
#include "unishop/storage.h"
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef UNISHOP_WRAP_FDOPEN
#include <dirent.h>
#include <errno.h>

static int fail_storage_write;
static int fail_storage_close;
static int storage_fault_calls;
int __real_fputc(int, FILE *);
int __real_fclose(FILE *);
int __wrap_fputc(int character, FILE *stream) {
    if (fail_storage_write) { ++storage_fault_calls; errno = EIO; return EOF; }
    return __real_fputc(character, stream);
}
int __wrap_fclose(FILE *stream) {
    int result = __real_fclose(stream);
    if (fail_storage_close) { ++storage_fault_calls; errno = EIO; return EOF; }
    return result;
}
static int fail_fdopen;
static int failed_fd = -1;
FILE *__real_fdopen(int, const char *);
FILE *__wrap_fdopen(int fd, const char *mode) {
    if (fail_fdopen) { failed_fd = fd; errno = EMFILE; return NULL; }
    return __real_fdopen(fd, mode);
}
#endif

/* Test double: accept nonempty uppercase ASCII SKU and nonnegative values. */
int us_product_init(us_product_t *product, const char *sku, const char *name,
                    int64_t price_cents, int stock) {
    size_t i;
    if (!product || !sku || !name || !*sku || price_cents < 0 || stock < 0 ||
        strlen(sku) >= sizeof(product->sku) || strlen(name) >= sizeof(product->name))
        return US_ERR_ARGUMENT;
    for (i = 0; sku[i]; ++i)
        if (sku[i] >= 'a' && sku[i] <= 'z') return US_ERR_ARGUMENT;
    strcpy(product->sku, sku);
    strcpy(product->name, name);
    product->price_cents = price_cents;
    product->stock = stock;
    return US_OK;
}

/* Requirement: storage saves and loads versioned records without data loss.
 * Category: module/normal and boundary. Input: two directly populated records.
 * Expected: US_OK and exactly preserved SKU, name, price, stock and count. */
static void test_storage_unit_two_record_round_trip(void) {
    us_repository_t source = {0}, loaded = {0};
    const char *directory = getenv("TMPDIR");
    char path[512];
    int fd;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/storage-unit-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    source.count = 2;
    strcpy(source.products[0].sku, "FIRST");
    strcpy(source.products[0].name, "First");
    source.products[0].price_cents = 123;
    source.products[0].stock = 4;
    strcpy(source.products[1].sku, "SECOND");
    strcpy(source.products[1].name, "Second");
    source.products[1].price_cents = INT64_MAX;
    source.products[1].stock = 0;
    MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
    MT_ASSERT_INT_EQ(US_OK, us_repository_load(&loaded, path));
    MT_ASSERT_INT_EQ(2, loaded.count);
    MT_ASSERT_STR_EQ("FIRST", loaded.products[0].sku);
    MT_ASSERT_STR_EQ("First", loaded.products[0].name);
    MT_ASSERT_INT_EQ(123, loaded.products[0].price_cents);
    MT_ASSERT_INT_EQ(4, loaded.products[0].stock);
    MT_ASSERT_STR_EQ("SECOND", loaded.products[1].sku);
    MT_ASSERT_STR_EQ("Second", loaded.products[1].name);
    MT_ASSERT_TRUE(loaded.products[1].price_cents == INT64_MAX);
    MT_ASSERT_INT_EQ(0, loaded.products[1].stock);
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Requirement: invalid or duplicate records are rejected before writing.
 * Category: module/negative, table. Input: lowercase SKU, negative price,
 * missing terminator, duplicate SKU and an excessive count. Expected: error
 * and unchanged destination file for every case. */
static void test_storage_unit_rejects_bad_records(void) {
    const char *directory = getenv("TMPDIR");
    char path[512], contents[5] = {0};
    size_t i;
    int fd;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/storage-bad-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(4, write(fd, "KEEP", 4));
    MT_ASSERT_INT_EQ(0, close(fd));
    for (i = 0; i < 5; ++i) {
        us_repository_t repo = {0};
        FILE *file;
        size_t read_count;
        int next, close_status;
        int expected = US_ERR_FORMAT;
        repo.count = 1;
        strcpy(repo.products[0].sku, "SKU");
        strcpy(repo.products[0].name, "Item");
        /* Cases 0–4: lowercase, negative price, unterminated SKU, duplicate,
         * excessive count respectively; the last expects US_ERR_RANGE. */
        if (i == 0) strcpy(repo.products[0].sku, "sku");
        if (i == 1) repo.products[0].price_cents = -1;
        if (i == 2) memset(repo.products[0].sku, 'X', sizeof(repo.products[0].sku));
        if (i == 3) { repo.products[1] = repo.products[0]; repo.count = 2; }
        if (i == 4) { repo.count = US_PRODUCTS_MAX + 1; expected = US_ERR_RANGE; }
        MT_ASSERT_INT_EQ(expected, us_repository_save(&repo, path));
        file = fopen(path, "rb");
        MT_ASSERT_TRUE(file != NULL);
        read_count = fread(contents, 1, 4, file);
        next = EOF;
        if (read_count == 4 && !ferror(file) && !feof(file)) next = fgetc(file);
        close_status = fclose(file);
        MT_ASSERT_INT_EQ(4, read_count);
        MT_ASSERT_INT_EQ(EOF, next);
        MT_ASSERT_INT_EQ(0, close_status);
        MT_ASSERT_TRUE(memcmp(contents, "KEEP", 4) == 0);
    }
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Requirement: corrupted stored records never replace the active repository.
 * Category: module/malformed, table. Input: record field changed in a valid
 * file. Expected: US_ERR_FORMAT; the entire populated repository is preserved. */
static void test_storage_unit_rejects_corrupted_fields(void) {
    static const struct { long offset; unsigned char value; } cases[] = {
        /* Wrong record length. */ {6, 0},
        /* Empty SKU is not a valid stored product. */ {8, 0},
        /* SKU length exceeds buffer. */ {8, US_SKU_MAX},
        /* Name length exceeds buffer. */ {9, US_NAME_MAX},
        /* Price exceeds signed range. */ {17, 0x80},
        /* Stock exceeds signed range. */ {21, 0x80},
        /* Embedded NUL in SKU. */ {22, 0},
        /* Embedded NUL in name. */ {25, 0},
        /* Test double rejects lowercase SKU. */ {22, 's'}
    };
    us_repository_t source = {0}, loaded = {0}, before;
    const char *directory = getenv("TMPDIR");
    char path[512];
    size_t i;
    int fd;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/storage-corrupt-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    source.count = 1;
    strcpy(source.products[0].sku, "SKU");
    strcpy(source.products[0].name, "Item");
    loaded.count = 1;
    strcpy(loaded.products[0].sku, "KEEP");
    strcpy(loaded.products[0].name, "Existing item");
    loaded.products[0].price_cents = 123;
    loaded.products[0].stock = 7;
    before = loaded;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        FILE *file;
        MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
        file = fopen(path, "r+b");
        MT_ASSERT_TRUE(file != NULL);
        MT_ASSERT_INT_EQ(0, fseek(file, cases[i].offset, SEEK_SET));
        MT_ASSERT_TRUE(fputc(cases[i].value, file) != EOF);
        MT_ASSERT_INT_EQ(0, fclose(file));
        MT_ASSERT_INT_EQ(US_ERR_FORMAT, us_repository_load(&loaded, path));
        MT_ASSERT_TRUE(memcmp(&loaded, &before, sizeof(loaded)) == 0);
        MT_ASSERT_INT_EQ(1, loaded.count);
        MT_ASSERT_STR_EQ("KEEP", loaded.products[0].sku);
    }
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Requirement: truncated records must not replace the active repository.
 * Category: module/malformed, table. Input: valid record truncated during its
 * length, numeric fields, SKU or name. Expected: US_ERR_IO and the entire
 * populated active repository remains unchanged. */
static void test_storage_unit_rejects_truncated_record(void) {
    static const off_t sizes[] = {
        /* Missing record length. */ 6,
        /* Partial length. */ 7,
        /* Missing SKU length. */ 8,
        /* Missing name length. */ 9,
        /* Missing price. */ 10,
        /* Partial price. */ 12,
        /* Missing stock. */ 18,
        /* Partial stock. */ 21,
        /* Missing SKU bytes. */ 22,
        /* Partial SKU. */ 23,
        /* Partial name. */ 26
    };
    us_repository_t source = {0}, loaded = {0}, before;
    const char *directory = getenv("TMPDIR");
    char path[512];
    size_t i;
    int fd;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/storage-short-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    source.count = 1;
    strcpy(source.products[0].sku, "SKU");
    strcpy(source.products[0].name, "Item");
    loaded.count = 1;
    strcpy(loaded.products[0].sku, "KEEP");
    strcpy(loaded.products[0].name, "Existing item");
    loaded.products[0].price_cents = 123;
    loaded.products[0].stock = 7;
    before = loaded;
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
        MT_ASSERT_INT_EQ(0, truncate(path, sizes[i]));
        MT_ASSERT_INT_EQ(US_ERR_IO, us_repository_load(&loaded, path));
        MT_ASSERT_TRUE(memcmp(&loaded, &before, sizeof(loaded)) == 0);
        MT_ASSERT_INT_EQ(1, loaded.count);
        MT_ASSERT_STR_EQ("KEEP", loaded.products[0].sku);
    }
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Requirement: stored SKUs must be unique and invalid data must not replace
 * the active repository. Category: module/malformed. Input: two valid records
 * in a file, with the second SKU overwritten to match the first. Expected:
 * US_ERR_FORMAT and unchanged active count and product fields. */
static void test_storage_unit_rejects_duplicate_skus_on_load(void) {
    const char *directory = getenv("TMPDIR");
    char path[512];
    us_repository_t source = {0}, loaded = {0};
    int fd;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/storage-duplicate-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    source.count = 2;
    strcpy(source.products[0].sku, "ONE");
    strcpy(source.products[0].name, "Item");
    strcpy(source.products[1].sku, "TWO");
    strcpy(source.products[1].name, "Item");
    loaded.count = 1;
    strcpy(loaded.products[0].sku, "KEEP");
    strcpy(loaded.products[0].name, "Saved");
    loaded.products[0].price_cents = 77;
    loaded.products[0].stock = 3;
    MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
    fd = open(path, O_WRONLY);
    MT_ASSERT_TRUE(fd >= 0);
    /* Header 6 + first record 23 + second record prefix 16 = offset 45. */
    MT_ASSERT_INT_EQ(3, pwrite(fd, "ONE", 3, 45));
    MT_ASSERT_INT_EQ(0, close(fd));
    MT_ASSERT_INT_EQ(US_ERR_FORMAT, us_repository_load(&loaded, path));
    MT_ASSERT_INT_EQ(1, loaded.count);
    MT_ASSERT_STR_EQ("KEEP", loaded.products[0].sku);
    MT_ASSERT_STR_EQ("Saved", loaded.products[0].name);
    MT_ASSERT_INT_EQ(77, loaded.products[0].price_cents);
    MT_ASSERT_INT_EQ(3, loaded.products[0].stock);
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Requirement: storage failures are reported without replacing existing data.
 * Category: module/failure and negative. Input: NULL arguments, missing path,
 * and destination naming an existing directory. Expected: argument or I/O
 * error; directory remains present after the failed rename. */
static void test_storage_unit_rejects_unavailable_paths(void) {
    us_repository_t repo = {0}, before;
    const char *temporary = getenv("TMPDIR");
    char directory[256], missing[300];
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/storage-dir-XXXXXX", temporary) < (int)sizeof(directory));
    MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
    MT_ASSERT_TRUE(snprintf(missing, sizeof(missing), "%s/missing/file", directory) < (int)sizeof(missing));
    repo.count = 1;
    strcpy(repo.products[0].sku, "KEEP");
    strcpy(repo.products[0].name, "Item");
    repo.products[0].price_cents = 123;
    repo.products[0].stock = 4;
    memcpy(&before, &repo, sizeof(before));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_save(NULL, missing));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_save(&repo, NULL));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_load(NULL, missing));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_load(&repo, NULL));
    MT_ASSERT_INT_EQ(US_ERR_IO, us_repository_load(&repo, missing));
    MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
    MT_ASSERT_INT_EQ(US_ERR_IO, us_repository_save(&repo, missing));
    MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
    MT_ASSERT_INT_EQ(US_ERR_IO, us_repository_save(&repo, directory));
    MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
    MT_ASSERT_INT_EQ(0, access(directory, F_OK));
    MT_ASSERT_INT_EQ(0, rmdir(directory));
}

#ifdef UNISHOP_WRAP_FDOPEN
/* Requirement: a failed save must preserve the previous file and clean up.
 * Category: module/failure injection, table. Input: destination containing
 * KEEP, with either fputc or fclose returning an error for the temporary file.
 * Expected: US_ERR_IO; original bytes and source unchanged; no temporary file. */
static void test_storage_unit_write_and_close_failures(void) {
    static const struct { int write_error; int close_error; } cases[] = {
        /* The first numeric byte cannot be written. */ {1, 0},
        /* Closing the newly written temporary file reports failure. */ {0, 1}
    };
    const char *temporary = getenv("TMPDIR");
    size_t i;
    if (!temporary) temporary = "/tmp";
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        char directory[256], path[300], contents[5] = {0};
        us_repository_t repo = {0}, before;
        struct dirent *entry;
        DIR *dir;
        int fd, result, entries = 0;
        MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/storage-write-XXXXXX", temporary) < (int)sizeof(directory));
        MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
        MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/data", directory) < (int)sizeof(path));
        fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        MT_ASSERT_TRUE(fd >= 0);
        MT_ASSERT_INT_EQ(4, write(fd, "KEEP", 4));
        MT_ASSERT_INT_EQ(0, close(fd));
        repo.count = 1;
        strcpy(repo.products[0].sku, "SKU");
        strcpy(repo.products[0].name, "Item");
        repo.products[0].price_cents = 123;
        repo.products[0].stock = 4;
        before = repo;
        storage_fault_calls = 0;
        fail_storage_write = cases[i].write_error;
        fail_storage_close = cases[i].close_error;
        result = us_repository_save(&repo, path);
        fail_storage_write = fail_storage_close = 0;
        MT_ASSERT_INT_EQ(US_ERR_IO, result);
        MT_ASSERT_INT_EQ(1, storage_fault_calls);
        MT_ASSERT_TRUE(memcmp(&repo, &before, sizeof(repo)) == 0);
        MT_ASSERT_INT_EQ(1, repo.count);
        MT_ASSERT_STR_EQ("SKU", repo.products[0].sku);
        MT_ASSERT_STR_EQ("Item", repo.products[0].name);
        MT_ASSERT_INT_EQ(123, repo.products[0].price_cents);
        MT_ASSERT_INT_EQ(4, repo.products[0].stock);
        fd = open(path, O_RDONLY);
        MT_ASSERT_TRUE(fd >= 0);
        MT_ASSERT_INT_EQ(4, read(fd, contents, sizeof(contents)));
        MT_ASSERT_TRUE(memcmp(contents, "KEEP", 4) == 0);
        MT_ASSERT_INT_EQ(0, close(fd));
        dir = opendir(directory);
        MT_ASSERT_TRUE(dir != NULL);
        while ((entry = readdir(dir)) != NULL) {
            if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
                ++entries;
                MT_ASSERT_STR_EQ("data", entry->d_name);
            }
        }
        MT_ASSERT_INT_EQ(0, closedir(dir));
        MT_ASSERT_INT_EQ(1, entries);
        MT_ASSERT_INT_EQ(0, unlink(path));
        MT_ASSERT_INT_EQ(0, rmdir(directory));
    }
}

/* Requirement: a failed load must not replace the active repository.
 * Category: module/failure injection. Input: valid stored record; fclose is
 * forced to report failure after reading. Expected: US_ERR_IO and unchanged
 * active count and product fields. */
static void test_storage_unit_load_close_failure_preserves_state(void) {
    const char *directory = getenv("TMPDIR");
    char path[512];
    us_repository_t source = {0}, loaded = {0};
    int fd, result;
    if (!directory) directory = ".";
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/storage-close-XXXXXX", directory) < (int)sizeof(path));
    fd = mkstemp(path);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    source.count = 1;
    strcpy(source.products[0].sku, "NEW");
    strcpy(source.products[0].name, "Item");
    loaded.count = 1;
    strcpy(loaded.products[0].sku, "KEEP");
    strcpy(loaded.products[0].name, "Saved");
    loaded.products[0].price_cents = 77;
    loaded.products[0].stock = 3;
    MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
    storage_fault_calls = 0;
    fail_storage_close = 1;
    result = us_repository_load(&loaded, path);
    fail_storage_close = 0;
    MT_ASSERT_INT_EQ(US_ERR_IO, result);
    MT_ASSERT_INT_EQ(1, storage_fault_calls);
    MT_ASSERT_INT_EQ(1, loaded.count);
    MT_ASSERT_STR_EQ("KEEP", loaded.products[0].sku);
    MT_ASSERT_STR_EQ("Saved", loaded.products[0].name);
    MT_ASSERT_INT_EQ(77, loaded.products[0].price_cents);
    MT_ASSERT_INT_EQ(3, loaded.products[0].stock);
    MT_ASSERT_INT_EQ(0, unlink(path));
}

/* Requirement: failed save preserves the existing repository file.
 * Category: module/failure injection. Input: existing destination containing
 * KEEP; mkstemp succeeds and fdopen is forced to fail.
 * Expected: US_ERR_IO, descriptor closed, temporary file removed, original
 * destination and in-memory repository unchanged. */
static void test_storage_unit_fdopen_failure_cleans_up(void) {
    const char *temporary = getenv("TMPDIR");
    char directory[256], path[300], contents[5] = {0};
    us_repository_t repo = {0}, before = {0};
    struct dirent *entry;
    DIR *dir;
    int fd, result, entries = 0;
    if (!temporary) temporary = "/tmp";
    MT_ASSERT_TRUE(snprintf(directory, sizeof(directory), "%s/storage-fdopen-XXXXXX", temporary) < (int)sizeof(directory));
    MT_ASSERT_TRUE(mkdtemp(directory) != NULL);
    MT_ASSERT_TRUE(snprintf(path, sizeof(path), "%s/data", directory) < (int)sizeof(path));
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(4, write(fd, "KEEP", 4));
    MT_ASSERT_INT_EQ(0, close(fd));
    repo.count = 1;
    strcpy(repo.products[0].sku, "SKU");
    strcpy(repo.products[0].name, "Item");
    repo.products[0].price_cents = 123;
    repo.products[0].stock = 4;
    before = repo;
    failed_fd = -1;
    fail_fdopen = 1;
    result = us_repository_save(&repo, path);
    fail_fdopen = 0;
    MT_ASSERT_INT_EQ(US_ERR_IO, result);
    MT_ASSERT_TRUE(failed_fd >= 0);
    errno = 0;
    MT_ASSERT_TRUE(fcntl(failed_fd, F_GETFD) == -1 && errno == EBADF);
    MT_ASSERT_INT_EQ(before.count, repo.count);
    MT_ASSERT_STR_EQ(before.products[0].sku, repo.products[0].sku);
    MT_ASSERT_STR_EQ(before.products[0].name, repo.products[0].name);
    MT_ASSERT_INT_EQ(before.products[0].price_cents, repo.products[0].price_cents);
    MT_ASSERT_INT_EQ(before.products[0].stock, repo.products[0].stock);
    fd = open(path, O_RDONLY);
    MT_ASSERT_TRUE(fd >= 0);
    MT_ASSERT_INT_EQ(4, read(fd, contents, sizeof(contents)));
    MT_ASSERT_TRUE(memcmp(contents, "KEEP", 4) == 0);
    MT_ASSERT_INT_EQ(0, close(fd));
    dir = opendir(directory);
    MT_ASSERT_TRUE(dir != NULL);
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            ++entries;
            MT_ASSERT_STR_EQ("data", entry->d_name);
        }
    }
    MT_ASSERT_INT_EQ(0, closedir(dir));
    MT_ASSERT_INT_EQ(1, entries);
    MT_ASSERT_INT_EQ(0, unlink(path));
    MT_ASSERT_INT_EQ(0, rmdir(directory));
}
#endif

int main(void) {
#ifdef UNISHOP_WRAP_FDOPEN
    MT_RUN_UNIT(test_storage_unit_load_close_failure_preserves_state);
    MT_RUN_UNIT(test_storage_unit_write_and_close_failures);
    MT_RUN_UNIT(test_storage_unit_fdopen_failure_cleans_up);
#endif
    MT_RUN_UNIT(test_storage_unit_two_record_round_trip);
    MT_RUN_UNIT(test_storage_unit_rejects_bad_records);
    MT_RUN_UNIT(test_storage_unit_rejects_corrupted_fields);
    MT_RUN_UNIT(test_storage_unit_rejects_truncated_record);
    MT_RUN_UNIT(test_storage_unit_rejects_duplicate_skus_on_load);
    MT_RUN_UNIT(test_storage_unit_rejects_unavailable_paths);
    return MT_RESULT();
}
