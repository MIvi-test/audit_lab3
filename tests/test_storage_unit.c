#include "minitest.h"

#include "unishop/storage.h"

/* Requirement: repository lookup and search return matching products.
 * Category: normal. Input: two products and one updated entry for the same SKU.
 * Expected: US_OK for writes, two distinct entries, and the updated match. */
static void test_repository_updates_and_searches_existing_product(void) {
    us_repository_t repo = {0};
    us_product_t first = {0};
    us_product_t second = {0};
    us_product_t results[2] = {{0}};
    us_repository_init(&repo);

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&first, "A", "Blue book", 450, 3));
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&second, "B", "Red pen", 100, 4));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &first));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &second));
    first.stock = 5;
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &first));
    MT_ASSERT_INT_EQ(2, repo.count);
    MT_ASSERT_TRUE(us_repository_find(&repo, "C") == NULL);
    MT_ASSERT_TRUE(us_repository_find(&repo, "A") != NULL);
    MT_ASSERT_INT_EQ(5, us_repository_find(&repo, "A")->stock);
    MT_ASSERT_INT_EQ(1, us_repository_search(&repo, "book", results, 2));
    MT_ASSERT_STR_EQ("A", results[0].sku);
    MT_ASSERT_INT_EQ(5, results[0].stock);
}

/* Requirement: saving and loading a repository preserves its entries.
 * Category: normal. Input: one product and a local scratch file.
 * Expected: US_OK for save/load and all fields restored. */
static void test_repository_round_trip_preserves_product_values(void) {
    static const char path[] = "unishop-storage-unit-roundtrip.bin";
    us_repository_t source = {0};
    us_repository_t loaded = {0};
    us_product_t product = {0};

    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A-10", "Book", 499, 7));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&source, &product));
    MT_ASSERT_INT_EQ(US_OK, us_repository_save(&source, path));
    const int load_status = us_repository_load(&loaded, path);
    const int remove_status = remove(path);
    MT_ASSERT_INT_EQ(US_OK, load_status);
    MT_ASSERT_INT_EQ(0, remove_status);
    MT_ASSERT_INT_EQ(1, loaded.count);
    MT_ASSERT_STR_EQ("A-10", loaded.products[0].sku);
    MT_ASSERT_STR_EQ("Book", loaded.products[0].name);
    MT_ASSERT_INT_EQ(499, loaded.products[0].price_cents);
    MT_ASSERT_INT_EQ(7, loaded.products[0].stock);
}

/* Requirement: pointer validation and failed file opens preserve the repository.
 * Category: failure injection/negative. Input: NULL arguments and an empty path.
 * Expected: US_ERR_ARGUMENT or US_ERR_IO; original product remains present. */
static void test_repository_rejects_missing_arguments_and_files(void) {
    us_repository_t repo = {0};
    us_product_t product = {0};
    MT_ASSERT_INT_EQ(US_OK, us_product_init(&product, "A", "A", 500, 1));
    MT_ASSERT_INT_EQ(US_OK, us_repository_put(&repo, &product));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_put(NULL, &product));
    MT_ASSERT_TRUE(us_repository_find(&repo, NULL) == NULL);
    MT_ASSERT_INT_EQ(0, us_repository_search(&repo, "A", NULL, 0));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_save(&repo, NULL));
    MT_ASSERT_INT_EQ(US_ERR_ARGUMENT, us_repository_load(NULL, ""));
    MT_ASSERT_INT_EQ(US_ERR_IO, us_repository_save(&repo, ""));
    MT_ASSERT_INT_EQ(US_ERR_IO, us_repository_load(&repo, ""));
    MT_ASSERT_INT_EQ(1, repo.count);
    MT_ASSERT_STR_EQ("A", repo.products[0].sku);
}

int main(void) {
    MT_RUN(test_repository_updates_and_searches_existing_product);
    MT_RUN(test_repository_round_trip_preserves_product_values);
    MT_RUN(test_repository_rejects_missing_arguments_and_files);
    return MT_RESULT();
}
