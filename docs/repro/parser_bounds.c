/* Standalone baseline reproduction; compile with UBSan as documented in the report. */
#include "minitest.h"
#include "unishop/files.h"

/* Requirement: malformed input must be rejected without undefined behavior.
 * Category: negative/boundary. Input: 96 bytes of 'A', no CSV separators.
 * Expected: an error status and no UBSan diagnostic or out-of-bounds access.
 * Scope: standalone evidence; not part of the three original baseline tests. */
static void test_parser_rejects_full_buffer_input(void) {
    uint8_t input[96];
    us_product_t product = {0};
    memset(input, 'A', sizeof(input));
    MT_ASSERT_TRUE(us_parse_product_line(input, sizeof(input), &product) != US_OK);
}

int main(void) {
    MT_RUN(test_parser_rejects_full_buffer_input);
    return MT_RESULT();
}
