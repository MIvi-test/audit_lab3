#define _POSIX_C_SOURCE 200809L

#include "unishop/auth.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static int valid_password(const char *password) {
    size_t length = 0;
    int has_letter = 0;
    int has_digit = 0;
    while (password[length] != '\0') {
        unsigned char ch = (unsigned char)password[length++];
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) has_letter = 1;
        if (ch >= '0' && ch <= '9') has_digit = 1;
    }
    return length >= 8 && has_letter && has_digit;
}

#define PASSWORD_SALT_BYTES 16
#define PASSWORD_KEY_BYTES 32
#define PASSWORD_ITERATIONS 600000
#define PASSWORD_PREFIX "$p5$600000$"
#define PASSWORD_PREFIX_LEN (sizeof(PASSWORD_PREFIX) - 1)
#define PASSWORD_ENCODED_LEN (PASSWORD_PREFIX_LEN + 2 * PASSWORD_SALT_BYTES + 1 + 2 * PASSWORD_KEY_BYTES)

static void encode_hex(char *output, const unsigned char *input, size_t length) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < length; ++i) {
        output[2 * i] = digits[input[i] >> 4];
        output[2 * i + 1] = digits[input[i] & 15];
    }
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    return -1;
}

static int decode_hex(unsigned char *output, const char *input, size_t length) {
    size_t i;
    for (i = 0; i < length; ++i) {
        int high = hex_value(input[2 * i]);
        int low = hex_value(input[2 * i + 1]);
        if (high < 0 || low < 0) return 0;
        output[i] = (unsigned char)((high << 4) | low);
    }
    return 1;
}

static int derive_password(const char *password, const unsigned char *salt,
                           unsigned char *key) {
    size_t length = strlen(password);
    if (length > INT_MAX) return 0;
    return PKCS5_PBKDF2_HMAC(password, (int)length, salt, PASSWORD_SALT_BYTES,
                             PASSWORD_ITERATIONS, EVP_sha256(), PASSWORD_KEY_BYTES, key) == 1;
}

static int create_password_hash(const char *password, char *output) {
    unsigned char salt[PASSWORD_SALT_BYTES], key[PASSWORD_KEY_BYTES];
    if (RAND_bytes(salt, sizeof(salt)) != 1) return 0;
    if (!derive_password(password, salt, key)) {
        OPENSSL_cleanse(key, sizeof(key));
        return 0;
    }
    memcpy(output, PASSWORD_PREFIX, PASSWORD_PREFIX_LEN);
    encode_hex(output + PASSWORD_PREFIX_LEN, salt, sizeof(salt));
    output[PASSWORD_PREFIX_LEN + 2 * PASSWORD_SALT_BYTES] = '$';
    encode_hex(output + PASSWORD_PREFIX_LEN + 2 * PASSWORD_SALT_BYTES + 1, key, sizeof(key));
    output[PASSWORD_ENCODED_LEN] = '\0';
    OPENSSL_cleanse(key, sizeof(key));
    return 1;
}

static int verify_password(const char *password, const char *encoded) {
    unsigned char salt[PASSWORD_SALT_BYTES], expected[PASSWORD_KEY_BYTES], actual[PASSWORD_KEY_BYTES];
    int equal;
    if (strnlen(encoded, PASSWORD_ENCODED_LEN + 1) != PASSWORD_ENCODED_LEN ||
        memcmp(encoded, PASSWORD_PREFIX, PASSWORD_PREFIX_LEN) != 0 ||
        encoded[PASSWORD_PREFIX_LEN + 2 * PASSWORD_SALT_BYTES] != '$' ||
        !decode_hex(salt, encoded + PASSWORD_PREFIX_LEN, sizeof(salt)) ||
        !decode_hex(expected, encoded + PASSWORD_PREFIX_LEN + 2 * PASSWORD_SALT_BYTES + 1, sizeof(expected))) return 0;
    if (!derive_password(password, salt, actual)) {
        OPENSSL_cleanse(actual, sizeof(actual));
        return -1;
    }
    equal = CRYPTO_memcmp(expected, actual, sizeof(actual)) == 0;
    OPENSSL_cleanse(actual, sizeof(actual));
    OPENSSL_cleanse(expected, sizeof(expected));
    return equal;
}

static unsigned char lower_ascii(unsigned char ch) {
    return ch >= 'A' && ch <= 'Z' ? (unsigned char)(ch + ('a' - 'A')) : ch;
}

static int username_equal(const char *stored, const char *username) {
    size_t i = 0;
    while (stored[i] && username[i] &&
           (unsigned char)stored[i] == lower_ascii((unsigned char)username[i])) {
        ++i;
    }
    return stored[i] == '\0' && username[i] == '\0';
}

static us_user_t *find_user(us_auth_t *auth, const char *username) {
    size_t i;
    for (i = 0; i < auth->count; ++i) {
        if (username_equal(auth->users[i].username, username)) {
            return &auth->users[i];
        }
    }
    return NULL;
}

void us_auth_init(us_auth_t *auth) {
    if (auth) {
        auth->count = 0;
    }
}

int us_auth_register(us_auth_t *auth, const char *username, const char *password,
                     const char *email) {
    us_user_t *user;
    size_t i;
    char password_hash[sizeof(user->password_hash)];
    if (!auth || !username || !password || !email || !valid_password(password)) {
        return US_ERR_ARGUMENT;
    }
    if (strlen(username) >= US_USER_MAX || strlen(email) >= US_EMAIL_MAX) {
        return US_ERR_RANGE;
    }
    if (find_user(auth, username)) {
        return US_ERR_STATE;
    }
    if (auth->count >= US_USERS_MAX) {
        return US_ERR_RANGE;
    }
    if (!create_password_hash(password, password_hash)) return US_ERR_IO;
    user = &auth->users[auth->count++];
    for (i = 0; username[i] != '\0'; ++i) {
        user->username[i] = (char)lower_ascii((unsigned char)username[i]);
    }
    user->username[i] = '\0';
    memcpy(user->password_hash, password_hash, PASSWORD_ENCODED_LEN + 1);
    strcpy(user->email, email);
    user->failed_attempts = 0;
    user->locked_until = 0;
    user->reset_token[0] = '\0';
    user->reset_expires = 0;
    return US_OK;
}

int us_auth_login(us_auth_t *auth, const char *username, const char *password, time_t now) {
    int verified;
    us_user_t *user;
    if (!auth || !username || !password) {
        return US_ERR_ARGUMENT;
    }
    user = find_user(auth, username);
    if (!user || (user->locked_until && now < user->locked_until)) {
        return US_ERR_AUTH;
    }
    verified = verify_password(password, user->password_hash);
    if (verified < 0) return US_ERR_IO;
    if (!verified) {
        if (user->failed_attempts >= 4) {
            const uintmax_t time_max = UINTMAX_MAX >>
                ((sizeof(uintmax_t) - sizeof(time_t)) * CHAR_BIT + 1);
            _Static_assert((time_t)-1 < (time_t)0 && sizeof(time_t) <= sizeof(uintmax_t),
                           "signed integer time_t required");
            if (now > 0 && (uintmax_t)now > time_max - 600) return US_ERR_RANGE;
            user->failed_attempts = 5;
            user->locked_until = now + (time_t)600;
        } else {
            user->failed_attempts++;
        }
        return US_ERR_AUTH;
    }
    user->failed_attempts = 0;
    user->locked_until = 0;
    return US_OK;
}

int us_auth_issue_reset(us_auth_t *auth, const char *username, time_t now,
                        char *token, size_t token_size) {
    us_user_t *user;
    unsigned char random_bytes[(US_TOKEN_MAX - 1) / 2];
    static const char hex[] = "0123456789abcdef";
    char generated[US_TOKEN_MAX];
    size_t length = sizeof(random_bytes) * 2 + 1;
    size_t offset = 0;
    size_t i;
    time_t expires;
    const uintmax_t time_max = UINTMAX_MAX >>
        ((sizeof(uintmax_t) - sizeof(time_t)) * CHAR_BIT + 1);
    _Static_assert((time_t)-1 < (time_t)0 && sizeof(time_t) <= sizeof(uintmax_t),
                   "signed integer time_t required");
    if (!auth || !username || !token) {
        return US_ERR_ARGUMENT;
    }
    user = find_user(auth, username);
    if (!user) {
        return US_ERR_NOT_FOUND;
    }
    if (token_size < length) {
        return US_ERR_RANGE;
    }
    if (now > 0 && (uintmax_t)now > time_max - 900) {
        return US_ERR_RANGE;
    }
    expires = now + (time_t)900;
    while (offset < sizeof(random_bytes)) {
        ssize_t count = getrandom(random_bytes + offset, sizeof(random_bytes) - offset, 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return US_ERR_IO;
        offset += (size_t)count;
    }
    for (i = 0; i < sizeof(random_bytes); ++i) {
        generated[i * 2] = hex[random_bytes[i] >> 4];
        generated[i * 2 + 1] = hex[random_bytes[i] & 15];
    }
    generated[length - 1] = '\0';
    memcpy(user->reset_token, generated, length);
    user->reset_expires = expires;
    memcpy(token, generated, length);
    return US_OK;
}

int us_auth_reset_password(us_auth_t *auth, const char *username, const char *token,
                           const char *new_password, time_t now) {
    us_user_t *user;
    char password_hash[sizeof(user->password_hash)];
    if (!auth || !username || !token || !new_password) {
        return US_ERR_ARGUMENT;
    }
    user = find_user(auth, username);
    if (!user || user->reset_token[0] == '\0' ||
        strcmp(user->reset_token, token) != 0 || now >= user->reset_expires) {
        return US_ERR_AUTH;
    }
    if (!valid_password(new_password)) {
        return US_ERR_ARGUMENT;
    }
    if (!create_password_hash(new_password, password_hash)) return US_ERR_IO;
    memcpy(user->password_hash, password_hash, PASSWORD_ENCODED_LEN + 1);
    user->reset_token[0] = '\0';
    user->reset_expires = 0;
    return US_OK;
}
