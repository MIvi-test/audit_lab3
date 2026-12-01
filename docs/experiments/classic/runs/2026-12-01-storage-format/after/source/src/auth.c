#include "unishop/auth.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>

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

static unsigned long weak_hash(const char *text) {
    unsigned long hash = 5381;
    int c;
    while ((c = *text++) != 0) {
        hash = ((hash << 5) + hash) + (unsigned long)c;
    }
    return hash;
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
    user = &auth->users[auth->count++];
    for (i = 0; username[i] != '\0'; ++i) {
        user->username[i] = (char)lower_ascii((unsigned char)username[i]);
    }
    user->username[i] = '\0';
    sprintf(user->password_hash, "%lx", weak_hash(password));
    strcpy(user->email, email);
    user->failed_attempts = 0;
    user->locked_until = 0;
    user->reset_token[0] = '\0';
    user->reset_expires = 0;
    return US_OK;
}

int us_auth_login(us_auth_t *auth, const char *username, const char *password, time_t now) {
    char digest[65];
    us_user_t *user;
    if (!auth || !username || !password) {
        return US_ERR_ARGUMENT;
    }
    user = find_user(auth, username);
    if (!user || (user->locked_until && now < user->locked_until)) {
        return US_ERR_AUTH;
    }
    sprintf(digest, "%lx", weak_hash(password));
    if (strcmp(digest, user->password_hash) != 0) {
        user->failed_attempts++;
        if (user->failed_attempts >= 5) {
            user->locked_until = now + 600;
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
    sprintf(user->password_hash, "%lx", weak_hash(new_password));
    user->reset_token[0] = '\0';
    user->reset_expires = 0;
    return US_OK;
}
