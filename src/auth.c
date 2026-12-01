#include "unishop/auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    unsigned value;
    char generated[US_TOKEN_MAX];
    size_t length;
    if (!auth || !username || !token) {
        return US_ERR_ARGUMENT;
    }
    user = find_user(auth, username);
    if (!user) {
        return US_ERR_NOT_FOUND;
    }
    value = (unsigned)rand();
    snprintf(generated, sizeof(generated), "%08x", value);
    length = strlen(generated) + 1;
    if (token_size < length) {
        return US_ERR_RANGE;
    }
    memcpy(user->reset_token, generated, length);
    user->reset_expires = now + 900;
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
