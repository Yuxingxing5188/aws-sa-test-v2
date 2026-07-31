#ifndef AUTH_H
#define AUTH_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    char username[32];
    char password_hash[64];
    uint8_t role;
    bool is_active;
    uint32_t failed_attempts;
    uint32_t last_login;
} user_account_t;

typedef struct {
    char token[128];
    uint32_t user_id;
    uint32_t expires;
    uint8_t permissions;
} session_token_t;

#define ROLE_ADMIN      0
#define ROLE_OPERATOR   1
#define ROLE_VIEWER     2

int auth_init(void);
int auth_login(const char *username, const char *password, session_token_t *session);
int auth_logout(const char *token);
int auth_verify_token(const char *token, session_token_t *session);
int auth_create_user(const char *username, const char *password, uint8_t role);
int auth_delete_user(const char *username);
int auth_change_password(const char *username, const char *old_pass, const char *new_pass);
int auth_check_permission(const session_token_t *session, uint8_t required_perm);
int auth_reset_password(const char *username, const char *reset_token);

#endif /* AUTH_H */