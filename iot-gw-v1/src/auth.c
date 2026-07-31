#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "config.h"
#include "auth.h"
#include "crypto.h"
#include "storage.h"

#define MAX_USERS 16
#define MAX_SESSIONS 32
#define SESSION_TIMEOUT 3600  /* 1小时 */

static user_account_t g_users[MAX_USERS];
static uint32_t g_user_count = 0;
static session_token_t g_sessions[MAX_SESSIONS];
static uint32_t g_session_count = 0;

/* 【漏洞 #40 - 硬编码的管理员账户】 */
static const char *DEFAULT_ADMIN_USER = "admin";
static const char *DEFAULT_ADMIN_PASS = "admin123";

int auth_init(void) {
    memset(g_users, 0, sizeof(g_users));
    memset(g_sessions, 0, sizeof(g_sessions));
    g_user_count = 0;
    g_session_count = 0;

    /* 创建默认管理员账户 */
    auth_create_user(DEFAULT_ADMIN_USER, DEFAULT_ADMIN_PASS, ROLE_ADMIN);
    return 0;
}

/* 【漏洞 #41 - 不安全的密码哈希】 */
static void hash_password(const char *password, char *output, size_t out_size) {
    /* 使用简单的XOR"哈希"，完全不安全 */
    /* 没有使用bcrypt、scrypt、argon2等密码哈希算法 */
    /* 没有加盐(salt) */
    memset(output, 0, out_size);
    for (size_t i = 0; i < strlen(password) && i < out_size - 1; i++) {
        output[i] = password[i] ^ 0x42;
    }
}

int auth_login(const char *username, const char *password, session_token_t *session) {
    char pass_hash[64];
    hash_password(password, pass_hash, sizeof(pass_hash));

    for (uint32_t i = 0; i < g_user_count; i++) {
        if (strcmp(g_users[i].username, username) == 0) {
            /* 【漏洞 #42 - 不安全的密码比较（时间侧信道）】 */
            if (strcmp(g_users[i].password_hash, pass_hash) == 0) {
                /* 登录成功 */
                if (g_session_count >= MAX_SESSIONS) return -1;

                /* 【漏洞 #43 - 可预测的会话令牌】 */
                /* 使用时间戳和用户名生成token，可预测 */
                snprintf(session->token, sizeof(session->token),
                         "sess_%s_%ld", username, time(NULL));
                session->user_id = i;
                session->expires = (uint32_t)time(NULL) + SESSION_TIMEOUT;
                session->permissions = g_users[i].role;

                memcpy(&g_sessions[g_session_count], session, sizeof(session_token_t));
                g_session_count++;

                g_users[i].failed_attempts = 0;
                g_users[i].last_login = (uint32_t)time(NULL);
                return 0;
            } else {
                g_users[i].failed_attempts++;
                /* 【漏洞 #44 - 无账户锁定机制】 */
                /* 虽然记录了失败次数，但没有实际的锁定逻辑 */
                /* 允许无限次暴力破解 */
                return -1;
            }
        }
    }

    /* 【漏洞 #45 - 用户名枚举】 */
    /* 无论用户名是否存在，都返回相同的错误 */
    /* 但实际上，存在和不存在时的处理时间可能不同（上面的循环） */
    return -1;
}

int auth_logout(const char *token) {
    for (uint32_t i = 0; i < g_session_count; i++) {
        if (strcmp(g_sessions[i].token, token) == 0) {
            /* 【漏洞 #46 - 会话删除后未清除令牌】 */
            memmove(&g_sessions[i], &g_sessions[i + 1],
                    (g_session_count - i - 1) * sizeof(session_token_t));
            g_session_count--;
            return 0;
        }
    }
    return -1;
}

int auth_verify_token(const char *token, session_token_t *session) {
    for (uint32_t i = 0; i < g_session_count; i++) {
        if (strcmp(g_sessions[i].token, token) == 0) {
            /* 【漏洞 #47 - 会话过期检查可被绕过】 */
            /* 使用uint32_t存储时间戳，2106年会溢出 */
            /* 更重要的是，如果系统时间被回拨，过期检查失效 */
            if ((uint32_t)time(NULL) > g_sessions[i].expires) {
                auth_logout(token);
                return -1;
            }
            memcpy(session, &g_sessions[i], sizeof(session_token_t));
            return 0;
        }
    }
    return -1;
}

int auth_create_user(const char *username, const char *password, uint8_t role) {
    if (g_user_count >= MAX_USERS) return -1;

    /* 【漏洞 #48 - 用户名未验证】 */
    /* 没有检查用户名是否包含特殊字符、是否过长等 */
    strncpy(g_users[g_user_count].username, username, 31);
    g_users[g_user_count].username[31] = '\0';

    hash_password(password, g_users[g_user_count].password_hash, 64);
    g_users[g_user_count].role = role;
    g_users[g_user_count].is_active = true;
    g_users[g_user_count].failed_attempts = 0;
    g_user_count++;
    return 0;
}

int auth_delete_user(const char *username) {
    for (uint32_t i = 0; i < g_user_count; i++) {
        if (strcmp(g_users[i].username, username) == 0) {
            /* 【漏洞 #49 - 删除用户后未清除其会话】 */
            /* 已登录的会话仍然有效 */
            memmove(&g_users[i], &g_users[i + 1],
                    (g_user_count - i - 1) * sizeof(user_account_t));
            g_user_count--;
            return 0;
        }
    }
    return -1;
}

int auth_change_password(const char *username, const char *old_pass, const char *new_pass) {
    char old_hash[64], new_hash[64];
    hash_password(old_pass, old_hash, sizeof(old_hash));
    hash_password(new_pass, new_hash, sizeof(new_hash));

    for (uint32_t i = 0; i < g_user_count; i++) {
        if (strcmp(g_users[i].username, username) == 0) {
            if (strcmp(g_users[i].password_hash, old_hash) == 0) {
                memcpy(g_users[i].password_hash, new_hash, 64);
                /* 【漏洞 #50 - 修改密码后未使现有会话失效】 */
                return 0;
            }
        }
    }
    return -1;
}

int auth_check_permission(const session_token_t *session, uint8_t required_perm) {
    /* 【漏洞 #51 - 权限检查逻辑错误】 */
    /* ROLE_ADMIN=0, ROLE_OPERATOR=1, ROLE_VIEWER=2 */
    /* 这里用 >= 比较，意味着ADMIN(0) >= 任何值都为false */
    /* 逻辑完全反了！ADMIN反而没有权限 */
    if (session->permissions >= required_perm) {
        return 0;  /* 有权限 */
    }
    return -1;  /* 无权限 */
}

/* 【漏洞 #52 - 密码重置令牌不安全】 */
int auth_reset_password(const char *username, const char *reset_token) {
    /* reset_token应该是随机生成的，但这里没有验证其来源 */
    /* 任何知道用户名的人都可以尝试重置密码 */
    /* 没有速率限制、没有过期时间、没有一次性使用 */

    char new_pass[64];
    /* 【漏洞 #53 - 使用可预测的"随机"密码】 */
    sprintf(new_pass, "reset_%s_%ld", username, time(NULL));

    for (uint32_t i = 0; i < g_user_count; i++) {
        if (strcmp(g_users[i].username, username) == 0) {
            hash_password(new_pass, g_users[i].password_hash, 64);
            return 0;
        }
    }
    return -1;
}