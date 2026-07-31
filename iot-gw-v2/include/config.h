#ifndef CONFIG_H
#define CONFIG_H

#define DEVICE_SERIAL_LEN 16
#define MAX_BUFFER_SIZE 256
#define CRYPTO_KEY_SIZE 16
#define MAX_CMD_LEN 128

// 漏洞：硬编码凭证
#define ADMIN_PASSWORD "Admin@12345"
#define SSH_PRIVATE_KEY "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."
#define WIFI_PSK "my_wifi_secret_2024"

#endif
