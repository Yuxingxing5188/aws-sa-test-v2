#ifndef CONFIG_H
#define CONFIG_H

/* 【漏洞 #1 - 硬编码凭证】硬编码的WiFi密码和API密钥 */
#define WIFI_SSID           "IoT_Gateway_2024"
#define WIFI_PASSWORD       "SuperSecret123!"
#define CLOUD_API_KEY       "sk-live-4f8a2b1c9d3e7f6a5b4c3d2e1f0a9b8c"
#define MQTT_BROKER         "mqtt.cloud-iot.example.com"
#define MQTT_USERNAME       "admin"
#define MQTT_PASSWORD       "P@ssw0rd!2024"

/* 【漏洞 #2 - 不安全的默认配置】调试模式默认开启 */
#define DEBUG_MODE          1
#define VERBOSE_LOGGING     1

/* 缓冲区大小定义 */
#define MAX_PACKET_SIZE     1024
#define MAX_CMD_LEN         256
#define MAX_PATH_LEN        128
#define MAX_USERNAME_LEN    32
#define MAX_PASSWORD_LEN    64
#define MAX_SENSOR_DATA     512
#define OTA_CHUNK_SIZE      4096
#define LOG_BUFFER_SIZE     2048
#define MAX_DEVICES         64
#define MAX_RULES           32

/* 网络配置 */
#define HTTP_PORT           80
#define HTTPS_PORT          443
#define MQTT_PORT           1883
#define COAP_PORT           5683

/* 【漏洞 #3 - 不安全的端口配置】使用非加密HTTP端口作为默认 */
#define DEFAULT_API_PORT    HTTP_PORT

/* 存储配置 */
#define FLASH_BASE_ADDR     0x08000000
#define CONFIG_SECTOR       0x08010000
#define OTA_SECTOR          0x08020000
#define LOG_SECTOR          0x08030000

/* 看门狗配置 */
#define WDT_TIMEOUT_MS      5000

#endif /* CONFIG_H */