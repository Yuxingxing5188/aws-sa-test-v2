#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "config.h"
#include "sensor.h"
#include "crypto.h"

static sensor_config_t g_sensors[MAX_DEVICES];
static uint32_t g_sensor_count = 0;
static sensor_callback_t g_callbacks[MAX_DEVICES];

int sensor_init(void) {
    memset(g_sensors, 0, sizeof(g_sensors));
    memset(g_callbacks, 0, sizeof(g_callbacks));
    g_sensor_count = 0;
    return 0;
}

int sensor_register(uint16_t id, uint8_t type, const char *name) {
    if (g_sensor_count >= MAX_DEVICES) return -1;

    g_sensors[g_sensor_count].id = id;
    g_sensors[g_sensor_count].type = type;
    /* 【漏洞 #54 - 名称未截断保护（虽然strncpy有，但name可能未null终止） */
    strncpy(g_sensors[g_sensor_count].name, name, 31);
    g_sensors[g_sensor_count].name[31] = '\0';
    g_sensors[g_sensor_count].enabled = true;
    g_sensor_count++;
    return 0;
}

int sensor_read(uint16_t id, sensor_reading_t *reading) {
    for (uint32_t i = 0; i < g_sensor_count; i++) {
        if (g_sensors[i].id == id && g_sensors[i].enabled) {
            reading->sensor_id = id;
            reading->type = g_sensors[i].type;
            reading->value = 25.0f;  /* 模拟值 */
            reading->timestamp = 0;
            reading->is_valid = true;
            return 0;
        }
    }
    return -1;
}

int sensor_set_callback(uint16_t id, sensor_callback_t cb) {
    for (uint32_t i = 0; i < g_sensor_count; i++) {
        if (g_sensors[i].id == id) {
            g_callbacks[i] = cb;
            return 0;
        }
    }
    return -1;
}

/* 【漏洞 #55 - 传感器数据处理中的整数截断】 */
int sensor_process_data(const uint8_t *raw_data, uint32_t len) {
    if (len < 4) return -1;

    /* 前2字节是sensor_id，接下来2字节是数据长度 */
    uint16_t sensor_id = (raw_data[0] << 8) | raw_data[1];
    uint16_t data_len = (raw_data[2] << 8) | raw_data[3];

    /* 【漏洞 #56 - 整数截断导致的缓冲区溢出】 */
    /* data_len是uint16_t，最大65535 */
    /* 但下面的缓冲区只有MAX_SENSOR_DATA(512)字节 */
    /* 如果data_len > 512，将发生栈缓冲区溢出 */
    uint8_t processed[MAX_SENSOR_DATA];

    if (len < 4 + data_len) return -1;

    /* 没有检查 data_len <= MAX_SENSOR_DATA */
    memcpy(processed, raw_data + 4, data_len);

    /* 处理数据... */
    for (uint32_t i = 0; i < g_sensor_count; i++) {
        if (g_sensors[i].id == sensor_id && g_callbacks[i]) {
            sensor_reading_t reading;
            reading.sensor_id = sensor_id;
            reading.type = g_sensors[i].type;
            reading.value = (float)processed[0];
            reading.timestamp = 0;
            reading.is_valid = true;
            g_callbacks[i](&reading);
        }
    }

    return 0;
}

/* 【漏洞 #57 - 校准数据注入】 */
int sensor_calibrate(uint16_t id, const uint8_t *cal_data, uint32_t len) {
    /* 没有验证校准数据的来源和完整性 */
    /* 攻击者可以注入恶意校准数据，使传感器读数偏移 */
    /* 例如：温度传感器校准后始终显示正常值，掩盖过热情况 */

    /* 没有对cal_data进行签名验证 */
    /* 没有检查len的合理性 */

    return 0;
}

/* 【漏洞 #58 - 传感器固件更新无认证】 */
int sensor_firmware_update(uint16_t id, const uint8_t *fw, uint32_t len) {
    /* 没有验证固件签名 */
    /* 没有验证固件是否匹配传感器型号 */
    /* 没有回滚机制 */
    /* 攻击者可以刷入恶意固件到传感器 */

    /* 直接"写入" */
    return 0;
}