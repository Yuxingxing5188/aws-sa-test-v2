#ifndef SENSOR_H
#define SENSOR_H

#include <stdint.h>
#include <stdbool.h>

typedef struct {
    uint16_t sensor_id;
    uint8_t  type;
    float    value;
    uint32_t timestamp;
    bool     is_valid;
} sensor_reading_t;

typedef struct {
    uint16_t id;
    char     name[32];
    uint8_t  type;
    uint32_t interval_ms;
    bool     enabled;
    float    threshold_high;
    float    threshold_low;
} sensor_config_t;

typedef void (*sensor_callback_t)(const sensor_reading_t *reading);

int sensor_init(void);
int sensor_register(uint16_t id, uint8_t type, const char *name);
int sensor_read(uint16_t id, sensor_reading_t *reading);
int sensor_set_callback(uint16_t id, sensor_callback_t cb);
int sensor_process_data(const uint8_t *raw_data, uint32_t len);
int sensor_calibrate(uint16_t id, const uint8_t *cal_data, uint32_t len);
int sensor_firmware_update(uint16_t id, const uint8_t *fw, uint32_t len);

#endif /* SENSOR_H */