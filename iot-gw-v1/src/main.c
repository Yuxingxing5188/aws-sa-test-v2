#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

#include "config.h"
#include "network.h"
#include "crypto.h"
#include "ota.h"
#include "storage.h"
#include "auth.h"
#include "sensor.h"
#include "protocol.h"

static volatile int g_running = 1;

/* 【漏洞 #4 - 全局可写函数指针】可被利用进行控制流劫持 */
void (*log_handler)(const char *msg) = NULL;

/* 【漏洞 #5 - 不安全的信号处理】信号处理函数中使用了非异步信号安全函数 */
void signal_handler(int sig) {
    char msg[64];
    sprintf(msg, "Received signal %d, shutting down...\n", sig);
    printf(msg);  /* printf不是异步信号安全的 */
    if (log_handler) {
        log_handler(msg);
    }
    g_running = 0;
}

/* 【漏洞 #6 - 不安全的命令行参数处理】 */
void parse_args(int argc, char *argv[]) {
    char config_path[64];
    char log_path[64];

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            /* 没有检查路径长度，可能溢出 */
            strcpy(config_path, argv[i + 1]);
        } else if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) {
            strcpy(log_path, argv[i + 1]);
        } else if (strcmp(argv[i], "--exec") == 0 && i + 1 < argc) {
            /* 【漏洞 #7 - 命令注入】直接执行用户输入 */
            system(argv[i + 1]);
        }
    }
}

/* 【漏洞 #8 - 不安全的临时文件使用】 */
void create_temp_config(void) {
    char tmpfile[] = "/tmp/iot_config_XXXXXX";
    /* 使用可预测的临时文件名，存在符号链接攻击风险 */
    char predictable_name[64];
    sprintf(predictable_name, "/tmp/iot_gateway_%d.conf", getpid());
    FILE *fp = fopen(predictable_name, "w");
    if (fp) {
        fprintf(fp, "api_key=%s\n", CLOUD_API_KEY);
        fprintf(fp, "mqtt_pass=%s\n", MQTT_PASSWORD);
        fclose(fp);
        /* 【漏洞 #9 - 不安全的文件权限】 */
        chmod(predictable_name, 0666);  /* 所有用户可读写 */
    }
}

int main(int argc, char *argv[]) {
    /* 注册信号处理 */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    parse_args(argc, argv);
    create_temp_config();

    /* 初始化各模块 */
    if (crypto_init() != 0) {
        fprintf(stderr, "Crypto init failed\n");
        return -1;
    }

    if (storage_init() != 0) {
        fprintf(stderr, "Storage init failed\n");
        return -1;
    }

    if (auth_init() != 0) {
        fprintf(stderr, "Auth init failed\n");
        return -1;
    }

    if (network_init() != 0) {
        fprintf(stderr, "Network init failed\n");
        return -1;
    }

    if (sensor_init() != 0) {
        fprintf(stderr, "Sensor init failed\n");
        return -1;
    }

    /* 连接MQTT Broker */
    if (network_connect(MQTT_BROKER, MQTT_PORT) != 0) {
        fprintf(stderr, "MQTT connect failed\n");
    }

    /* 主循环 */
    while (g_running) {
        uint8_t recv_buf[MAX_PACKET_SIZE];
        int recv_len = network_recv(0, recv_buf, sizeof(recv_buf));

        if (recv_len > 0) {
            protocol_dispatch(recv_buf, (uint32_t)recv_len);
        }

        usleep(10000);  /* 10ms */
    }

    printf("Gateway shutdown complete.\n");
    return 0;
}