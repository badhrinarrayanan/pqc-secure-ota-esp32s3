
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "nvs_flash.h"

#include "wifi_credentials.h"

static const char *TAG = "PQC_OTA";

typedef struct
{
    uint32_t request_id;
    uint32_t firmware_version;
} ota_request_t;

static QueueHandle_t ota_queue = NULL;


/* Wi-Fi event handler */
static void wifi_event_handler(
    void *arg,
    esp_event_base_t event_base,
    int32_t event_id,
    void *event_data)
{
    if (event_base == WIFI_EVENT &&
        event_id == WIFI_EVENT_STA_START)
    {
        esp_wifi_connect();
    }
    else if (event_base == WIFI_EVENT &&
             event_id == WIFI_EVENT_STA_DISCONNECTED)
    {
        ESP_LOGW(TAG, "Wi-Fi disconnected. Reconnecting...");
        esp_wifi_connect();
    }
    else if (event_base == IP_EVENT &&
             event_id == IP_EVENT_STA_GOT_IP)
    {
        ip_event_got_ip_t *event =
            (ip_event_got_ip_t *)event_data;

        ESP_LOGI(TAG, "Wi-Fi connected successfully");
        ESP_LOGI(TAG, "ESP32 IP: " IPSTR,
                 IP2STR(&event->ip_info.ip));

        ESP_LOGI(TAG, "Expected reserved IP: 192.168.1.20");
    }
}


/* Initialize Wi-Fi */
static void wifi_init(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());

    ESP_ERROR_CHECK(esp_netif_init());

    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();

    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(
        esp_event_handler_register(
            WIFI_EVENT,
            ESP_EVENT_ANY_ID,
            &wifi_event_handler,
            NULL));

    ESP_ERROR_CHECK(
        esp_event_handler_register(
            IP_EVENT,
            IP_EVENT_STA_GOT_IP,
            &wifi_event_handler,
            NULL));

    wifi_config_t wifi_config = {0};

    strncpy((char *)wifi_config.sta.ssid,
            WIFI_SSID,
            sizeof(wifi_config.sta.ssid) - 1);

    strncpy((char *)wifi_config.sta.password,
            WIFI_PASSWORD,
            sizeof(wifi_config.sta.password) - 1);

    wifi_config.sta.threshold.authmode =
        WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(
        esp_wifi_set_mode(WIFI_MODE_STA));

    ESP_ERROR_CHECK(
        esp_wifi_set_config(
            WIFI_IF_STA,
            &wifi_config));

    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "Wi-Fi initialization completed");
}


/* Application task */
void application_task(void *pvParameters)
{
    while (1)
    {
        printf("[APPLICATION] Device application running\n");
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}


/* Communication task */
void communication_task(void *pvParameters)
{
    ota_request_t request;

    uint32_t request_counter = 1;

    while (1)
    {
        request.request_id = request_counter;
        request.firmware_version = 2;

        printf("[COMMUNICATION] Sending OTA request #%lu\n",
               (unsigned long)request.request_id);

        if (xQueueSend(ota_queue, &request,
                       pdMS_TO_TICKS(1000)) == pdPASS)
        {
            printf("[COMMUNICATION] OTA request sent successfully\n");
        }
        else
        {
            printf("[COMMUNICATION] Queue is full\n");
        }

        request_counter++;

        vTaskDelay(pdMS_TO_TICKS(10000));
    }
}


/* OTA task */
void ota_task(void *pvParameters)
{
    ota_request_t received_request;

    while (1)
    {
        if (xQueueReceive(ota_queue, &received_request,
                          portMAX_DELAY) == pdPASS)
        {
            printf("[OTA] Request received: ID=%lu, Version=%lu\n",
                   (unsigned long)received_request.request_id,
                   (unsigned long)received_request.firmware_version);
        }
    }
}


/* Monitoring task */
void monitoring_task(void *pvParameters)
{
    while (1)
    {
        printf("[MONITORING] System monitoring active\n");
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}


/* Application entry point */
void app_main(void)
{
    printf("\n====================================\n");
    printf("     PQC SECURE OTA PROJECT\n");
    printf("     Wi-Fi + FreeRTOS Test\n");
    printf("====================================\n");

    wifi_init();

    ota_queue = xQueueCreate(5, sizeof(ota_request_t));

    if (ota_queue == NULL)
    {
        ESP_LOGE(TAG, "Queue creation failed");
        return;
    }

    xTaskCreate(application_task, "Application", 3072, NULL, 2, NULL);
    xTaskCreate(communication_task, "Communication", 3072, NULL, 2, NULL);
    xTaskCreate(ota_task, "OTA", 4096, NULL, 2, NULL);
    xTaskCreate(monitoring_task, "Monitoring", 3072, NULL, 1, NULL);

    ESP_LOGI(TAG, "All application tasks created");
}
