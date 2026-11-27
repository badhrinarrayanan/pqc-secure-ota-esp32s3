
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/event_groups.h"

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_http_client.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "nvs_flash.h"

#include "wifi_credentials.h"
#include "security/firmware_verify.h"

/* =========================================
   PROJECT CONFIGURATION
   ========================================= */

/* 1 = Bootstrap V1
   2 = OTA Update V2 */
#define APP_VERSION_NUM 2

#define OTA_TARGET_VERSION 2

#define OTA_URL "http://192.168.1.10:8000/pqc_secure_ota.bin"
#define TEST_DIGEST_URL \
    "http://192.168.1.10:8000/firmware_digest.bin"

#define TEST_VALID_SIGNATURE_URL \
    "http://192.168.1.10:8000/valid_signature.sig"

#define TEST_TAMPERED_SIGNATURE_URL \
    "http://192.168.1.10:8000/tampered_signature.sig"

#define WIFI_CONNECTED_BIT BIT0

static const char *TAG = "PQC_OTA";

/* =========================================
   GLOBAL OBJECTS
   ========================================= */

static QueueHandle_t ota_queue = NULL;

static EventGroupHandle_t wifi_event_group = NULL;

typedef struct
{
    uint32_t request_id;
    uint32_t firmware_version;
} ota_request_t;


/* =========================================
   WIFI EVENT HANDLER
   ========================================= */

static void wifi_event_handler(
    void *arg,
    esp_event_base_t event_base,
    int32_t event_id,
    void *event_data)
{
    if (event_base == WIFI_EVENT &&
        event_id == WIFI_EVENT_STA_START)
    {
        ESP_LOGI(TAG, "Connecting to Wi-Fi...");
        esp_wifi_connect();
    }

    else if (event_base == WIFI_EVENT &&
             event_id == WIFI_EVENT_STA_DISCONNECTED)
    {
        ESP_LOGW(TAG, "Wi-Fi disconnected");

        /* Clear connection status */
        xEventGroupClearBits(
            wifi_event_group,
            WIFI_CONNECTED_BIT
        );

        ESP_LOGI(TAG, "Reconnecting...");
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

        /* Notify OTA task that network is ready */
        xEventGroupSetBits(
            wifi_event_group,
            WIFI_CONNECTED_BIT
        );
    }
}


/* =========================================
   WIFI INITIALIZATION
   ========================================= */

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
            wifi_event_handler,
            NULL
        )
    );

    ESP_ERROR_CHECK(
        esp_event_handler_register(
            IP_EVENT,
            IP_EVENT_STA_GOT_IP,
            wifi_event_handler,
            NULL
        )
    );

    wifi_config_t wifi_config = {0};

    strncpy(
        (char *)wifi_config.sta.ssid,
        WIFI_SSID,
        sizeof(wifi_config.sta.ssid) - 1
    );

    strncpy(
        (char *)wifi_config.sta.password,
        WIFI_PASSWORD,
        sizeof(wifi_config.sta.password) - 1
    );

    wifi_config.sta.threshold.authmode =
        WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(
        esp_wifi_set_mode(WIFI_MODE_STA)
    );

    ESP_ERROR_CHECK(
        esp_wifi_set_config(
            WIFI_IF_STA,
            &wifi_config
        )
    );

    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "Wi-Fi initialization completed");
}


/* =========================================
   HTTP OTA UPDATE FUNCTION
   ========================================= */

static esp_err_t perform_ota_update(void)
{
    esp_err_t err;

    esp_ota_handle_t ota_handle = 0;

    size_t total_written = 0;

    /* Find inactive OTA partition */
    const esp_partition_t *update_partition =
        esp_ota_get_next_update_partition(NULL);

    if (update_partition == NULL)
    {
        ESP_LOGE(TAG, "No OTA update partition found");
        return ESP_FAIL;
    }

    const esp_partition_t *running_partition =
        esp_ota_get_running_partition();

    ESP_LOGI(TAG, "Running partition: %s",
             running_partition->label);

    ESP_LOGI(TAG, "Update partition: %s",
             update_partition->label);

    /* HTTP client configuration */
    esp_http_client_config_t config = {
        .url = OTA_URL,
        .timeout_ms = 20000,
        .buffer_size = 4096,
        .buffer_size_tx = 1024
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    if (client == NULL)
    {
        ESP_LOGE(TAG, "HTTP client initialization failed");
        return ESP_FAIL;
    }

    /* Connect to firmware server */
    err = esp_http_client_open(client, 0);

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "HTTP connection failed: %s",
                 esp_err_to_name(err));

        esp_http_client_cleanup(client);
        return err;
    }

    /* Read HTTP response headers */
    int64_t content_length =
        esp_http_client_fetch_headers(client);

    int status_code =
        esp_http_client_get_status_code(client);

    ESP_LOGI(TAG, "HTTP status: %d", status_code);

    ESP_LOGI(TAG, "Firmware size: %lld bytes",
             (long long)content_length);

    /* Check server response */
    if (status_code != 200)
    {
        ESP_LOGE(TAG, "HTTP server returned an error");

        esp_http_client_close(client);
        esp_http_client_cleanup(client);

        return ESP_FAIL;
    }

    /* Check firmware size */
    if (content_length <= 0 ||
        (uint64_t)content_length > update_partition->size)
    {
        ESP_LOGE(TAG, "Invalid firmware size");

        esp_http_client_close(client);
        esp_http_client_cleanup(client);

        return ESP_ERR_INVALID_SIZE;
    }

    /* Begin OTA writing */
    err = esp_ota_begin(
        update_partition,
        OTA_SIZE_UNKNOWN,
        &ota_handle
    );

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "OTA begin failed: %s",
                 esp_err_to_name(err));

        esp_http_client_close(client);
        esp_http_client_cleanup(client);

        return err;
    }

    ESP_LOGI(TAG, "OTA writing started");

    uint8_t buffer[4096];

    int data_read;

    /* Download and write firmware */
    while (1)
    {
        data_read = esp_http_client_read(
            client,
            (char *)buffer,
            sizeof(buffer)
        );

        if (data_read < 0)
        {
            ESP_LOGE(TAG, "HTTP download failed");

            esp_ota_abort(ota_handle);

            esp_http_client_close(client);
            esp_http_client_cleanup(client);

            return ESP_FAIL;
        }

        if (data_read == 0)
        {
            break;
        }

        err = esp_ota_write(
            ota_handle,
            buffer,
            data_read
        );

        if (err != ESP_OK)
        {
            ESP_LOGE(TAG, "OTA write failed: %s",
                     esp_err_to_name(err));

            esp_ota_abort(ota_handle);

            esp_http_client_close(client);
            esp_http_client_cleanup(client);

            return err;
        }

        total_written += data_read;

        ESP_LOGI(TAG, "Downloaded: %u / %lld bytes",
                 (unsigned int)total_written,
                 (long long)content_length);
    }

    /* Close HTTP connection */
    esp_http_client_close(client);
    esp_http_client_cleanup(client);

    /* Check complete download */
    if (total_written != (size_t)content_length)
    {
        ESP_LOGE(TAG, "Incomplete firmware download");

        esp_ota_abort(ota_handle);

        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Firmware download completed");

    /* Validate firmware image */
    err = esp_ota_end(ota_handle);

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Firmware validation failed: %s",
                 esp_err_to_name(err));

        return err;
    }

    ESP_LOGI(TAG, "Firmware image validation successful");

    /* Set new boot partition */
    err = esp_ota_set_boot_partition(update_partition);

    if (err != ESP_OK)
    {
        ESP_LOGE(TAG, "Boot partition selection failed: %s",
                 esp_err_to_name(err));

        return err;
    }

    ESP_LOGI(TAG, "OTA UPDATE SUCCESSFUL");

    ESP_LOGI(TAG, "Restarting ESP32...");

    vTaskDelay(pdMS_TO_TICKS(1500));

    esp_restart();

    return ESP_OK;
}


/* =========================================
   APPLICATION TASK
   ========================================= */
static esp_err_t download_test_blob(
    const char *url,
    uint8_t *buffer,
    size_t expected_size)
{
    esp_http_client_config_t config = {
        .url = url,
        .timeout_ms = 10000,
        .buffer_size = 512
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    if (client == NULL) {
        return ESP_FAIL;
    }

    esp_err_t err = esp_http_client_open(client, 0);

    if (err != ESP_OK) {
        esp_http_client_cleanup(client);
        return err;
    }

    int64_t content_length =
        esp_http_client_fetch_headers(client);

    int status =
        esp_http_client_get_status_code(client);

    if (status != 200 ||
        content_length != (int64_t)expected_size) {

        ESP_LOGE(TAG, "Invalid HTTP response: %d, size: %lld",
                 status, (long long)content_length);

        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return ESP_FAIL;
    }

    size_t total = 0;

    while (total < expected_size) {

        int received = esp_http_client_read(
            client,
            (char *)buffer + total,
            expected_size - total
        );

        if (received <= 0) {
            break;
        }

        total += received;
    }

    esp_http_client_close(client);
    esp_http_client_cleanup(client);

    if (total != expected_size) {
        ESP_LOGE(TAG, "Incomplete test file: %u/%u",
                 (unsigned int)total,
                 (unsigned int)expected_size);

        return ESP_FAIL;
    }

    return ESP_OK;
}
static void ecdsa_test_task(void *pvParameters)
{
    uint8_t digest[32];
    uint8_t valid_signature[71];
    uint8_t tampered_signature[71];

    ESP_LOGI(TAG, "Waiting for Wi-Fi for ECDSA test");

    xEventGroupWaitBits(
        wifi_event_group,
        WIFI_CONNECTED_BIT,
        pdFALSE,
        pdTRUE,
        portMAX_DELAY
    );

    ESP_LOGI(TAG, "Starting standalone ECDSA verification");

    /* Download SHA-256 digest */
    if (download_test_blob(
            TEST_DIGEST_URL,
            digest,
            sizeof(digest)) != ESP_OK) {

        ESP_LOGE(TAG, "Digest download failed");
        vTaskDelete(NULL);
        return;
    }

    /* Download valid signature */
    if (download_test_blob(
            TEST_VALID_SIGNATURE_URL,
            valid_signature,
            sizeof(valid_signature)) != ESP_OK) {

        ESP_LOGE(TAG, "Valid signature download failed");
        vTaskDelete(NULL);
        return;
    }

    /* Test 1: Valid signature */
    esp_err_t result = firmware_verify_sha256(
        digest,
        valid_signature,
        sizeof(valid_signature)
    );

    if (result == ESP_OK) {
        ESP_LOGI(TAG, "VALID SIGNATURE TEST: PASS");
    } else {
        ESP_LOGE(TAG, "VALID SIGNATURE TEST: FAIL");
    }

    /* Download tampered signature */
    if (download_test_blob(
            TEST_TAMPERED_SIGNATURE_URL,
            tampered_signature,
            sizeof(tampered_signature)) != ESP_OK) {

        ESP_LOGE(TAG, "Tampered signature download failed");
        vTaskDelete(NULL);
        return;
    }

    /* Test 2: Tampered signature */
    result = firmware_verify_sha256(
        digest,
        tampered_signature,
        sizeof(tampered_signature)
    );

    if (result != ESP_OK) {
        ESP_LOGI(TAG, "TAMPERED SIGNATURE TEST: PASS (REJECTED)");
    } else {
        ESP_LOGE(TAG, "TAMPERED SIGNATURE TEST: FAIL (ACCEPTED)");
    }

    ESP_LOGI(TAG, "ECDSA TEST COMPLETED");

    vTaskDelete(NULL);
}
static void application_task(void *pvParameters)
{
    while (1)
    {
        printf("[APPLICATION V%d] Firmware running\n",
               APP_VERSION_NUM);

#if APP_VERSION_NUM == 1

        vTaskDelay(pdMS_TO_TICKS(1000));

#else

        vTaskDelay(pdMS_TO_TICKS(500));

#endif
    }
}


/* =========================================
   COMMUNICATION TASK
   ========================================= */

static void communication_task(void *pvParameters)
{
    ota_request_t request;

    uint32_t request_counter = 1;

    while (1)
    {
        request.request_id = request_counter++;

        request.firmware_version = OTA_TARGET_VERSION;

        if (xQueueSend(
                ota_queue,
                &request,
                pdMS_TO_TICKS(1000)
            ) == pdPASS)
        {
            ESP_LOGI(TAG, "OTA request queued: ID=%lu",
                     (unsigned long)request.request_id);
        }
        else
        {
            ESP_LOGW(TAG, "OTA queue is full");
        }

        vTaskDelay(pdMS_TO_TICKS(10000));
    }
}


/* =========================================
   OTA TASK
   ========================================= */

static void ota_task(void *pvParameters)
{
    ota_request_t received_request;

    while (1)
    {
        if (xQueueReceive(
                ota_queue,
                &received_request,
                portMAX_DELAY
            ) == pdPASS)
        {
            ESP_LOGI(TAG, "OTA request received");

            ESP_LOGI(TAG, "Target firmware version: %lu",
                     (unsigned long)received_request.firmware_version);

            /* Check firmware version */
            if (APP_VERSION_NUM >=
                received_request.firmware_version)
            {
                ESP_LOGI(TAG, "Already running target version");

                continue;
            }

            /* Wait until Wi-Fi has an IP address */
            ESP_LOGI(TAG, "Waiting for Wi-Fi connection...");

            xEventGroupWaitBits(
                wifi_event_group,
                WIFI_CONNECTED_BIT,
                pdFALSE,
                pdTRUE,
                portMAX_DELAY
            );

            ESP_LOGI(TAG, "Wi-Fi ready");

            ESP_LOGI(TAG, "Starting HTTP OTA update...");

            esp_err_t result = perform_ota_update();

            if (result != ESP_OK)
            {
                ESP_LOGE(TAG, "OTA update failed: %s",
                         esp_err_to_name(result));
            }
        }
    }
}


/* =========================================
   MONITORING TASK
   ========================================= */

static void monitoring_task(void *pvParameters)
{
    while (1)
    {
        ESP_LOGI(TAG, "System monitoring active");

        vTaskDelay(pdMS_TO_TICKS(5000));
    }
}


/* =========================================
   APPLICATION ENTRY POINT
   ========================================= */

void app_main(void)
{
    printf("\n");
    printf("====================================\n");
    printf("       PQC SECURE OTA PROJECT\n");
    printf("       Firmware Version: %d\n", APP_VERSION_NUM);
    printf("====================================\n");

    /* Create Wi-Fi event group BEFORE Wi-Fi starts */
    wifi_event_group = xEventGroupCreate();

    if (wifi_event_group == NULL)
    {
        ESP_LOGE(TAG, "Event group creation failed");
        return;
    }

    /* Create OTA queue */
    ota_queue = xQueueCreate(
        5,
        sizeof(ota_request_t)
    );

    if (ota_queue == NULL)
    {
        ESP_LOGE(TAG, "OTA queue creation failed");
        return;
    }

    /* Initialize Wi-Fi */
    wifi_init();

    /* Create FreeRTOS tasks */
    configASSERT(
        xTaskCreate(
            application_task,
            "Application",
            3072,
            NULL,
            2,
            NULL
        ) == pdPASS
    );

    configASSERT(
        xTaskCreate(
            communication_task,
            "Communication",
            3072,
            NULL,
            2,
            NULL
        ) == pdPASS
    );

    configASSERT(
        xTaskCreate(
            ota_task,
            "OTA",
            8192,
            NULL,
            3,
            NULL
        ) == pdPASS
    );

    configASSERT(
        xTaskCreate(
            monitoring_task,
            "Monitoring",
            3072,
            NULL,
            1,
            NULL
        ) == pdPASS
    );

    /* Temporary standalone ECDSA verification test */
    configASSERT(
        xTaskCreate(
            ecdsa_test_task,
            "ECDSA_Test",
            6144,
            NULL,
            3,
            NULL
        ) == pdPASS
    );

    ESP_LOGI(TAG, "All FreeRTOS tasks created");
}