
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>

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
#include "nvs.h"

#include "wifi_credentials.h"
// #include "security/firmware_verify.h"  // ECDSA reference; disabled.
#include "oqs/oqs.h"
#include "mldsa65_public_key.h"
#include "mbedtls/md.h"

#include "esp_timer.h"
#include "esp_heap_caps.h"

/* =========================================
   PROJECT CONFIGURATION
   ========================================= */

/* 1 = Bootstrap V1
   2 = OTA Update V2 */
/*
 * Migration plan:
 * V4 ECDSA firmware -> V5 ML-DSA-capable firmware -> V6 ML-DSA OTA.
 */
#define APP_VERSION_NUM 6
#define OTA_TARGET_VERSION 7

#define ROLLBACK_TEST_FORCE_FAIL 0

#define STARTUP_READY_APPLICATION   BIT0
#define STARTUP_READY_COMMUNICATION BIT1
#define STARTUP_READY_OTA           BIT2
#define STARTUP_READY_MONITORING    BIT3
#define STARTUP_GATE_OPEN           BIT4
#define STARTUP_ALL_READY (STARTUP_READY_APPLICATION | STARTUP_READY_COMMUNICATION | STARTUP_READY_OTA | STARTUP_READY_MONITORING)
#define STARTUP_TIMEOUT_MS 10000

#define OTA_GUARD_NAMESPACE "ota_guard"
#define OTA_GUARD_KEY       "blocked_ver" 

#define OTA_URL "http://192.168.1.10:8000/pqc_secure_ota.bin"
#define OTA_SIGNATURE_URL \
    "http://192.168.1.10:8000/pqc_secure_ota.bin.sig"


#define WIFI_CONNECTED_BIT BIT0

static const char *TAG = "PQC_OTA";

/* =========================================
   GLOBAL OBJECTS
   ========================================= */

static QueueHandle_t ota_queue = NULL;

static EventGroupHandle_t wifi_event_group = NULL;
static EventGroupHandle_t startup_event_group = NULL;
static bool skip_ota_this_boot = false;
static uint32_t boot_id = 0;

static void sha256_to_hex(const uint8_t digest[32], char output[65])
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        output[i * 2] = hex[digest[i] >> 4];
        output[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    output[64] = '\0';
}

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
   PERSISTENT OTA FAILURE GUARD
   ========================================= */

static esp_err_t ota_guard_load(void)
{
    nvs_handle_t handle;

    esp_err_t err = nvs_open(
        OTA_GUARD_NAMESPACE,
        NVS_READWRITE,
        &handle
    );

    if (err != ESP_OK) {
        return err;
    }

    uint32_t failed_version = 0;

    err = nvs_get_u32(
        handle,
        OTA_GUARD_KEY,
        &failed_version
    );

    if (err == ESP_ERR_NVS_NOT_FOUND) {
        skip_ota_this_boot = false;
        err = ESP_OK;

        if (err == ESP_OK) {
            printf(
                "{\"event\":\"rollback_guard\","
                "\"algorithm\":\"ML-DSA-65\","
                "\"blocked_version\":0,"
                "\"running_version\":%u,"
                "\"status\":\"clear\"}\n",
                APP_VERSION_NUM
            );
        }
    }
    else if (err == ESP_OK) {
        /*
         * Match the proven ECDSA recovery behavior:
         * skip the OTA request only during this recovery boot,
         * then clear the persistent key so a later manual reset
         * can retry the same firmware version.
         */
        skip_ota_this_boot = true;

        ESP_LOGW(TAG,
                 "Previous V%lu rollback detected",
                 (unsigned long)failed_version);

        ESP_LOGW(TAG,
                 "Skipping OTA for this boot. Manual reset permits retry.");

        printf(
            "{\"event\":\"rollback_detected\","
            "\"algorithm\":\"ML-DSA-65\","
            "\"blocked_version\":%lu,"
            "\"running_version\":%u,"
            "\"status\":\"detected\"}\n",
            (unsigned long)failed_version,
            APP_VERSION_NUM
        );

        err = nvs_erase_key(handle, OTA_GUARD_KEY);

        if (err == ESP_OK) {
            err = nvs_commit(handle);
        }

        if (err == ESP_OK) {
            printf(
                "{\"event\":\"rollback_guard\","
                "\"algorithm\":\"ML-DSA-65\","
                "\"failed_version\":%lu,"
                "\"running_version\":%u,"
                "\"status\":\"cleared_for_next_boot\"}\n",
                (unsigned long)failed_version,
                APP_VERSION_NUM
            );
        }
        else {
            printf(
                "{\"event\":\"rollback_guard\","
                "\"algorithm\":\"ML-DSA-65\","
                "\"failed_version\":%lu,"
                "\"running_version\":%u,"
                "\"status\":\"clear_failed\",\"error\":\"%s\"}\n",
                (unsigned long)failed_version,
                APP_VERSION_NUM,
                esp_err_to_name(err)
            );
        }
    }

    nvs_close(handle);
    return err;
}


static esp_err_t ota_guard_store_failed_version(uint32_t version)
{
    nvs_handle_t handle;

    esp_err_t err = nvs_open(
        OTA_GUARD_NAMESPACE, NVS_READWRITE, &handle);

    if (err != ESP_OK) {
        return err;
    }

    err = nvs_set_u32(handle, OTA_GUARD_KEY, version);

    if (err == ESP_OK) {
        err = nvs_commit(handle);
    }

    nvs_close(handle);
    return err;
}


/* =========================================
   BOOTLOADER ROLLBACK AND STARTUP VALIDATION
   ========================================= */


static bool rollback_startup_check_and_confirm(bool startup_ok)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    if (running == NULL) {
        printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"status\":\"error\",\"reason\":\"running_partition_unavailable\"}\n", APP_VERSION_NUM);
        ESP_LOGE(TAG, "Cannot identify running partition");
        esp_restart();
        return false;
    }

    esp_ota_img_states_t state;
    esp_err_t err = esp_ota_get_state_partition(running, &state);

    if (err == ESP_ERR_NOT_FOUND ||
        (err == ESP_OK && state == ESP_OTA_IMG_UNDEFINED)) {
        if (!startup_ok) {
            printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"status\":\"failed\",\"reason\":\"provisioned_image_startup_failure\"}\n", APP_VERSION_NUM, running->label);
            err = esp_ota_mark_app_invalid_rollback_and_reboot();
            if (err != ESP_OK) {
                printf("{\"event\":\"firmware_rollback\",\"algorithm\":\"ML-DSA-65\",\"failed_version\":%u,\"failed_partition\":\"%s\",\"status\":\"api_error\",\"error\":\"%s\"}\n", APP_VERSION_NUM, running->label, esp_err_to_name(err));
                esp_restart();
            }
            return false;
        }

        err = esp_ota_mark_app_valid_cancel_rollback();
        if (err != ESP_OK) {
            printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"status\":\"confirmation_failed\",\"error\":\"%s\"}\n", APP_VERSION_NUM, running->label, esp_err_to_name(err));
            ESP_LOGE(TAG, "Could not mark provisioned image VALID: %s", esp_err_to_name(err));
            return false;
        }
        printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"status\":\"passed\",\"image_state\":\"provisioned_validated\"}\n", APP_VERSION_NUM, running->label);
        ESP_LOGI(TAG, "Provisioned image marked VALID");
        return true;
    }

    if (err != ESP_OK) {
        printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"status\":\"error\",\"error\":\"%s\"}\n", APP_VERSION_NUM, running->label, esp_err_to_name(err));
        ESP_LOGE(TAG, "Cannot read OTA image state: %s", esp_err_to_name(err));
        return false;
    }

    ESP_LOGI(TAG, "Running partition %s, image state=%d", running->label, (int)state);
    if (state != ESP_OTA_IMG_PENDING_VERIFY) {
        printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"image_state\":%d,\"status\":\"not_pending\"}\n", APP_VERSION_NUM, running->label, (int)state);
        return startup_ok;
    }

#if ROLLBACK_TEST_FORCE_FAIL
    ESP_LOGW(TAG, "FORCED STARTUP FAILURE: rollback test mode");
    startup_ok = false;
#endif

    if (!startup_ok) {
        printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"status\":\"failed\"}\n", APP_VERSION_NUM, running->label);
        err = ota_guard_store_failed_version(APP_VERSION_NUM);
        if (err != ESP_OK) {
            printf("{\"event\":\"rollback_guard\",\"algorithm\":\"ML-DSA-65\",\"failed_version\":%u,\"status\":\"persistence_failed\",\"error\":\"%s\"}\n", APP_VERSION_NUM, esp_err_to_name(err));
            ESP_LOGE(TAG, "Could not persist failed version: %s", esp_err_to_name(err));
            esp_restart();
            return false;
        }

        printf("{\"event\":\"rollback_guard\",\"algorithm\":\"ML-DSA-65\",\"failed_version\":%u,\"status\":\"persisted\"}\n", APP_VERSION_NUM);
        printf("{\"event\":\"firmware_rollback\",\"algorithm\":\"ML-DSA-65\",\"failed_version\":%u,\"failed_partition\":\"%s\",\"status\":\"initiated\"}\n", APP_VERSION_NUM, running->label);

        ESP_LOGE(TAG, "Startup failed; rejecting V%d", APP_VERSION_NUM);
        err = esp_ota_mark_app_invalid_rollback_and_reboot();
        if (err != ESP_OK) {
            printf("{\"event\":\"firmware_rollback\",\"algorithm\":\"ML-DSA-65\",\"failed_version\":%u,\"failed_partition\":\"%s\",\"status\":\"api_error\",\"error\":\"%s\"}\n", APP_VERSION_NUM, running->label, esp_err_to_name(err));
            ESP_LOGE(TAG, "Rollback failed: %s", esp_err_to_name(err));
            esp_restart();
        }
        return false;
    }

    err = esp_ota_mark_app_valid_cancel_rollback();
    if (err != ESP_OK) {
        printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"status\":\"confirmation_failed\",\"error\":\"%s\"}\n", APP_VERSION_NUM, running->label, esp_err_to_name(err));
        ESP_LOGE(TAG, "Failed to confirm firmware: %s", esp_err_to_name(err));
        return false;
    }

    printf("{\"event\":\"startup_validation\",\"algorithm\":\"ML-DSA-65\",\"version\":%u,\"partition\":\"%s\",\"status\":\"passed\"}\n", APP_VERSION_NUM, running->label);
    ESP_LOGI(TAG, "Startup checks passed; V%d marked VALID", APP_VERSION_NUM);
    return true;
}

static void startup_task_ready_and_wait(EventBits_t ready_bit)
{
    xEventGroupSetBits(startup_event_group, ready_bit);

    xEventGroupWaitBits(
        startup_event_group,
        STARTUP_GATE_OPEN,
        pdFALSE,
        pdTRUE,
        portMAX_DELAY
    );
}


/* =========================================
   ML-DSA-65 FIRMWARE AUTHENTICATION
   Pure ML-DSA-65 over the 32-byte SHA-256 digest.
   ========================================= */

#define MLDSA65_DIGEST_LEN       32U
#define MLDSA65_SIGNATURE_LEN    3309U

static esp_err_t firmware_verify_mldsa65(
    const uint8_t *digest,
    size_t digest_len,
    const uint8_t *signature,
    size_t signature_len)
{
    if (digest == NULL ||
        signature == NULL ||
        digest_len != MLDSA65_DIGEST_LEN ||
        signature_len != MLDSA65_SIGNATURE_LEN) {
        ESP_LOGE(TAG, "Invalid ML-DSA-65 verification input");
        return ESP_ERR_INVALID_ARG;
    }

    OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");

    if (sig == NULL) {
        ESP_LOGE(TAG, "Could not initialize ML-DSA-65");
        return ESP_FAIL;
    }

    if (sig->length_public_key != PQC_PUBLIC_KEY_LEN ||
        sig->length_signature != MLDSA65_SIGNATURE_LEN) {
        ESP_LOGE(TAG, "ML-DSA-65 parameter size mismatch");
        OQS_SIG_free(sig);
        return ESP_FAIL;
    }

    OQS_STATUS result = OQS_SIG_verify(
        sig,
        digest,
        digest_len,
        signature,
        signature_len,
        pqc_public_key
    );

    OQS_SIG_free(sig);

    if (result != OQS_SUCCESS) {
        ESP_LOGE(TAG, "ML-DSA-65 signature verification FAILED");
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "ML-DSA-65 signature verification PASSED");
    return ESP_OK;
}


/* =========================================
   HTTP OTA UPDATE FUNCTION
   ========================================= */
static esp_err_t download_ota_signature(
    uint8_t *signature,
    size_t capacity,
    size_t *signature_len)
{
    esp_http_client_config_t config = {
        .url = OTA_SIGNATURE_URL,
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
        content_length <= 0 ||
        (uint64_t)content_length > capacity) {

        ESP_LOGE(TAG,
                 "Invalid signature response: status=%d size=%lld",
                 status, (long long)content_length);

        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return ESP_FAIL;
    }

    size_t total = 0;

    while (total < (size_t)content_length) {

        int received = esp_http_client_read(
            client,
            (char *)signature + total,
            (int)((size_t)content_length - total)
        );

        if (received <= 0) {
            break;
        }

        total += (size_t)received;
    }

    esp_http_client_close(client);
    esp_http_client_cleanup(client);

    if (total != (size_t)content_length) {
        ESP_LOGE(TAG, "Incomplete signature download");
        return ESP_FAIL;
    }

    *signature_len = total;

    ESP_LOGI(TAG, "Signature downloaded: %u bytes",
             (unsigned int)total);

    return ESP_OK;
}
static esp_err_t perform_ota_update(void)
{
        /* Performance measurement variables */

    int64_t ota_start_us = esp_timer_get_time();
    int64_t download_start_us = 0;
    int64_t download_end_us = 0;

    int64_t flash_write_time_us = 0;
    int64_t sha256_update_time_us = 0;
    int64_t sha256_finish_time_us = 0;
    int64_t mldsa_verify_time_us = 0;

    int64_t operation_start_us = 0;

    size_t free_heap_before_verify = 0;
    size_t free_heap_after_verify = 0;
    size_t minimum_free_heap = 0;

    UBaseType_t ota_stack_high_watermark = 0;
    esp_err_t err = ESP_FAIL;

    esp_ota_handle_t ota_handle = 0;
    int ota_started = 0;

    size_t total_written = 0;

    esp_http_client_handle_t client = NULL;
    int client_opened = 0;

    uint8_t buffer[4096];
    uint8_t digest[32];
    uint8_t *signature = NULL;
    size_t signature_len = 0;

    mbedtls_md_context_t md_ctx;
    mbedtls_md_init(&md_ctx);

    const mbedtls_md_info_t *md_info =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    if (md_info == NULL) {
        ESP_LOGE(TAG, "SHA-256 unavailable");
        err = ESP_FAIL;
        goto cleanup;
    }

    err = mbedtls_md_setup(&md_ctx, md_info, 0);

    if (err != 0) {
        ESP_LOGE(TAG, "SHA-256 setup failed: %d", (int)err);
        err = ESP_FAIL;
        goto cleanup;
    }

    err = mbedtls_md_starts(&md_ctx);

    if (err != 0) {
        ESP_LOGE(TAG, "SHA-256 initialization failed");
        err = ESP_FAIL;
        goto cleanup;
    }

    /* Find inactive OTA partition */

    const esp_partition_t *update_partition =
        esp_ota_get_next_update_partition(NULL);

    if (update_partition == NULL) {
        ESP_LOGE(TAG, "No OTA update partition found");
        err = ESP_FAIL;
        goto cleanup;
    }

    const esp_partition_t *running_partition =
        esp_ota_get_running_partition();

    ESP_LOGI(TAG, "Running partition: %s",
             running_partition->label);

    ESP_LOGI(TAG, "Update partition: %s",
             update_partition->label);

    /* Configure firmware HTTP client */

    esp_http_client_config_t config = {
        .url = OTA_URL,
        .timeout_ms = 20000,
        .buffer_size = 4096,
        .buffer_size_tx = 1024
    };

    client = esp_http_client_init(&config);

    if (client == NULL) {
        ESP_LOGE(TAG, "HTTP client initialization failed");
        err = ESP_FAIL;
        goto cleanup;
    }

    err = esp_http_client_open(client, 0);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "HTTP connection failed: %s",
                 esp_err_to_name(err));
        goto cleanup;
    }

    client_opened = 1;

    int64_t content_length =
        esp_http_client_fetch_headers(client);

    int status =
        esp_http_client_get_status_code(client);

    ESP_LOGI(TAG, "HTTP status: %d", status);
    printf("{\"event\":\"http_firmware_response\",\"algorithm\":\"ML-DSA-65\",\"http_status\":%d,\"content_length_bytes\":%lld}\n", status, (long long)content_length);

    ESP_LOGI(TAG, "Firmware size: %lld bytes",
             (long long)content_length);

    if (status != 200 ||
        content_length <= 0 ||
        (uint64_t)content_length > update_partition->size) {

        ESP_LOGE(TAG, "Invalid firmware HTTP response");
        err = ESP_FAIL;
        goto cleanup;
    }

    /* Begin OTA operation */

    err = esp_ota_begin(
        update_partition,
        OTA_SIZE_UNKNOWN,
        &ota_handle
    );

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "OTA begin failed: %s",
                 esp_err_to_name(err));
        goto cleanup;
    }

    ota_started = 1;

    ESP_LOGI(TAG, "OTA writing started");

    /* Download, write and calculate SHA-256 */
    download_start_us = esp_timer_get_time();
    while (1) {
        
        int data_read = esp_http_client_read(
            client,
            (char *)buffer,
            sizeof(buffer)
        );

        if (data_read < 0) {
            ESP_LOGE(TAG, "Firmware download failed");
            err = ESP_FAIL;
            goto cleanup;
        }

        if (data_read == 0) {
            break;
        }

                operation_start_us = esp_timer_get_time();

        err = esp_ota_write(
            ota_handle,
            buffer,
            (size_t)data_read
        );

        flash_write_time_us +=
            esp_timer_get_time() - operation_start_us;

        if (err != ESP_OK) {
            ESP_LOGE(TAG, "OTA write failed: %s",
                     esp_err_to_name(err));
            goto cleanup;
        }

        /* Hash the exact firmware bytes written */

                operation_start_us = esp_timer_get_time();

        int hash_ret = mbedtls_md_update(
            &md_ctx,
            buffer,
            (size_t)data_read
        );

        sha256_update_time_us +=
            esp_timer_get_time() - operation_start_us;

        if (hash_ret != 0) {
            ESP_LOGE(TAG, "SHA-256 update failed");
            err = ESP_FAIL;
            goto cleanup;
        }

        total_written += (size_t)data_read;

        //ESP_LOGI(TAG, "Downloaded: %u / %lld bytes",
                // (unsigned int)total_written,
                // (long long)content_length);
    }
    download_end_us = esp_timer_get_time();

    /* Close firmware connection */

    esp_http_client_close(client);
    esp_http_client_cleanup(client);

    client = NULL;
    client_opened = 0;

    /* Confirm complete download */

    if (total_written != (size_t)content_length) {
        ESP_LOGE(TAG, "Incomplete firmware download");
        err = ESP_FAIL;
        goto cleanup;
    }

    ESP_LOGI(TAG, "Firmware download completed");

    /* Finalize SHA-256 digest */

        operation_start_us = esp_timer_get_time();

    int hash_ret = mbedtls_md_finish(
        &md_ctx,
        digest
    );

    sha256_finish_time_us =
        esp_timer_get_time() - operation_start_us;

    if (hash_ret != 0) {
        ESP_LOGE(TAG, "SHA-256 finalization failed");
        err = ESP_FAIL;
        goto cleanup;
    }

    ESP_LOGI(TAG, "Firmware SHA-256 calculated");
    char firmware_hash_hex[65];
    sha256_to_hex(digest, firmware_hash_hex);
    printf("{\"event\":\"firmware_hash_calculated\",\"algorithm\":\"ML-DSA-65\",\"running_version\":%u,\"target_version\":%u,\"hash_algorithm\":\"SHA-256\",\"firmware_sha256\":\"%s\",\"firmware_size_bytes\":%u}\n", APP_VERSION_NUM, OTA_TARGET_VERSION, firmware_hash_hex, (unsigned int)total_written);

    /* Download ML-DSA-65 signature */

    signature = malloc(MLDSA65_SIGNATURE_LEN);

    if (signature == NULL) {
        ESP_LOGE(TAG, "ML-DSA signature buffer allocation failed");
        err = ESP_ERR_NO_MEM;
        goto cleanup;
    }

    err = download_ota_signature(
        signature,
        MLDSA65_SIGNATURE_LEN,
        &signature_len
    );

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Signature download failed");
        printf("{\"event\":\"signature_download\",\"algorithm\":\"ML-DSA-65\",\"status\":\"failed\",\"error\":\"%s\"}\n", esp_err_to_name(err));
        goto cleanup;
    }
    printf("{\"event\":\"signature_download\",\"algorithm\":\"ML-DSA-65\",\"signature_size_bytes\":%u,\"status\":\"completed\"}\n", (unsigned int)signature_len);

    /* Authenticate actual downloaded firmware */

    ESP_LOGI(TAG, "Starting firmware authentication");
        free_heap_before_verify =
        heap_caps_get_free_size(MALLOC_CAP_8BIT);
    operation_start_us = esp_timer_get_time();
    /*
     * Previous ECDSA verifier (disabled in this ML-DSA build):
     * firmware_verify_sha256(digest, signature, signature_len);
     */

    err = firmware_verify_mldsa65(
        digest,
        sizeof(digest),
        signature,
        signature_len
    );

    mldsa_verify_time_us =
        esp_timer_get_time() - operation_start_us;

    free_heap_after_verify =
        heap_caps_get_free_size(MALLOC_CAP_8BIT);
    minimum_free_heap =
        heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    ota_stack_high_watermark =
        uxTaskGetStackHighWaterMark(NULL);

    free(signature);
    signature = NULL;

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "FIRMWARE AUTHENTICATION FAILED");
        printf("{\"event\":\"firmware_authentication\",\"algorithm\":\"ML-DSA-65\",\"running_version\":%u,\"target_version\":%u,\"status\":\"failed\",\"verification_time_us\":%lld}\n", APP_VERSION_NUM, OTA_TARGET_VERSION, (long long)mldsa_verify_time_us);
        ESP_LOGE(TAG, "Aborting OTA update");
        goto cleanup;
    }

    ESP_LOGI(TAG, "FIRMWARE AUTHENTICATION SUCCESSFUL");
    printf("{\"event\":\"firmware_authentication\",\"algorithm\":\"ML-DSA-65\",\"running_version\":%u,\"target_version\":%u,\"status\":\"passed\",\"verification_time_us\":%lld}\n", APP_VERSION_NUM, OTA_TARGET_VERSION, (long long)mldsa_verify_time_us);

    /*
     * Only authenticated firmware reaches this point.
     * Now validate the ESP image.
     */

    err = esp_ota_end(ota_handle);

    ota_started = 0;

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Firmware image validation failed: %s", esp_err_to_name(err));
        printf("{\"event\":\"firmware_image_validation\",\"algorithm\":\"ML-DSA-65\",\"target_version\":%u,\"partition\":\"%s\",\"status\":\"failed\",\"error\":\"%s\"}\n", OTA_TARGET_VERSION, update_partition->label, esp_err_to_name(err));
        goto cleanup;
    }

    ESP_LOGI(TAG, "Firmware image validation successful");
    printf("{\"event\":\"firmware_image_validation\",\"algorithm\":\"ML-DSA-65\",\"target_version\":%u,\"partition\":\"%s\",\"status\":\"passed\"}\n", OTA_TARGET_VERSION, update_partition->label);

    /* Select the authenticated firmware */

    err = esp_ota_set_boot_partition(update_partition);

    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Boot partition selection failed: %s", esp_err_to_name(err));
        printf("{\"event\":\"boot_partition_selection\",\"algorithm\":\"ML-DSA-65\",\"target_version\":%u,\"partition\":\"%s\",\"status\":\"failed\",\"error\":\"%s\"}\n", OTA_TARGET_VERSION, update_partition->label, esp_err_to_name(err));
        goto cleanup;
    }

    printf("{\"event\":\"boot_partition_selection\",\"algorithm\":\"ML-DSA-65\",\"target_version\":%u,\"partition\":\"%s\",\"status\":\"selected\"}\n", OTA_TARGET_VERSION, update_partition->label);
    printf("{\"event\":\"ota_update_result\",\"algorithm\":\"ML-DSA-65\",\"from_version\":%u,\"target_version\":%u,\"partition\":\"%s\",\"status\":\"installed_pending_reboot\"}\n", APP_VERSION_NUM, OTA_TARGET_VERSION, update_partition->label);

    ESP_LOGI(TAG, "AUTHENTICATED OTA UPDATE SUCCESSFUL");
    ESP_LOGI(TAG, "========== OTA PERFORMANCE REPORT ==========");

    ESP_LOGI(TAG, "Firmware Size: %u bytes",
             (unsigned int)total_written);

    ESP_LOGI(TAG, "Download Loop Duration: %lld us",
             (long long)(download_end_us - download_start_us));

    ESP_LOGI(TAG, "Flash Write Time: %lld us",
             (long long)flash_write_time_us);

    ESP_LOGI(TAG, "SHA-256 Update Time: %lld us",
             (long long)sha256_update_time_us);

    ESP_LOGI(TAG, "SHA-256 Finalization Time: %lld us",
             (long long)sha256_finish_time_us);

    ESP_LOGI(TAG, "ML-DSA-65 Verification Time: %lld us",
             (long long)mldsa_verify_time_us);

    ESP_LOGI(TAG, "Free Heap Before Verification: %u bytes",
             (unsigned int)free_heap_before_verify);

    ESP_LOGI(TAG, "Free Heap After Verification: %u bytes",
             (unsigned int)free_heap_after_verify);

    ESP_LOGI(TAG, "Minimum Free Heap: %u bytes",
             (unsigned int)minimum_free_heap);

    ESP_LOGI(TAG, "OTA Task Stack High Watermark: %u",
             (unsigned int)ota_stack_high_watermark);

    ESP_LOGI(TAG, "Total OTA Duration: %lld us",
             (long long)(esp_timer_get_time() - ota_start_us));

    ESP_LOGI(TAG, "============================================");
    printf("{\"event\":\"ota_performance\",\"algorithm\":\"ML-DSA-65\",\"running_version\":%u,\"target_version\":%u,\"firmware_size_bytes\":%u,\"download_duration_us\":%lld,\"flash_write_time_us\":%lld,\"sha256_update_time_us\":%lld,\"sha256_finalization_time_us\":%lld,\"verification_time_us\":%lld,\"free_heap_before_verify_bytes\":%u,\"free_heap_after_verify_bytes\":%u,\"minimum_free_heap_bytes\":%u,\"ota_stack_high_watermark\":%u,\"total_ota_duration_us\":%lld}\n", APP_VERSION_NUM, OTA_TARGET_VERSION, (unsigned int)total_written, (long long)(download_end_us - download_start_us), (long long)flash_write_time_us, (long long)sha256_update_time_us, (long long)sha256_finish_time_us, (long long)mldsa_verify_time_us, (unsigned int)free_heap_before_verify, (unsigned int)free_heap_after_verify, (unsigned int)minimum_free_heap, (unsigned int)ota_stack_high_watermark, (long long)(esp_timer_get_time() - ota_start_us));
    mbedtls_md_free(&md_ctx);

    ESP_LOGI(TAG, "Restarting ESP32...");

    vTaskDelay(pdMS_TO_TICKS(1500));

    esp_restart();

    return ESP_OK;

cleanup:

    if (signature != NULL) {
        free(signature);
        signature = NULL;
    }

    if (client != NULL) {

        if (client_opened) {
            esp_http_client_close(client);
        }

        esp_http_client_cleanup(client);
    }

    if (ota_started) {
        esp_ota_abort(ota_handle);
        ESP_LOGW(TAG, "OTA operation aborted");
    }

    mbedtls_md_free(&md_ctx);

    return err;
}


/* =========================================
   APPLICATION TASK
   ========================================= */


static void application_task(void *pvParameters)
{
    startup_task_ready_and_wait(STARTUP_READY_APPLICATION);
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
   ONE-SHOT OTA REQUEST
   ========================================= */

static void communication_task(void *pvParameters)
{
    startup_task_ready_and_wait(STARTUP_READY_COMMUNICATION);
    ota_request_t request = {0};

    request.request_id = 1;
    request.firmware_version = OTA_TARGET_VERSION;

    ESP_LOGI(TAG, "Preparing initial OTA request");

    if (xQueueSend(
            ota_queue,
            &request,
            portMAX_DELAY
        ) == pdPASS)
    {
        ESP_LOGI(TAG,
                 "OTA request queued successfully: ID=%lu",
                 (unsigned long)request.request_id);
    }
    else
    {
        ESP_LOGE(TAG, "Failed to queue OTA request");
    }

    ESP_LOGI(TAG,
             "One-shot OTA request completed. No periodic retries.");

    vTaskDelete(NULL);
}


/* =========================================
   OTA TASK
   ========================================= */

static void ota_task(void *pvParameters)
{
    startup_task_ready_and_wait(STARTUP_READY_OTA);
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

            if (skip_ota_this_boot) {
                ESP_LOGW(TAG,
                         "OTA skipped for this boot after previous rollback");

                printf(
                    "{\"event\":\"ota_skipped_rollback_guard\","
                    "\"algorithm\":\"ML-DSA-65\","
                    "\"running_version\":%u,"
                    "\"target_version\":%lu,"
                    "\"status\":\"skipped_this_boot\"}\n",
                    APP_VERSION_NUM,
                    (unsigned long)received_request.firmware_version
                );

                continue;
            }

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
                printf("{\"event\":\"ota_update_result\",\"algorithm\":\"ML-DSA-65\",\"running_version\":%u,\"target_version\":%lu,\"status\":\"failed\",\"error\":\"%s\"}\n",
                       APP_VERSION_NUM,
                       (unsigned long)received_request.firmware_version,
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
    startup_task_ready_and_wait(STARTUP_READY_MONITORING);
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
    esp_err_t guard_err;
    EventBits_t ready;

    printf("\n");
    printf("====================================\n");
    printf("       PQC SECURE OTA PROJECT\n");
    printf("       Firmware Version: %d\n", APP_VERSION_NUM);
    printf("       Authentication: ML-DSA-65\n");
    printf("====================================\n");

    boot_id = esp_random();
    const esp_partition_t *boot_partition = esp_ota_get_running_partition();
    printf("{\"event\":\"boot_started\",\"algorithm\":\"ML-DSA-65\",\"boot_id\":%lu,\"version\":%u,\"partition\":\"%s\",\"status\":\"started\"}\n",
           (unsigned long)boot_id, APP_VERSION_NUM,
           boot_partition ? boot_partition->label : "unknown");

    wifi_event_group = xEventGroupCreate();
    startup_event_group = xEventGroupCreate();

    if (wifi_event_group == NULL || startup_event_group == NULL) {
        ESP_LOGE(TAG, "Startup event-group creation failed");
        rollback_startup_check_and_confirm(false);
        return;
    }

    ota_queue = xQueueCreate(5, sizeof(ota_request_t));

    if (ota_queue == NULL) {
        ESP_LOGE(TAG, "OTA queue creation failed");
        rollback_startup_check_and_confirm(false);
        return;
    }

    wifi_init();

    guard_err = ota_guard_load();

    if (guard_err != ESP_OK) {
        ESP_LOGE(TAG, "Persistent OTA guard initialization failed: %s",
                 esp_err_to_name(guard_err));
        rollback_startup_check_and_confirm(false);
        return;
    }

    if (xTaskCreate(application_task, "Application", 3072,
                    NULL, 2, NULL) != pdPASS) {
        goto task_creation_failed;
    }

    if (xTaskCreate(communication_task, "Communication", 3072,
                    NULL, 2, NULL) != pdPASS) {
        goto task_creation_failed;
    }

    if (xTaskCreate(ota_task, "OTA", 8192,
                    NULL, 3, NULL) != pdPASS) {
        goto task_creation_failed;
    }

    if (xTaskCreate(monitoring_task, "Monitoring", 3072,
                    NULL, 1, NULL) != pdPASS) {
        goto task_creation_failed;
    }

    ESP_LOGI(TAG, "All tasks created; waiting for startup readiness");

    ready = xEventGroupWaitBits(
        startup_event_group,
        STARTUP_ALL_READY,
        pdFALSE,
        pdTRUE,
        pdMS_TO_TICKS(STARTUP_TIMEOUT_MS)
    );

    if ((ready & STARTUP_ALL_READY) != STARTUP_ALL_READY) {
        ESP_LOGE(TAG, "Startup readiness timeout: 0x%lx",
                 (unsigned long)ready);
        rollback_startup_check_and_confirm(false);
        return;
    }

    if (!rollback_startup_check_and_confirm(true)) {
        ESP_LOGE(TAG, "Startup was not confirmed; tasks remain gated");
        return;
    }

    xEventGroupSetBits(startup_event_group, STARTUP_GATE_OPEN);

    ESP_LOGI(TAG, "Startup gate opened; application tasks released");
    return;

task_creation_failed:
    ESP_LOGE(TAG, "A FreeRTOS task could not be created");
    rollback_startup_check_and_confirm(false);
}