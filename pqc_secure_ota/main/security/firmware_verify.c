#include <stddef.h>
#include "esp_log.h"
#include "esp_err.h"

#include "mbedtls/pk.h"
#include "mbedtls/md.h"

#include "firmware_verify.h"
#include "firmware_public_key.h"

static const char *TAG = "FIRMWARE_VERIFY";

esp_err_t firmware_verify_sha256(
    const unsigned char *digest,
    const unsigned char *signature,
    size_t signature_len)
{
    if (digest == NULL || signature == NULL || signature_len == 0) {
        return ESP_ERR_INVALID_ARG;
    }

    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);

    int ret = mbedtls_pk_parse_public_key(
        &pk,
        firmware_public_key_pem,
        sizeof(firmware_public_key_pem)
    );

    if (ret != 0) {
        ESP_LOGE(TAG, "Public key parsing failed: -0x%04X", (unsigned int)-ret);
        mbedtls_pk_free(&pk);
        return ESP_FAIL;
    }

    if (mbedtls_pk_get_bitlen(&pk) != 256) {
        ESP_LOGE(TAG, "Unexpected public key size");
        mbedtls_pk_free(&pk);
        return ESP_FAIL;
    }

    ret = mbedtls_pk_verify(
        &pk,
        MBEDTLS_MD_SHA256,
        digest,
        32,
        signature,
        signature_len
    );

    mbedtls_pk_free(&pk);

    if (ret != 0) {
        ESP_LOGE(TAG, "ECDSA signature verification FAILED: -0x%04X",
                 (unsigned int)-ret);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "ECDSA signature verification PASSED");
    return ESP_OK;
}