#ifndef FIRMWARE_VERIFY_H
#define FIRMWARE_VERIFY_H

#include <stddef.h>
#include "esp_err.h"

esp_err_t firmware_verify_sha256(
    const unsigned char *digest,
    const unsigned char *signature,
    size_t signature_len
);

#endif
