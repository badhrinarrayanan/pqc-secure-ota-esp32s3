# ESP32-S3 Secure OTA — First Baseline Measurements

**Date:** 2026-11-20  
**Board:** ESP32-S3-WROOM-1-N16R8  
**Status:** Historical baseline snapshot; preserve as immutable reference data.

## ECDSA P-256 historical OTA baseline

| Metric | Result |
|---|---:|
| Firmware size | 928,240 bytes |
| Total OTA duration | 10.965331 s |
| Download loop | 3.425800 s |
| Flash writing | 2.567416 s |
| SHA-256 updates | 122.166 ms |
| ECDSA verification | 430.829 ms |
| Free heap before verification | 271,492 bytes |
| Free heap after verification | 273,588 bytes |
| Historical minimum heap | 252,256 bytes |
| OTA stack high watermark | 692 |

## ML-DSA-65 V5 → V6 hardware OTA baseline

| Metric | Result |
|---|---:|
| Firmware size | 1,166,224 bytes |
| Total OTA duration | 11.855792 s |
| Download loop | 4.319317 s |
| Flash writing | 3.169921 s |
| SHA-256 updates | 162.451 ms |
| SHA-256 finalization | 0.700 ms |
| ML-DSA-65 verification | 33.996 ms |
| Free heap before verification | 267,752 bytes |
| Free heap after verification | 269,868 bytes |
| Historical minimum heap | 251,836 bytes |
| OTA stack high watermark | 876 |
| Detached signature | 3,309 bytes |
| Public key | 1,952 bytes |

**Hardware evidence:** ESP32-S3 log reported `ML-DSA-65 signature verification PASSED`, `FIRMWARE AUTHENTICATION SUCCESSFUL`, `AUTHENTICATED OTA UPDATE SUCCESSFUL`, and V6 startup confirmation (`V6 marked VALID`). Keep the full raw serial log with the project test artifacts.

## Derived historical comparison

- Verification ratio: **12.67×** faster for ML-DSA-65 in these two recorded runs.
- Verification time reduction: **92.11%**.
- Firmware image size increase: **25.64%**.
- Total OTA duration increase: **8.12%**.
- Minimum free heap difference (ML-DSA minus ECDSA): **-420 bytes**.
- Stack high-watermark difference: **+184**.

## Interpretation and restrictions

These are single historical baseline runs, not repeated controlled experiments. The firmware images differ in size, and environmental/run conditions may differ. The 12.67× verification ratio is a useful preliminary observation, **not a controlled algorithm-only benchmark**. Do not claim that the entire OTA process is faster with ML-DSA; this ML-DSA run took longer overall.

Free heap before/after verification is not peak verifier memory. Stack high-watermark needs its task-stack unit/measurement convention recorded. Peak-memory analysis remains pending.

## Next validation work

1. Verify V6 remains `ESP_OTA_IMG_VALID` after reset and archive the exact log.
2. Validate ML-DSA invalid-signature and modified-firmware rejection.
3. Exercise automatic rollback with a deliberately faulty OTA image, while preserving a recoverable known-good image.
4. Run repeated controlled ECDSA and ML-DSA trials (same test conditions; retain each raw run).
5. Instrument peak memory/stack usage for the verifier.
6. Feed immutable run records into the web dashboard.
