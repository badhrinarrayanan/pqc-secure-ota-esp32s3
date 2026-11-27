#!/usr/bin/env python3

import argparse
import hashlib
import stat
import sys
from pathlib import Path

from pqcrypto.sign import ml_dsa_65

PUBLIC_KEY_LEN = 1952
SECRET_KEY_LEN = 4032
SIGNATURE_LEN = 3309


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as firmware:
        for chunk in iter(lambda: firmware.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.digest()


def main():
    parser = argparse.ArgumentParser(
        description="Create a detached ML-DSA-65 OTA firmware signature."
    )

    parser.add_argument("firmware", type=Path)
    parser.add_argument("--secret-key", required=True, type=Path)
    parser.add_argument("--public-key", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--force", action="store_true")

    args = parser.parse_args()

    if not args.firmware.is_file():
        sys.exit("ERROR: Firmware binary not found.")

    if not args.secret_key.is_file() or not args.public_key.is_file():
        sys.exit("ERROR: ML-DSA key file not found.")

    secret_mode = stat.S_IMODE(args.secret_key.stat().st_mode)
    if secret_mode & 0o077:
        sys.exit("ERROR: Secret key permissions are too open. Use chmod 600.")

    secret_key = args.secret_key.read_bytes()
    public_key = args.public_key.read_bytes()

    if len(secret_key) != SECRET_KEY_LEN:
        sys.exit("ERROR: Invalid ML-DSA-65 secret key size.")

    if len(public_key) != PUBLIC_KEY_LEN:
        sys.exit("ERROR: Invalid ML-DSA-65 public key size.")

    firmware_size = args.firmware.stat().st_size
    if firmware_size <= 0:
        sys.exit("ERROR: Firmware binary is empty.")

    digest = sha256_file(args.firmware)

    # Protocol: ML-DSA-65 signs the raw 32-byte SHA-256 digest.
    signature = ml_dsa_65.sign(secret_key, digest)

    if len(signature) != SIGNATURE_LEN:
        sys.exit("ERROR: Unexpected ML-DSA-65 signature size.")

    # Local host-side verification before writing the signature.
    result = ml_dsa_65.verify(public_key, digest, signature)

    if result is not None and not result:
        sys.exit("ERROR: Local ML-DSA signature verification failed.")

    output = args.output or Path(str(args.firmware) + ".sig")

    if output.exists() and not args.force:
        sys.exit(
            f"ERROR: Output already exists: {output}\n"
            "Use --force to replace it."
        )

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(signature)

    print("========== ML-DSA-65 OTA SIGNING ==========")
    print(f"Firmware:       {args.firmware}")
    print(f"Firmware size:  {firmware_size} bytes")
    print(f"SHA-256:        {digest.hex()}")
    print(f"Signature size: {len(signature)} bytes")
    print(f"Output:         {output}")
    print("Host verification: PASS")
    print("===========================================")


if __name__ == "__main__":
    main()
