
import serial
import time
from pathlib import Path
from datetime import datetime

PORT = "/dev/ttyACM0"
BAUD = 115200

OUTPUT = Path(
    "experiment_data/ECDSA/experiment_001"
)
OUTPUT.mkdir(parents=True, exist_ok=True)

log_file = OUTPUT / "raw_serial.log"

print(f"Connecting to {PORT} at {BAUD} baud...")
print("Press Ctrl+C to stop logging.")

try:
    with serial.Serial(PORT, BAUD, timeout=1) as ser:
        # Allow serial connection to settle
        time.sleep(2)

        print(f"Capturing serial output: {log_file}")

        with log_file.open("a", buffering=1) as file:
            while True:
                raw = ser.readline()

                if not raw:
                    continue

                line = raw.decode(
                    "utf-8", errors="replace"
                ).rstrip()

                timestamp = datetime.now().astimezone().isoformat(
                    timespec="milliseconds"
                )

                record = f"[{timestamp}] {line}"

                print(record)
                file.write(record + "\n")

except KeyboardInterrupt:
    print("\nSerial logging stopped.")

except serial.SerialException as error:
    print(f"Serial error: {error}")
