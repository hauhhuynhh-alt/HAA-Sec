
import json
import random
import subprocess
import time

from datetime import datetime, timezone
from pathlib import Path


CURL = Path("/usr/bin/curl")
RAW_DIR = Path("data/raw")
POST_DIR = Path("/tmp")

BASE_URL = "https://httpbin.org"

REPETITIONS = 5
RANDOM_SEED = 42
DELAY_SECONDS = 2


def utc_now():
    return datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    )


def create_experiments():
    experiments = []

    for repeat in range(1, REPETITIONS + 1):

        # HEAD
        experiment_id = f"S04-HEAD-{repeat:02d}"

        experiments.append((
            experiment_id,
            "HEAD",
            f"{BASE_URL}/anything/haa-head-{repeat:02d}",
            None,
            repeat,
        ))

        # GET
        for size_label, size in [
            ("1K", 1024),
            ("8K", 8192),
            ("16K", 16384),
            ("64K", 65536),
        ]:
            experiment_id = (
                f"S04-GET-{size_label}-R{repeat:02d}"
            )

            experiments.append((
                experiment_id,
                "GET",
                f"{BASE_URL}/bytes/{size}",
                None,
                repeat,
            ))

        # POST
        for size_label, size in [
            ("1K", 1024),
            ("8K", 8192),
            ("32K", 32768),
        ]:
            experiment_id = (
                f"S04-POST-{size_label}-R{repeat:02d}"
            )

            experiments.append((
                experiment_id,
                "POST",
                f"{BASE_URL}/post",
                size,
                repeat,
            ))

    # Xáo trộn có thể tái lập.
    random.Random(RANDOM_SEED).shuffle(experiments)

    return experiments


def create_payload(size, experiment_id):
    path = POST_DIR / f"haa_sec_{experiment_id}.bin"

    prefix = (
        f"HAA-Sec synthetic payload {experiment_id}\n"
    ).encode("utf-8")

    payload = (
        prefix * (size // len(prefix) + 1)
    )[:size]

    path.write_bytes(payload)

    return path


def parse_integer(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def parse_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def run_experiment(sequence_index, experiment):
    (
        experiment_id,
        method,
        url,
        payload_size,
        repeat_index,
    ) = experiment

    payload_path = None

    command = [
        str(CURL),
        "--http1.1",
        "--connect-timeout", "5",
        "--max-time", "20",
        "-H", "Connection: close",
        "-sS",
        "-o", "/dev/null",
        "-w",
        "%{http_code}\t%{size_download}\t%{size_upload}\t%{time_total}",
    ]

    if method == "HEAD":
        command.append("-I")

    elif method == "POST":
        payload_path = create_payload(
            payload_size,
            experiment_id,
        )

        command.extend([
            "-H", "Content-Type: application/octet-stream",
            "--data-binary", f"@{payload_path}",
        ])

    command.append(url)

    started_at = utc_now()
    start_monotonic = time.monotonic()

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
        )

        elapsed = time.monotonic() - start_monotonic
        finished_at = utc_now()

        fields = result.stdout.strip().split("\t")

        if len(fields) >= 4:
            status = parse_integer(fields[0])
            downloaded = parse_integer(fields[1])
            uploaded = parse_integer(fields[2])
            curl_time = parse_float(fields[3])
        else:
            status = None
            downloaded = None
            uploaded = None
            curl_time = None

        success = (
            result.returncode == 0
            and status is not None
            and 200 <= status < 300
        )

        return {
            "experiment_id": experiment_id,
            "session_id": "session04",
            "sequence_index": sequence_index,
            "repeat_index": repeat_index,
            "http_method": method,
            "url": url,
            "expected_payload_bytes": payload_size,
            "started_at_utc": started_at,
            "finished_at_utc": finished_at,
            "elapsed_seconds": round(elapsed, 6),
            "http_status": status,
            "downloaded_bytes": downloaded,
            "uploaded_bytes": uploaded,
            "curl_total_seconds": curl_time,
            "curl_exit_code": result.returncode,
            "success": success,
            "stderr": result.stderr.strip() or None,
        }

    finally:
        if payload_path and payload_path.exists():
            payload_path.unlink()


def main():
    if not CURL.exists():
        raise FileNotFoundError(
            f"Không tìm thấy curl tại {CURL}"
        )

    RAW_DIR.mkdir(parents=True, exist_ok=True)

    experiments = create_experiments()

    if len(experiments) != 40:
        raise ValueError(
            f"Số experiment không đúng: {len(experiments)}"
        )

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )

    manifest = RAW_DIR / (
        f"session04_experiment_manifest_{stamp}.jsonl"
    )

    successful = 0
    failed = 0

    print("=" * 70)
    print("HAA-SEC - SESSION 04 CONTROLLED EXPERIMENTS")
    print("=" * 70)

    print("Session: session04")
    print("Total experiments:", len(experiments))
    print("Repetitions per activity:", REPETITIONS)
    print("Random seed:", RANDOM_SEED)
    print("Delay:", DELAY_SECONDS, "seconds")
    print("Manifest:", manifest)

    with manifest.open("w", encoding="utf-8") as output:

        for index, experiment in enumerate(experiments, start=1):

            experiment_id, method, url, payload_size, repeat = experiment

            print(
                f"\n[{index}/40] {experiment_id} | "
                f"{method} | Repeat={repeat}"
            )

            record = run_experiment(
                index,
                experiment,
            )

            output.write(
                json.dumps(record, ensure_ascii=False) + "\n"
            )
            output.flush()

            if record["success"]:
                successful += 1

                print(
                    f"SUCCESS | HTTP {record['http_status']} | "
                    f"Downloaded={record['downloaded_bytes']} | "
                    f"Uploaded={record['uploaded_bytes']} | "
                    f"Time={record['curl_total_seconds']}s"
                )

            else:
                failed += 1

                print(
                    f"FAILED | HTTP={record['http_status']} | "
                    f"Exit={record['curl_exit_code']}"
                )

                if record["stderr"]:
                    print("Error:", record["stderr"])

            if index < len(experiments):
                time.sleep(DELAY_SECONDS)

    print("\n" + "=" * 70)
    print("SESSION 04 SUMMARY")
    print("=" * 70)

    print("Total experiments:", len(experiments))
    print("Successful:", successful)
    print("Failed:", failed)
    print("Manifest:", manifest)

    print("\nKhông tự gán nhãn normal/attack.")
    print("Manifest đã được lưu.")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
