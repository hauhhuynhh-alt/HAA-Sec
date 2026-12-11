
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


CURL = Path("/usr/bin/curl")
RAW_DIR = Path("data/raw")
POST_DIR = Path("/tmp")

BASE_URL = "https://httpbin.org"

EXPERIMENTS = [
    ("S03-HEAD-01", "HEAD", f"{BASE_URL}/anything/haa-head-01", None),
    ("S03-HEAD-02", "HEAD", f"{BASE_URL}/anything/haa-head-02", None),
    ("S03-HEAD-03", "HEAD", f"{BASE_URL}/anything/haa-head-03", None),

    ("S03-GET-1K", "GET", f"{BASE_URL}/bytes/1024", None),
    ("S03-GET-8K", "GET", f"{BASE_URL}/bytes/8192", None),
    ("S03-GET-16K", "GET", f"{BASE_URL}/bytes/16384", None),
    ("S03-GET-64K", "GET", f"{BASE_URL}/bytes/65536", None),

    ("S03-POST-1K", "POST", f"{BASE_URL}/post", 1024),
    ("S03-POST-8K", "POST", f"{BASE_URL}/post", 8192),
    ("S03-POST-32K", "POST", f"{BASE_URL}/post", 32768),
]


def utc_now():
    return datetime.now(timezone.utc).isoformat(
        timespec="microseconds"
    )


def create_payload(size, experiment_id):
    path = POST_DIR / f"haa_sec_{experiment_id}.bin"

    prefix = (
        f"HAA-Sec synthetic payload {experiment_id}\n"
    ).encode("utf-8")

    payload = (prefix * (size // len(prefix) + 1))[:size]
    path.write_bytes(payload)

    return path


def run_experiment(experiment):
    experiment_id, method, url, payload_size = experiment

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
            experiment_id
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

        status = fields[0] if len(fields) >= 4 else None
        downloaded = fields[1] if len(fields) >= 4 else None
        uploaded = fields[2] if len(fields) >= 4 else None
        curl_time = fields[3] if len(fields) >= 4 else None

        success = (
            result.returncode == 0
            and status is not None
            and status.startswith("2")
        )

        record = {
            "experiment_id": experiment_id,
            "session_id": "session03",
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

        return record

    finally:
        if payload_path and payload_path.exists():
            payload_path.unlink()


def main():
    if not CURL.exists():
        raise FileNotFoundError(
            f"Không tìm thấy curl tại {CURL}"
        )

    RAW_DIR.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S"
    )

    manifest = RAW_DIR / (
        f"session03_experiment_manifest_{stamp}.jsonl"
    )

    print("=" * 65)
    print("HAA-SEC - SESSION 03 CONTROLLED EXPERIMENTS")
    print("=" * 65)

    successful = 0
    failed = 0

    with manifest.open("w", encoding="utf-8") as output:
        for experiment in EXPERIMENTS:
            experiment_id, method, url, payload_size = experiment

            print(f"\n[{experiment_id}] {method} {url}")

            record = run_experiment(experiment)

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

            time.sleep(2)

    print("\n" + "=" * 65)
    print("SESSION 03 SUMMARY")
    print("=" * 65)
    print("Total experiments:", len(EXPERIMENTS))
    print("Successful:", successful)
    print("Failed:", failed)
    print("Manifest:", manifest)

    print("\nKhông tự gán nhãn normal/attack.")
    print("Hoàn tất.")


if __name__ == "__main__":
    main()
