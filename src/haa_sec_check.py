
import sys
import shutil
import subprocess
import socket
from pathlib import Path
from importlib.metadata import version, PackageNotFoundError

import psutil

PROJECT_DIR = Path(__file__).resolve().parent.parent

PACKAGES = [
    "numpy",
    "pandas",
    "matplotlib",
    "scikit-learn",
    "PyYAML",
    "scapy",
    "psutil",
    "requests",
    "pytest",
    "ipykernel",
]


def check_python():
    print("\n[1] PYTHON ENVIRONMENT")
    print("Python version:", sys.version.split()[0])
    print("Python executable:", sys.executable)
    print("Project directory:", PROJECT_DIR)


def check_packages():
    print("\n[2] PYTHON LIBRARIES")

    for package in PACKAGES:
        try:
            print(f"[OK] {package}: {version(package)}")
        except PackageNotFoundError:
            print(f"[MISSING] {package}")


def check_suricata():
    print("\n[3] SURICATA")

    executable = shutil.which("suricata")

    if not executable:
        print("[MISSING] Suricata executable")
        return

    print("[OK] Executable:", executable)

    try:
        result = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

        print((result.stdout or result.stderr).strip())
    except (subprocess.TimeoutExpired, OSError) as error:
        print("[ERROR]", error)

    config = Path("/etc/suricata/suricata.yaml")
    rules = Path("/var/lib/suricata/rules/suricata.rules")

    print("Configuration:", "FOUND" if config.is_file() else "NOT FOUND")
    print("Rules file:", "FOUND" if rules.is_file() else "NOT FOUND")

    try:
        result = subprocess.run(
            ["systemctl", "is-active", "suricata"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        print("Service status:", result.stdout.strip() or "unknown")
    except (subprocess.TimeoutExpired, OSError):
        print("Service status: unable to check")


def check_network():
    print("\n[4] NETWORK INTERFACES")

    for name, addresses in psutil.net_if_addrs().items():
        ipv4 = [
            address.address
            for address in addresses
            if address.family == socket.AF_INET
        ]

        print(f"{name}: {', '.join(ipv4) if ipv4 else 'No IPv4 address'}")


def main():
    print("=" * 55)
    print("HAA-SEC ENVIRONMENT DIAGNOSTICS")
    print("=" * 55)

    check_python()
    check_packages()
    check_suricata()
    check_network()

    print("\n" + "=" * 55)
    print("DIAGNOSTICS COMPLETED")
    print("=" * 55)


if __name__ == "__main__":
    main()
