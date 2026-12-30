"""Create .env with random local secrets. Never overwrites an existing file."""

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ("POSTGRES_PASSWORD", "ASOC_API_DB_PASSWORD", "ASOC_WORKER_DB_PASSWORD", "ASOC_SECRET_KEY")

if __name__ == "__main__":
    lines = []
    for line in (ROOT / ".env.example").read_text().splitlines():
        name = line.split("=", 1)[0]
        lines.append(f"{name}={secrets.token_hex(32)}" if name in SECRETS else line)
    # O_EXCL fails if the file exists; mode 600 keeps other local users out.
    handle = os.open(ROOT / ".env", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as out:
        out.write("\n".join(lines) + "\n")
    print("wrote .env")  # noqa: T201
