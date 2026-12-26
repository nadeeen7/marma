"""Generate a Fernet encryption key for Marma.

Usage:
    python scripts/generate_fernet_key.py
    python scripts/generate_fernet_key.py --write-env .env
"""

from __future__ import annotations

import argparse
from pathlib import Path

from cryptography.fernet import Fernet


def update_env_fernet_key(env_path: Path, key: str) -> None:
    """Set or replace FERNET_KEY in the target .env file without echoing it."""
    if not env_path.exists():
        raise FileNotFoundError(f"Environment file not found: {env_path}")

    lines = env_path.read_text(encoding="utf-8").splitlines()
    updated = False
    new_lines: list[str] = []

    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("FERNET_KEY="):
            new_lines.append(f"FERNET_KEY={key}")
            updated = True
        else:
            new_lines.append(line)

    if not updated:
        new_lines.append(f"FERNET_KEY={key}")

    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate a Fernet key for FERNET_KEY."
    )
    parser.add_argument(
        "--write-env",
        type=Path,
        default=None,
        help="Write the generated key directly into the given .env file without printing it.",
    )
    args = parser.parse_args()

    key = Fernet.generate_key().decode("ascii")
    if args.write_env is not None:
        update_env_fernet_key(args.write_env, key)
        print(f"Updated FERNET_KEY in {args.write_env} (value not printed).")
    else:
        print(key)


if __name__ == "__main__":
    main()
