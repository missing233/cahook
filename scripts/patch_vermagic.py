#!/usr/bin/env python3
"""Replace a kernel module vermagic string without changing section sizes."""

from __future__ import annotations

import argparse
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("module", type=Path)
    parser.add_argument("vermagic")
    args = parser.parse_args()

    data = bytearray(args.module.read_bytes())
    prefix = b"vermagic="
    position = data.find(prefix)
    if position < 0:
        raise SystemExit("vermagic entry not found")
    value_start = position + len(prefix)
    value_end = data.find(b"\0", value_start)
    if value_end < 0:
        raise SystemExit("unterminated vermagic entry")

    old_length = value_end - value_start
    replacement = args.vermagic.encode("ascii")
    if len(replacement) > old_length:
        raise SystemExit(
            f"replacement is {len(replacement)} bytes; slot is {old_length}"
        )
    data[value_start:value_end] = replacement.ljust(old_length, b"\0")
    args.module.write_bytes(data)
    print(f"{args.module}: patched vermagic to {args.vermagic!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
