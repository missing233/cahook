#!/usr/bin/env python3
"""Resolve symbols in an ELF kernel module to section-relative offsets."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from elftools.elf.elffile import ELFFile

__author__ = "missing233"


def parse_section_base(value: str) -> tuple[str, int]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("expected SECTION=ADDRESS")
    section, address = value.split("=", 1)
    if not section:
        raise argparse.ArgumentTypeError("section name cannot be empty")
    try:
        return section, int(address, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid address: {address}") from error


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Show an ET_REL symbol's section and offset. Supply live section "
            "bases to calculate its runtime address."
        )
    )
    parser.add_argument("module", type=Path)
    parser.add_argument("symbol", help="exact symbol name or regular expression")
    parser.add_argument(
        "--regex",
        action="store_true",
        help="treat SYMBOL as a case-sensitive regular expression",
    )
    parser.add_argument(
        "--section-base",
        action="append",
        default=[],
        type=parse_section_base,
        metavar="SECTION=ADDRESS",
        help="live base, for example .text=0xc06a3000",
    )
    args = parser.parse_args()

    matcher = re.compile(args.symbol) if args.regex else None
    section_bases = dict(args.section_base)
    matches: list[tuple[str, str, int, int, str, str]] = []

    with args.module.open("rb") as stream:
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name(".symtab")
        if symtab is None:
            raise SystemExit(f"{args.module}: no .symtab")

        for symbol in symtab.iter_symbols():
            name = symbol.name
            if not name:
                continue
            if matcher:
                if not matcher.search(name):
                    continue
            elif name != args.symbol:
                continue

            section_index = symbol["st_shndx"]
            if not isinstance(section_index, int):
                section_name = str(section_index)
            else:
                section_name = elf.get_section(section_index).name
            matches.append(
                (
                    name,
                    section_name,
                    int(symbol["st_value"]),
                    int(symbol["st_size"]),
                    symbol["st_info"]["type"],
                    symbol["st_info"]["bind"],
                )
            )

    if not matches:
        raise SystemExit(f"{args.module}: symbol not found: {args.symbol}")

    for name, section, offset, size, symbol_type, bind in matches:
        fields = [
            f"name={name}",
            f"type={symbol_type}",
            f"bind={bind}",
            f"section={section}",
            f"offset=0x{offset:08x}",
            f"size={size}",
        ]
        if section in section_bases:
            fields.append(f"runtime=0x{section_bases[section] + offset:08x}")
        print(" ".join(fields))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
