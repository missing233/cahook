#!/usr/bin/env python3
"""Build cahook locally for one or more profiles and archive the output.

Assumes a Linux host (or WSL2) with the cross toolchain installed; see
docs/toolchain.md. This wraps scripts/build_all.sh: for each profile it runs the
build and copies the resulting modules, cahookctl, and profile.env into
build/<profile>/ so several profiles can coexist.

    ./scripts/build_local.py                       # saturn2-sfu (default)
    ./scripts/build_local.py --profile ltf7263
    ./scripts/build_local.py --profile all         # every profile

--vermagic / --localversion override the profile defaults; they apply to every
profile built in the run, so pass a single --profile when using them.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from pathlib import Path

PROFILES = ("saturn2-sfu", "saturn-sfpplus", "ltf7263")


def load_kernel_modules(source: Path) -> list[str]:
    modules: list[str] = []
    manifest = source / "scripts" / "kernel_modules.txt"
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) >= 2:
            modules.append(fields[1])
    return modules


def build_profile(source: Path, profile: str, vermagic, localversion) -> None:
    env = dict(os.environ)
    env["BUILD_PROFILE"] = profile
    if vermagic is not None:
        env["VERMAGIC"] = vermagic
    if localversion is not None:
        env["LOCALVERSION"] = localversion

    build_all = source / "scripts" / "build_all.sh"
    print(f"+ BUILD_PROFILE={profile} {build_all}")
    subprocess.run(["sh", str(build_all)], cwd=str(source), env=env, check=True)

    build_dir = source / "build"
    out_dir = build_dir / profile
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs = [f"{m}.ko" for m in load_kernel_modules(source)]
    outputs += ["cahookctl", "profile.env"]
    for name in outputs:
        src = build_dir / name
        if src.exists():
            shutil.copy2(src, out_dir / name)
    print(f"archived {profile} output in {out_dir}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--profile",
        action="append",
        choices=(*PROFILES, "all"),
        help="build profile (repeatable; 'all' builds every profile); "
             "default: saturn2-sfu",
    )
    parser.add_argument("--vermagic", default=None,
                        help="override the profile vermagic")
    parser.add_argument("--localversion", default=None,
                        help="override the profile kernel LOCALVERSION")
    args = parser.parse_args()

    profiles = args.profile or ["saturn2-sfu"]
    if "all" in profiles:
        profiles = list(PROFILES)

    source = Path(__file__).resolve().parents[1]
    for profile in profiles:
        build_profile(source, profile, args.vermagic, args.localversion)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
