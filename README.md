# cahook (WIP)

Runtime hook framework for Cortina CA8271x MIPS32 Linux kernel modules.

## Provides

- Writes against a per-fd allowlist (target module must be loaded)
- Expected-byte patches with automatic restoration on unload
- MIPS inline hooks by exported symbol or raw runtime address
- Callable trampolines for invoking the original function after hooking
- Profile-limited MMIO reads and read-modify-write operations
- Atomic multi-register MMIO batches
- SCFG key injection (intercepts `ca_scfg_read`)
- SDK callback slot routing (intercepts `ca_sdk_kern_api_cb`)
- Module lifecycle watchers (COMING / LIVE / GOING events)

## Profile

| Build profile | Kernel | vermagic |
|---------------|--------|----------|
| `saturn2-sfu` | 4.14.172 | `4.14.172.saturn2-sfu-r2.1.3.0 mod_unload RLX 32BIT` |
| `saturn-sfpplus` | 4.14.172 | `4.14.172.saturn-sfpplus-r1.2.0.1 RLX 32BIT` |
| `ltf7263` | 4.4.198 | `4.4.198.saturn-sfpplus-r1.0.2.9 mod_unload RLX 32BIT` |

SoC: Cortina CA8271x (Saturn / Saturn2). Architecture: MIPS32 O32, little-endian, soft-float.


## Build


```sh
sudo apt install gcc-mipsel-linux-gnu binutils-mipsel-linux-gnu \
    make flex bison bc libelf-dev libssl-dev
```

### Compile

```sh
BUILD_PROFILE=saturn2-sfu ./scripts/build_all.sh
```

First run downloads the matching kernel.org source tree (~80 MB, cached in `~/cahook-build/`). Output goes to `build/`.

Available profiles: `saturn2-sfu`, `saturn-sfpplus`, `ltf7263`.

### Verify output

```sh
mipsel-linux-gnu-readelf -h build/cahook_core.ko
# Class: ELF32, Data: little endian, Machine: MIPS

mipsel-linux-gnu-readelf -p .modinfo build/cahook_core.ko | grep vermagic
# Must match target device exactly
```

### Override vermagic

If your device's vermagic differs from the built-in profiles:

```sh
BUILD_PROFILE=saturn2-sfu \
VERMAGIC="4.14.172.my-vendor-r1.0.0 mod_unload RLX 32BIT " \
LOCALVERSION=".my-vendor-r1.0.0" \
./scripts/build_all.sh
```

Note: the trailing space in vermagic is part of the format. Copy it exactly from `modinfo` on the target.

### Build all profiles

`scripts/build_local.py` runs the build for one or more profiles and archives
each profile's output under `build/<profile>/`:

```sh
./scripts/build_local.py --profile all
# or a single profile: ./scripts/build_local.py --profile ltf7263
```

## Load the core

Find the two runtime addresses first:

```sh
# On the target device
grep -w kallsyms_lookup_name /proc/kallsyms
grep -w rlx_flush_icache_range /proc/kallsyms
```

```sh
insmod /tmp/cahook_core.ko \
    resolver_addr=0x80080534 \
    icache_flush_addr=0x80021d38 \
    profile=1 write_enable=1
/tmp/cahookctl info
```

## cahookctl commands

```
cahookctl info
cahookctl lookup SYMBOL
cahookctl read ADDRESS LENGTH
cahookctl write ADDRESS HEXBYTES
cahookctl sym-read SYMBOL OFFSET LENGTH
cahookctl sym-write SYMBOL OFFSET HEXBYTES
cahookctl mmio-read PHYSICAL
cahookctl mmio-rmw PHYSICAL MASK VALUE
cahookctl patch SYMBOL OFFSET EXPECTED_HEX REPLACEMENT_HEX
cahookctl patch-at ADDRESS EXPECTED_HEX REPLACEMENT_HEX
cahookctl restore PATCH_ID
cahookctl hook TARGET_SYMBOL REPLACEMENT_SYMBOL
cahookctl hook-at TARGET_ADDRESS REPLACEMENT_SYMBOL
cahookctl unhook HOOK_ID
```

## Resolving non-exported symbols

`ko_symbol.py` maps a symbol name in a `.ko` file to its live runtime address:

```sh
# On the target
cat /sys/module/ca_ne/sections/.bss

# On the build host
python scripts/ko_symbol.py ca-ne.ko g_epon_macsec_debug_ena \
    --section-base .bss=0xc09190e0
```

## TBD.