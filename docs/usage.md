# Usage

```
sfa [OPTIONS] FILE
```

`FILE` is one of:

- the firmware ZIP as downloaded, with `AP_….tar.md5` inside (the other parts in the ZIP are listed, not read)
- Odin's AP package, `AP_….tar.md5` or `.tar`
- `boot.img` or `boot.img.lz4`
- a kernel `Image`, `Image.lz4` or `Image.gz`

## Options

| Option | Effect |
|---|---|
| `--quick` | stop after the kernel and the exploit checks; skips the build properties behind `super.img` |
| `--json` | print the report as JSON |
| `-v`, `--verbose` | also show the kernel banner, the boot header and every package entry with its size |
| `--no-color` | plain output; `NO_COLOR` works too |
| `--list-checks` | list the exploit checks |
| `--symbols TEXT` | list kernel symbols whose name contains TEXT |
| `--dump-function NAME` | save the machine code of a kernel function to `NAME.bin` |

`--symbols` and `--dump-function` are for writing checks, see
[development.md](development.md#writing-a-check).

## Speed

The boot image sits at the start of the AP package, so the kernel and the
checks are ready in under a second, even for a 12 GB ZIP. The build
properties are in `meta-data/fota.zip` at the end, behind `super.img`:

| Input | Full report | `--quick` |
|---|---|---|
| `.tar.md5` | under a second: `sfa` seeks straight to `fota.zip` | under a second |
| `.zip` | the whole AP package is decompressed: 41 seconds for S948BXXS4AZHL | 0.2 seconds |

- While a ZIP is decompressed, a progress line on stderr shows how far it is.
- Packages without `meta-data/fota.zip` (older firmware) get the kernel
  part only; the exact patch date and the build properties are missing.

## Where the values come from

| Section | Source |
|---|---|
| Firmware: build, model, region, bootloader revision | the package's file name (`S948B XX S 4 A Z H L`: model, region, update type, bootloader revision, OS upgrades, year, month, build) |
| Android, patch level marked "boot header" | the header of `boot.img`, which holds the month but not the day |
| Kernel | the `Linux version` line and the embedded config (`CONFIG_IKCONFIG`) of the kernel in `boot.img` |
| Exploit checks | the kernel's code, found through its symbol table (kallsyms), see [dirty-frag.md](dirty-frag.md) and [wacom-touch-uaf.md](wacom-touch-uaf.md) |
| Build properties | `SYSTEM/build.prop` and `VENDOR/build.prop` in `meta-data/fota.zip` |

The bootloader revision matters for flashing by hand: once a firmware with
revision 4 is on the phone, the bootloader refuses firmware with a lower
revision.
