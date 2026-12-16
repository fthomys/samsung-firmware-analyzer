# Samsung Firmware Analyzer

`sfa` reads a Samsung firmware package, the ZIP as downloaded or Odin's
`AP_….tar.md5`, and shows what is in it before you flash it: Android and
One UI version, security patch, kernel version and hardening, bootloader
revision, and whether known kernel exploits still work on that kernel.

It is meant for people who update by hand with Odin, and for those who
rely on a kernel exploit for temporary root, for example to use modem
diagnostic tools: check a firmware first, and skip the one that closes the
hole. The exploit checks read the kernel's code, not the security patch
level, which Samsung builds can report wrong.

## Download

[Releases](https://github.com/fthomys/samsung-firmware-analyzer/releases)
come from tags; the newest build of `main` is the pre-release
[nightly](https://github.com/fthomys/samsung-firmware-analyzer/releases/tag/nightly).
Each archive holds `sfa`, this README and the license.

| System | File |
|---|---|
| Windows 10 and 11, 64 bit | `sfa-…-windows-x86_64.zip`: unpack it and run `sfa.exe` in a terminal |
| Linux x86-64 and arm64 | `sfa-…-linux-x86_64.tar.gz` (`-linux-aarch64.tar.gz` on ARM): a static binary that runs on any distribution |
| macOS 11 or newer | `sfa-…-macos-arm64.tar.gz` (Apple Silicon) or `sfa-…-macos-x86_64.tar.gz` (Intel); it is not signed, so run `xattr -d com.apple.quarantine sfa` once |

## Usage

```
sfa firmware.zip           # also AP_….tar.md5, boot.img, Image.lz4
sfa --quick firmware.zip   # kernel and exploit checks only, in under a second
```

Options, speed and where each value comes from: [docs/usage.md](docs/usage.md).

## Example

The Galaxy S26 Ultra firmware S948BXXS7BZL3, the ZIP as downloaded:

```
$ sfa AP_S948BXXS7BZL3_S948BXXS7BZL3_MQB118104671_REV00_user_low_ship_MULTI_CERT_meta_OS17.tar.md5.zip
AP_S948BXXS7BZL3_S948BXXS7BZL3_MQB118104671_REV00_user_low_ship_MULTI_CERT_meta_OS17.tar.md5
in AP_S948BXXS7BZL3_S948BXXS7BZL3_MQB118104671_REV00_user_low_ship_MULTI_CERT_meta_OS17.tar.md5.zip

Firmware
  Build            S948BXXS7BZL3
  Model            SM-S948B, region XX
  Released         December 2026, build 3
  Update type      S (security update)
  Bootloader rev   7  (once flashed, firmware with a lower revision is refused)
  OS upgrades      1 since launch
  Android          16.0.0 (boot header)
  Patch level      2026-12 (boot header)

Kernel
  Version          6.12.69-android16-6-p84ec37b-abogkiS948BXXS7BZL3-4k
  GKI branch       android16-6.12, 4k pages
  Compiler         clang 19.0.1
  Built            Thu Dec  3 02:12:53 UTC 2026
  Hardening        Samsung uH hypervisor, RKP, KDP, DEFEX, CFI, shadow call stack, PAC, MTE, KASLR, stack protector
  Analysis         133564 symbols, config embedded

Exploit checks
  Dirty Frag (CVE-2026-43284)                 PATCHED
    esp_input: in-place fast path checks for shared frags
    __ip_append_data: marks spliced frags as shared
    esp6_input: in-place fast path checks for shared frags
    __ip6_append_data: marks spliced frags as shared
  Wacom touch UAF (CVE-2026-99491)            VULNERABLE
    wacom_remove_shared_data: leaves shared->touch_input pointing at the removed touch device

Build properties (meta-data/fota.zip)
  Model            SM-S948B
  Android          17, SDK 37.0
  One UI           9.0
  Security patch   2026-12-05
  Build ID         CP2A.260605.016 (vendor BP2A.250605.031.A3)
  Fingerprint      samsung/m3qxxx/qssi_64:17/CP2A.260605.016/S948BXXS7BZL3:user/release-keys
  Built            Thu Dec  3 11:20:13 KST 2026
  Device           m3q (m3qxxx)
  Platform         canoe (QTI)
  Launch API level 36
  Based on         S948BXXU5BZJA_OXM5BZJA
  Build type       user, release-keys

Package
  Images           boot, init_boot, vendor_boot, vbmeta_system, super, dtbo, pvmfw, persist, qweslicstore, qtvm-dtbo, vm-persist
  Size             14.7 GB (compressed)
```

How the checks work and what they were tested on:
[docs/dirty-frag.md](docs/dirty-frag.md),
[docs/wacom-touch-uaf.md](docs/wacom-touch-uaf.md).

## Status

| Part | State |
|---|---|
| Firmware ZIP, Odin package (`.tar.md5`), `boot.img(.lz4)`, kernel `Image` | works; tested with S948BXXS4AZHL and S948BXXS7BZL3 (Galaxy S26 Ultra, Android 16 and 17) |
| Build properties from `meta-data/fota.zip` | works; older firmware without it gets the kernel part only |
| Dirty Frag check (CVE-2026-43284) | tested on Google's GKI kernels 5.10 to 6.12 and S948BXXS4AZHL |
| Wacom touch UAF check (CVE-2026-99491, used by 1Root-S26) | tested on Google's GKI kernels 5.10 to 6.18, S948BXXS7BZL3 and S948BXXU7ZZLC |
| Linux x86-64 | tested |
| Linux arm64 | built by the CI; tried under qemu |
| Windows, macOS | built by the CI, not tried yet |

Building, the CI and writing your own check:
[docs/development.md](docs/development.md). All pages: [docs/](docs/README.md).

## License

GPL-3.0-or-later, see [LICENSE](LICENSE).

## AI disclosure

This project was written by AI. Claude (Anthropic), working in Claude
Code, wrote the code, the exploit checks and this documentation. The
maintainer set the goals, chose the language, tested it on real firmware
and decided what went in. `CLAUDE.md` holds the rules Claude works by in
this repository.
