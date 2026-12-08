# Samsung Firmware Analyzer

`sfa` reads a Samsung firmware package, the ZIP as downloaded or Odin's
`AP_….tar.md5`, and shows what is in it before you flash it: Android and
One UI version, security patch, kernel version and hardening, bootloader
revision, and whether known kernel exploits still work on that kernel.

It is meant for people who update by hand with Odin, and for those who
rely on a kernel exploit for temporary root, for example to use modem
diagnostic tools: check a firmware first, and skip the one that closes the
hole.

The exploit checks read the kernel's machine code. They do not trust the
security patch level, because a Samsung build (One UI betas among them) can
report a patch level that claims a fix the kernel does not contain.

## Download

[Releases](https://github.com/fthomys/samsung-firmware-analyzer/releases)
come from tags (`1.0.0`); the newest build of `main` is the pre-release
[nightly](https://github.com/fthomys/samsung-firmware-analyzer/releases/tag/nightly),
made anew for every push. Each archive holds `sfa`, this README and the
license.

| System | File |
|---|---|
| Windows 10 and 11, 64 bit | `sfa-…-windows-x86_64.zip`: unpack it and run `sfa.exe` in a terminal |
| Linux x86-64 and arm64 | `sfa-…-linux-x86_64.tar.gz` (`-linux-aarch64.tar.gz` on ARM): a static binary that runs on any distribution |
| macOS 11 or newer | `sfa-…-macos-arm64.tar.gz` (Apple Silicon) or `sfa-…-macos-x86_64.tar.gz` (Intel); it is not signed, so run `xattr -d com.apple.quarantine sfa` once |

## Status

| Part | State |
|---|---|
| Firmware ZIP, Odin package (`.tar.md5`), `boot.img(.lz4)`, kernel `Image` | works; tested with S948BXXS4AZHL (Galaxy S26 Ultra, Android 16) |
| Build properties from `meta-data/fota.zip` | works; older firmware without it gets the kernel part only |
| Dirty Frag check (CVE-2026-43284) | checked against Google's GKI kernels 5.10 to 6.12 and S948BXXS4AZHL |
| Linux x86-64 | tested |
| Linux arm64 | built by the CI; tried under qemu |
| Windows, macOS | built by the CI, not tried yet |

## Usage

```
sfa AP_S948BXXS4AZHL_…_OS16.tar.md5.zip     # the firmware ZIP as downloaded
sfa AP_S948BXXS4AZHL_…_OS16.tar.md5         # Odin's AP package
sfa boot.img                                 # also boot.img.lz4, Image, Image.lz4, Image.gz
```

| Option | Effect |
|---|---|
| `--quick` | stop after the kernel and the exploit checks; skips the build properties behind `super.img` |
| `--json` | print the report as JSON |
| `-v`, `--verbose` | also show the kernel banner, the boot header and every package entry with its size |
| `--no-color` | plain output; `NO_COLOR` works too |
| `--list-checks` | list the exploit checks |
| `--symbols TEXT` | list kernel symbols whose name contains TEXT |
| `--dump-function NAME` | save the machine code of a kernel function to `NAME.bin` |

The boot image sits at the start of the AP package, so the kernel and the
checks are ready in under a second, even for a 12 GB ZIP. The build
properties are in `meta-data/fota.zip` at the end, behind `super.img`. From
a `.tar.md5`, `sfa` seeks there directly; from a ZIP the whole package has
to be decompressed, which took 41 seconds for the S948B firmware below. A
progress line shows how far it is.

## Example

The Galaxy S26 Ultra firmware S948BXXS4AZHL, the ZIP as downloaded:

```
$ sfa AP_S948BXXS4AZHL_S948BXXS4AZHL_MQB113932606_REV00_user_low_ship_MULTI_CERT_meta_OS16.tar.md5.zip
AP_S948BXXS4AZHL_S948BXXS4AZHL_MQB113932606_REV00_user_low_ship_MULTI_CERT_meta_OS16.tar.md5
in AP_S948BXXS4AZHL_S948BXXS4AZHL_MQB113932606_REV00_user_low_ship_MULTI_CERT_meta_OS16.tar.md5.zip

Firmware
  Build            S948BXXS4AZHL
  Model            SM-S948B, region XX
  Released         August 2026, build L
  Update type      S (security update)
  Bootloader rev   4  (once flashed, firmware with a lower revision is refused)
  OS upgrades      0 since launch
  Android          16.0.0 (boot header)
  Patch level      2026-08 (boot header)

Kernel
  Version          6.12.30-android16-5-pd30ff70-abogkiS948BXXS4AZHL-4k
  GKI branch       android16-6.12, 4k pages
  Compiler         clang 19.0.1
  Built            Wed Aug 26 01:39:01 UTC 2026
  Hardening        Samsung uH hypervisor, RKP, KDP, DEFEX, CFI, shadow call stack, PAC, MTE, KASLR, stack protector
  Analysis         128307 symbols, config embedded

Exploit checks
  Dirty Frag (CVE-2026-43284)                 VULNERABLE
    esp_input: in-place fast path has no shared-frag check
    esp6_input: in-place fast path has no shared-frag check

Build properties (meta-data/fota.zip)
  Model            SM-S948B
  Android          16, SDK 36.1
  One UI           8.5
  Security patch   2026-08-05
  Build ID         BP4A.251205.006 (vendor BP2A.250605.031.A3)
  Fingerprint      samsung/m3qxxx/qssi_64:16/BP4A.251205.006/S948BXXS4AZHL:user/release-keys
  Built            Wed Aug 26 10:32:44 KST 2026
  Device           m3q (m3qxxx)
  Platform         canoe (QTI)
  Launch API level 36
  Based on         S948BXXU2AZDE_OXM2AZDE
  Build type       user, release-keys

Package
  Images           boot, init_boot, vendor_boot, vbmeta_system, super, dtbo, pvmfw, persist, qweslicstore, qtvm-dtbo, vm-persist
  Size             14.7 GB (compressed)
```

Where the values come from:

| Section | Source |
|---|---|
| Firmware: build, model, region, bootloader revision | the package's file name (`S948B XX S 4 A Z H L`: model, region, update type, bootloader revision, OS upgrades, year, month, build) |
| Android, patch level marked "boot header" | the header of `boot.img`, which holds the month but not the day |
| Kernel | the `Linux version` line and the embedded config (`CONFIG_IKCONFIG`) of the kernel in `boot.img` |
| Exploit checks | the kernel's code, found through its symbol table (kallsyms) |
| Build properties | `SYSTEM/build.prop` and `VENDOR/build.prop` in `meta-data/fota.zip` |

## How the Dirty Frag check works

The upstream fix, "xfrm: esp: avoid in-place decrypt on shared skb frags",
changes two places, and a kernel is only safe with both:

- `esp_input()` and `esp6_input()` must not decrypt in place when
  `skb_has_shared_frag()` is true. Compiled, this is a test of bit 1 of
  `skb_shinfo(skb)->flags` (on 5.10: bit 5 of `tx_flags`) next to the
  existing `frag_list` check.
- The UDP splice path must mark spliced pages as shared:
  `__ip_append_data()` and `__ip6_append_data()` from 6.5 on,
  `ip_append_page()` before that. The first 5.15 and 6.1 backports set the
  bit in `tx_flags` instead of `flags`, which leaves IPv4 exploitable; `sfa`
  reports that case as vulnerable.

`sfa` recovers the symbol table from the kernel image, finds those
functions and follows the loads and bit tests in their AArch64 code. The
result is `VULNERABLE`, `PATCHED`, `NOT AFFECTED` (ESP not built in, or a
kernel older than 4.11) or `UNKNOWN` (code not recognised, ESP built as a
module, no symbol table). When the patch level disagrees with the code, a
note says so.

Checked against Google's GKI builds from ci.android.com, one before and one
after the fix for each kernel branch:

| Branch | Before the fix | After the fix |
|---|---|---|
| 5.10 | 5.10.240: vulnerable | 5.10.269: patched |
| 5.15 | 5.15.192: vulnerable | 5.15.216: patched |
| 6.1 | 6.1.145: vulnerable | 6.1.176: patched |
| 6.6 | 6.6.98: vulnerable | 6.6.127 (fix backported) and 6.6.143: patched |
| 6.12 | 6.12.58: vulnerable | 6.12.92: patched |

6.6.127 is the case a version check gets wrong: its version predates the
upstream fix, but Google backported it.

Limits: only arm64 kernels; only the kernel in `boot.img` is read, so ESP
built as a module (`CONFIG_INET_ESP=m`) gives `UNKNOWN`; a vendor fix that
works differently from the upstream patch would show as vulnerable.

## Build

Rust 1.100 or newer:

```
cargo build --release
target/release/sfa firmware.zip
```

There are no C dependencies. The CI builds static Linux binaries with the
musl targets and links the arm64 one with `rust-lld`
(`.github/workflows/build.yml`).

## Writing a check

Each check is one file in `src/checks/` and one line in the list in
`src/checks/mod.rs`:

```rust
pub fn all() -> Vec<Box<dyn Check>> {
    vec![Box::new(dirtyfrag::DirtyFrag), Box::new(mycheck::MyCheck)]
}
```

A check implements the `Check` trait. `run()` gets a `Context` with the
decompressed kernel image, the symbol table, the kernel config, the parsed
`Linux version` line and the boot header's patch month, and returns a
`Finding` with a verdict, evidence lines and notes:

```rust
pub struct MyCheck;

impl Check for MyCheck {
    fn id(&self) -> &'static str { "mycheck" }
    fn name(&self) -> &'static str { "My exploit" }
    fn cves(&self) -> &'static [&'static str] { &["CVE-0000-00000"] }
    fn summary(&self) -> &'static str { "what the bug is, in one line" }

    fn run(&self, ctx: &Context) -> Finding {
        let Some(syms) = ctx.symbols else {
            return self.finding(Verdict::Unknown);
        };
        // Find the function with syms.function() and syms.file_offset(),
        // then decode its code with crate::arm64::decode().
        self.finding(Verdict::Unknown)
    }
}
```

`src/checks/dirtyfrag.rs` is a complete example, with a small register
tracker over `arm64::decode()`. `--symbols` and `--dump-function` help
while writing one:

```
sfa --symbols esp_input boot.img
sfa --dump-function esp_input boot.img
cstool -s arm64 "$(xxd -p esp_input.bin | tr -d '\n')"
```

To compare a fixed and an unfixed kernel, Google publishes its GKI kernels
by build ID:
`https://ci.android.com/builds/submitted/<build id>/kernel_aarch64/latest/raw/boot.img`
(`Image.lz4` for 5.10). The build IDs are in the JSON files linked from the
GKI release builds pages on source.android.com.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE).

## AI disclosure

This project was written by AI. Claude (Anthropic), working in Claude
Code, wrote the code, the Dirty Frag check and this documentation. The
maintainer set the goals, chose the language, tested it on real firmware
and decided what went in. `CLAUDE.md` holds the rules Claude works by in
this repository.
