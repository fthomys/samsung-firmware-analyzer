# Development

## Build

Rust 1.100 or newer:

```
cargo build --release
cargo test --release
cargo clippy --release --all-targets -- -D warnings
target/release/sfa firmware.zip
```

There are no C dependencies.

## CI and releases

`.github/workflows/build.yml` builds on every push to `main` and on every
tag `x.y.z`:

| Event | Result |
|---|---|
| push to `main` | the pre-release `nightly` is replaced with the new binaries |
| tag `1.0.0` (`git tag 1.0.0 && git push origin 1.0.0`) | a GitHub release `1.0.0`; its notes are the `## 1.0.0` section of `CHANGELOG.md`, and the release fails without one |

| System | Build |
|---|---|
| Linux x86_64, aarch64 | static musl binaries; the aarch64 one is cross-compiled and linked with `rust-lld` on an x86_64 runner |
| macOS arm64, x86_64 | one macOS runner builds both, for macOS 11 or newer |
| Windows x86_64 | the C runtime is linked in, so the exe needs no Visual C++ redistributable |

`sfa --version` shows the tag, or `nightly-<date>-<commit>`.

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
tracker over `arm64::decode()` ([dirty-frag.md](dirty-frag.md) explains
what it looks for). Its tracker reads straight-line code; when the compiler
spreads the pattern over several branches, `src/checks/wacomtouch.rs`
follows every path through the function instead. Find and dump a function,
then disassemble it:

```
sfa --symbols esp_input boot.img
sfa --dump-function esp_input boot.img
cstool -s arm64 "$(xxd -p esp_input.bin | tr -d '\n')"
```

Test a check on a kernel before and one after the fix. Google publishes its
GKI kernels by build ID:
`https://ci.android.com/builds/submitted/<build id>/kernel_aarch64/latest/raw/boot.img`
(`Image.lz4` for 5.10). The build IDs of the releases are in the JSON files
linked from the GKI release builds pages on source.android.com (field
`kernel_bid`). The newest build of a branch:
`https://ci.android.com/builds/latest/branches/aosp_kernel-common-android16-6.12/targets/kernel_aarch64/view/BUILD_INFO`
redirects to a URL with its build ID.
