# Samsung Firmware Analyzer

Rust CLI (`sfa`) that reads a Samsung firmware package (the downloaded ZIP,
Odin's `AP_….tar.md5`, a `boot.img` or a kernel `Image`) and reports the
Android and One UI version, security patch, kernel, bootloader revision and
whether kernel exploits still work on it. Start with `README.md`, then
`docs/README.md`.

| Path | What |
|---|---|
| `src/analyze.rs` | input detection, the tar walk (streamed from a ZIP, seeked in a `.tar.md5`), the progress line |
| `src/bootimg.rs` | Android boot image header, versions 0 to 4 |
| `src/kernel.rs` | kernel decompression, the `Linux version` line, the embedded config, the hardening list |
| `src/kallsyms.rs` | the symbol table recovered from a raw `Image` (layouts from 4.x to 6.12) |
| `src/arm64.rs` | the AArch64 decoding the checks need |
| `src/checks/` | one file per exploit check, registered in `checks/mod.rs` |
| `src/buildprop.rs` | `build.prop` from `meta-data/fota.zip` |
| `src/samsung.rs` | build codes (`S948BXXS4AZHL`) and Odin file names |
| `src/report.rs` | text and JSON output |

## Rules

- Exploit checks decide from the kernel's code, never from the security
  patch level or the kernel version: Samsung betas report patch levels that
  claim fixes the kernel lacks, and Google backports fixes into older
  versions. The patch level may only add a note.
- A new or changed check is tested on real kernels, one before and one
  after the fix for every GKI branch it covers (`docs/development.md`,
  "Writing a check", has the ci.android.com URL), and the table in
  `docs/dirty-frag.md` shows how. Report what was tested and what was not.
- `UNKNOWN` beats a guess: code that is not recognised is reported as such.
- Commit only when the owner asks. Commit messages are one line describing
  the change, with no body and no trailers.
- Answer in German. Code, comments, docs, CLI output and commits are in
  English.
- In every session, before writing code, comments or docs, load the
  `antislop`, `antislop-copywriting` and `antislop-code` skills (mode
  DURING). Comments explain why, not what, in a line or two. No em dashes
  or en dashes anywhere: use commas, periods, colons, parentheses or a
  plain hyphen.
- Product decisions are the owner's: ask them as multiple choice first,
  with a recommendation.
- No Python or JavaScript in the project. Rust, the crates and the GitHub
  Actions stay on their newest versions; `rust-version` in `Cargo.toml` is
  the newest stable.
- No C dependencies: the Linux binaries are static musl builds, and the
  arm64 one is linked with `rust-lld` on an x86_64 runner.
- Never commit firmware, boot images or kernels. Test inputs stay in the
  scratchpad.
- The README stays at the essentials; details go to a page in `docs/`.
  Keep `README.md`, `docs/` and this file current in the same commit as
  the change.

## Commands

```
cargo build --release
cargo test --release
cargo clippy --release --all-targets -- -D warnings
target/release/sfa --quick firmware.zip           # kernel and checks only
target/release/sfa --symbols esp_input boot.img   # find kernel symbols
target/release/sfa --dump-function esp_input boot.img
```

A tag `x.y.z` (`git tag 1.0.0 && git push origin 1.0.0`) makes a GitHub
release with the binaries for Windows, Linux and macOS and the version's
section of `CHANGELOG.md` as its notes, so the section and the version in
`Cargo.toml` come before the tag; every push to `main` replaces the
pre-release `nightly` (`docs/development.md`).
