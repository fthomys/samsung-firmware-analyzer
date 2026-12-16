# Changelog

The section of a version is the text of its GitHub release.

## 1.1.0 (2026-12-16)

- New check: Wacom touch UAF (CVE-2026-99491), the bug the 1Root-S26
  exploit uses. It reads `wacom_remove_shared_data()` in the kernel code,
  because Google took the fix into its GKI kernels at versions below the
  stable releases that carry it. Tested on Google's GKI kernels 5.10 to
  6.18, one before and one after the fix each; S948BXXS7BZL3 and
  S948BXXU7ZZLC are vulnerable. Details:
  [docs/wacom-touch-uaf.md](https://github.com/fthomys/samsung-firmware-analyzer/blob/1.1.0/docs/wacom-touch-uaf.md).
- `--list-checks` sizes its columns to the longest entry.
- The AArch64 decoder follows branches and reads indexed loads and stores,
  load pairs, ADD/SUB with an immediate and MOV. The Dirty Frag check gives
  the same results as in 1.0.0.

## 1.0.0 (2026-12-08)

- First release: reads the firmware ZIP, Odin's `AP_….tar.md5`, a
  `boot.img(.lz4)` or a kernel `Image` and reports the Android and One UI
  version, security patch, kernel and hardening, and bootloader revision.
- Dirty Frag check (CVE-2026-43284), tested on Google's GKI kernels 5.10
  to 6.12 and S948BXXS4AZHL.
