# Wacom touch UAF check

The check reads the kernel's AArch64 code for the fix of CVE-2026-99491,
the bug the 1Root-S26 exploit uses. It does not go by the kernel version:
Google took the fix into its GKI branches at versions below the stable
releases that carry it (GKI 6.12.97 has it, stable 6.12 got it in
6.12.117). No bulletin month for the fix is known yet, so the patch level
adds no note.

## The bug

A Wacom tablet shows up as sibling HID devices, for example a pad and a
touch sensor, that share a `struct wacom_shared`. The pad reports its touch
switch through `shared->touch_input`, the touch device's `input_dev`. When
the touch device goes away, `wacom_remove_shared_data()` cleared
`shared->touch` but not `touch_input`, so the next pad report writes into
the freed `input_dev`.

1Root-S26 creates a fake Wacom touch and pad pair through `/dev/uhid`,
removes the touch device, fills the freed memory with its own data and
turns the pad report into a kernel write.

## What the fix changes

The upstream fix, "HID: wacom: Fix Use-After-Free in wacom_intuos_pad"
(ef32877368a7, in stable 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.117,
6.18.61 and 7.3.2), changes two sides:

- `wacom_remove_shared_data()` sets `shared->touch_input` to NULL together
  with `shared->touch`, and calls `synchronize_rcu()` before the touch
  device is freed.
- The pad handlers read `touch_input` under `rcu_read_lock()`.

`sfa` finds `wacom_remove_shared_data()` through the symbol table, follows
every path through its code and records which fields of `struct
wacom_shared` it sets to NULL (`touch_input` at 0x10, `pen` at 0x18,
`touch` at 0x20) and which functions it calls. On 5.10 and 5.15
`synchronize_rcu()` is inlined, so a call to `synchronize_rcu_expedited()`
or `__wait_rcu_gp()` counts as the grace period.

## Verdicts

| Verdict | Meaning |
|---|---|
| `VULNERABLE` | `touch_input` stays set when the touch device is removed |
| `PATCHED` | `touch_input` is cleared and an RCU grace period follows |
| `NOT AFFECTED` | the Wacom driver (`CONFIG_HID_WACOM`) is not built |
| `UNKNOWN` | code not recognised, the driver built as a module, no symbol table, or `touch_input` cleared without a grace period (not the upstream fix, so whether a racing pad report is ruled out cannot be told) |

## Tested kernels

Google's GKI builds from ci.android.com, one before and one after the fix
for each kernel branch:

| Branch | Before the fix | After the fix |
|---|---|---|
| 5.10 | 5.10.269 (build 16633388): vulnerable | 5.10.272 (17240977): patched |
| 5.15 | 5.15.211 (16251464): vulnerable | 5.15.223 (17236293): patched |
| 6.1 | 6.1.176 (16362431): vulnerable | 6.1.182 (17244378): patched |
| 6.6 | 6.6.143 (16498190): vulnerable | 6.6.144 (17240228): patched |
| 6.12 | 6.12.92 (16367734): vulnerable | 6.12.97 (17243152): patched |
| 6.18 | 6.18.32 (16245911): vulnerable | 6.18.39 (17250244): patched |

Every patched build is below the stable release with the fix, which is the
case a version check gets wrong.

Samsung kernels: S948BXXS7BZL3 (6.12.69, One UI 9.0) and S948BXXU7ZZLC
(6.12.69, One UI 9.5 beta 3) are vulnerable. 1Root-S26 lists both as
supported builds.

## Limits

- Only arm64 kernels.
- Only the `wacom_remove_shared_data()` side of the fix is read. The pad
  handlers are inlined into larger functions, so their `rcu_read_lock()` is
  not checked; a kernel that took only half of the patch shows as patched.
- The three field offsets are built in, the same from 4.x to 6.18. A vendor
  kernel that moves them gives `UNKNOWN` or a wrong verdict.
- Only the kernel in `boot.img` is read, so the driver built as a module
  (`CONFIG_HID_WACOM=m`) gives `UNKNOWN`.
- The check says whether the kernel has the bug, not whether an app can
  reach it: 1Root-S26 also needs access to `/dev/uhid`.
