# Dirty Frag check

The check reads the kernel's AArch64 code for the fix of CVE-2026-43284
and does not trust the security patch level, because a Samsung build (One
UI betas among them) can report a patch level that claims a fix the kernel
does not contain.

## What the fix changes

The upstream fix, "xfrm: esp: avoid in-place decrypt on shared skb frags",
changes two places, and a kernel is only safe with both:

- `esp_input()` and `esp6_input()` must not decrypt in place when
  `skb_has_shared_frag()` is true. Compiled, this is a test of bit 1 of
  `skb_shinfo(skb)->flags` (on 5.10: bit 5 of `tx_flags`) next to the
  existing `frag_list` check.
- The UDP splice path must mark spliced pages as shared:
  `__ip_append_data()` and `__ip6_append_data()` from 6.5 on,
  `ip_append_page()` before that. The first 5.15 and 6.1 backports set the
  bit in `tx_flags` instead of `flags`, which leaves IPv4 exploitable.

`sfa` recovers the symbol table from the kernel image, finds those
functions and follows the loads and bit tests in their code.

## Verdicts

| Verdict | Meaning |
|---|---|
| `VULNERABLE` | the shared-frag test is missing, or the splice path does not mark its pages (the `tx_flags` backport included) |
| `PATCHED` | both halves of the fix are in the code |
| `NOT AFFECTED` | ESP is not built in, or the kernel is older than 4.11 |
| `UNKNOWN` | code not recognised, ESP built as a module, or no symbol table |

When the patch level disagrees with the code, a note says so.

## Tested kernels

Google's GKI builds from ci.android.com, one before and one after the fix
for each kernel branch, and S948BXXS4AZHL (6.12.30, vulnerable):

| Branch | Before the fix | After the fix |
|---|---|---|
| 5.10 | 5.10.240: vulnerable | 5.10.269: patched |
| 5.15 | 5.15.192: vulnerable | 5.15.216: patched |
| 6.1 | 6.1.145: vulnerable | 6.1.176: patched |
| 6.6 | 6.6.98: vulnerable | 6.6.127 (fix backported) and 6.6.143: patched |
| 6.12 | 6.12.58: vulnerable | 6.12.92: patched |

6.6.127 is the case a version check gets wrong: its version predates the
upstream fix, but Google backported it.

## Limits

- Only arm64 kernels.
- Only the kernel in `boot.img` is read, so ESP built as a module
  (`CONFIG_INET_ESP=m`) gives `UNKNOWN`.
- A vendor fix that works differently from the upstream patch shows as
  vulnerable.
