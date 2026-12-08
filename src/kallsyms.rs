//! Recovers the kernel symbol table (kallsyms) from a raw arm64 `Image`.
//!
//! The compressed tables have no header, so they are located by shape: the
//! token table keeps the single-character tokens "0" to "9" at indices 48-57,
//! and every other table is validated against it.

use memchr::memmem;

#[derive(Debug, Clone)]
pub struct Symbol {
    pub addr: u64,
    pub kind: char,
    pub name: String,
}

#[derive(Debug)]
pub struct Kallsyms {
    /// Sorted by address.
    syms: Vec<Symbol>,
    text_base: u64,
}

impl Kallsyms {
    pub fn parse(image: &[u8]) -> Option<Kallsyms> {
        let tokens = debug_step("token table", find_token_table(image))?;
        let markers = debug_step("markers", find_markers(image, tokens.start))?;
        let names = debug_step("names", find_names(image, &markers))?;
        let decoded: Vec<(char, String)> = names
            .entries
            .iter()
            .map(|entry| {
                let full = expand(image, entry, &tokens).unwrap_or_default();
                let mut chars = full.chars();
                let kind = chars.next().unwrap_or('?');
                (kind, chars.as_str().to_string())
            })
            .collect();

        // Several layouts can look plausible; the one that maps `linux_banner`
        // onto the banner text is the right one.
        for addrs in find_addresses(image, &tokens, &names) {
            let mut syms: Vec<Symbol> = decoded
                .iter()
                .zip(addrs)
                .map(|((kind, name), addr)| Symbol {
                    addr,
                    kind: *kind,
                    name: name.clone(),
                })
                .collect();
            syms.sort_by_key(|s| s.addr);

            let Some(text_base) = ["_text", "_head", "_stext"]
                .iter()
                .find_map(|n| syms.iter().find(|s| s.name == *n).map(|s| s.addr))
            else {
                continue;
            };
            let ks = Kallsyms { syms, text_base };
            let banner_ok = ks
                .syms
                .iter()
                .find(|s| s.name == "linux_banner")
                .and_then(|s| ks.file_offset(s.addr))
                .and_then(|off| image.get(off..off + 14))
                .is_some_and(|b| b == b"Linux version ");
            if banner_ok {
                return Some(ks);
            }
        }
        debug_step("addresses", None)
    }

    pub fn len(&self) -> usize {
        self.syms.len()
    }

    /// Start and end address of a function, ignoring suffixes like `.llvm.123`. With the
    /// pre-kCFI Clang CFI (5.10, 5.15) the body is `name.cfi`; `name.cfi_jt` is skipped.
    pub fn function(&self, name: &str) -> Option<(u64, u64)> {
        let matches = |s: &&Symbol| {
            s.name == name
                || s.name
                    .split_once('.')
                    .is_some_and(|(base, suffix)| base == name && suffix != "cfi_jt")
        };
        let cfi_body = format!("{name}.cfi");
        let idx = self
            .syms
            .iter()
            .position(|s| s.name == cfi_body)
            .or_else(|| self.syms.iter().position(|s| s.name == name))
            .or_else(|| self.syms.iter().position(|s| matches(&s)))?;
        let start = self.syms[idx].addr;
        let end = self.syms[idx + 1..].iter().find(|s| s.addr > start)?.addr;
        Some((start, end))
    }

    pub fn file_offset(&self, addr: u64) -> Option<usize> {
        addr.checked_sub(self.text_base).map(|o| o as usize)
    }

    pub fn symbols(&self) -> &[Symbol] {
        &self.syms
    }
}

struct TokenTable {
    start: usize,
    /// Byte offset of each of the 256 tokens, relative to `start`.
    offsets: Vec<usize>,
    index_end: usize,
}

struct Markers {
    start: usize,
    values: Vec<u64>,
}

struct Names {
    num_syms_pos: usize,
    entries: Vec<(usize, usize)>,
}

fn u16_at(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(p..p + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(p..p + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], p: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(p..p + 8)?.try_into().ok()?))
}

fn align_up(v: usize, a: usize) -> usize {
    v.div_ceil(a) * a
}

fn find_token_table(image: &[u8]) -> Option<TokenTable> {
    let digits = b"0\x001\x002\x003\x004\x005\x006\x007\x008\x009\x00";
    for hit in memmem::find_iter(image, digits) {
        let Some(start) = walk_back_strings(image, hit, 48) else {
            continue;
        };
        let Some(offsets) = walk_forward_strings(image, start, 256) else {
            continue;
        };
        let table_end = start + offsets[255] + cstr_len(image, start + offsets[255])? + 1;

        for align in [2, 4, 8] {
            let idx = align_up(table_end, align);
            let matches =
                (0..256).all(|i| u16_at(image, idx + 2 * i).map(usize::from) == Some(offsets[i]));
            if matches {
                return Some(TokenTable {
                    start,
                    offsets,
                    index_end: idx + 512,
                });
            }
        }
    }
    None
}

fn cstr_len(b: &[u8], p: usize) -> Option<usize> {
    memchr::memchr(0, b.get(p..)?)
}

/// Steps back over `count` non-empty NUL-terminated strings that end right before `pos`.
fn walk_back_strings(b: &[u8], mut pos: usize, count: usize) -> Option<usize> {
    for _ in 0..count {
        if pos < 2 || b[pos - 1] != 0 || b[pos - 2] == 0 {
            return None;
        }
        pos -= 1;
        let start = memchr::memrchr(0, &b[..pos]).map_or(0, |z| z + 1);
        if pos - start > 64 {
            return None;
        }
        pos = start;
    }
    Some(pos)
}

fn walk_forward_strings(b: &[u8], start: usize, count: usize) -> Option<Vec<usize>> {
    let mut offsets = Vec::with_capacity(count);
    let mut p = start;
    for _ in 0..count {
        let len = cstr_len(b, p)?;
        if len == 0 || len > 64 {
            return None;
        }
        offsets.push(p - start);
        p += len + 1;
    }
    Some(offsets)
}

/// `kallsyms_markers` (one entry per 256 symbols, from 0, increasing) ends right before
/// the token table. Older kernels store 8-byte entries.
fn find_markers(image: &[u8], table_start: usize) -> Option<Markers> {
    for elem in [4usize, 8] {
        for pad in [0usize, 4] {
            let Some(end) = table_start.checked_sub(pad) else {
                continue;
            };
            let read = |p: usize| match elem {
                4 => u32_at(image, p).map(u64::from),
                _ => u64_at(image, p),
            };
            let mut values = Vec::new();
            let mut p = end;
            let mut prev = u64::MAX;
            while p >= elem {
                let v = read(p - elem)?;
                if v >= prev {
                    break;
                }
                values.push(v);
                p -= elem;
                prev = v;
                if v == 0 {
                    break;
                }
            }
            if values.len() >= 2 && values.last() == Some(&0) {
                values.reverse();
                return Some(Markers { start: p, values });
            }
        }
    }
    find_markers_before_seqs(image, table_start)
}

/// 6.1 to 6.3 put `kallsyms_seqs_of_names` (3 bytes per symbol) after the markers,
/// so the gap must fit the symbol count the markers imply.
fn find_markers_before_seqs(image: &[u8], table_start: usize) -> Option<Markers> {
    let lowest = table_start.saturating_sub(4 << 20);
    let mut p = table_start.checked_sub(4)? & !3;
    while p > lowest {
        if u32_at(image, p) == Some(0) {
            let mut values = vec![0u64];
            let mut q = p + 4;
            while let Some(v) = u32_at(image, q).map(u64::from) {
                let prev = *values.last().unwrap();
                if v <= prev || v - prev < 256 || v - prev > 64 * 256 {
                    break;
                }
                values.push(v);
                q += 4;
            }
            // The first seqs_of_names entry can read as one more marker.
            for m in (2..=values.len()).rev() {
                let end = p + 4 * m;
                let gap = (table_start - end) as u64;
                let m64 = m as u64;
                if gap > 3 * 256 * (m64 - 1) && gap <= 3 * 256 * m64 + 8 {
                    let candidate = Markers {
                        start: p,
                        values: values[..m].to_vec(),
                    };
                    if find_names(image, &candidate).is_some() {
                        return Some(candidate);
                    }
                }
            }
        }
        p -= 4;
    }
    None
}

/// Finds `kallsyms_num_syms` followed by `kallsyms_names` by decoding
/// candidate tables and checking them against the markers.
fn find_names(image: &[u8], markers: &Markers) -> Option<Names> {
    let m = markers.values.len() as u64;
    let lowest = markers.start.saturating_sub(64 << 20);
    let mut q = markers.start.checked_sub(4)? & !3;
    while q > lowest {
        let v = u64::from(u32_at(image, q)?);
        if v > (m - 1) * 256 && v <= m * 256 {
            for names_start in [q + 4, q + 8] {
                if let Some(entries) = decode_names(image, names_start, v as usize, markers) {
                    return Some(Names {
                        num_syms_pos: q,
                        entries,
                    });
                }
            }
        }
        q -= 4;
    }
    None
}

fn decode_names(
    image: &[u8],
    start: usize,
    count: usize,
    markers: &Markers,
) -> Option<Vec<(usize, usize)>> {
    let mut entries = Vec::with_capacity(count);
    let mut p = start;
    for i in 0..count {
        if i % 256 == 0 && markers.values.get(i / 256) != Some(&((p - start) as u64)) {
            return None;
        }
        let mut len = usize::from(*image.get(p)?);
        // Since 6.1 a length above 127 takes a second byte (ULEB128).
        if len & 0x80 != 0 {
            len = (len & 0x7f) | (usize::from(*image.get(p + 1)?) << 7);
            p += 2;
        } else {
            p += 1;
        }
        if len == 0 {
            return None;
        }
        entries.push((p, len));
        p += len;
    }
    (p <= markers.start && markers.start - p < 8).then_some(entries)
}

fn expand(image: &[u8], (pos, len): &(usize, usize), tokens: &TokenTable) -> Option<String> {
    let mut out = Vec::with_capacity(len * 3);
    for &tok in image.get(*pos..*pos + *len)? {
        let start = tokens.start + tokens.offsets[usize::from(tok)];
        let l = cstr_len(image, start)?;
        out.extend_from_slice(&image[start..start + l]);
    }
    String::from_utf8(out).ok()
}

fn is_kernel_va(v: u64) -> bool {
    v >> 48 == 0xffff
}

/// Candidate address tables, most likely first: 32-bit offsets from `kallsyms_relative_base`
/// after the token index (6.4+) or before `kallsyms_num_syms`, or absolute addresses (pre-4.6).
fn find_addresses(image: &[u8], tokens: &TokenTable, names: &Names) -> Vec<Vec<u64>> {
    let n = names.entries.len();
    let relative = |offsets_start: usize, base_pos: usize| -> Option<Vec<u64>> {
        let base = u64_at(image, base_pos)?;
        if !is_kernel_va(base) || u32_at(image, offsets_start)? != 0 {
            return None;
        }
        let addrs: Option<Vec<u64>> = (0..n)
            .map(|i| u32_at(image, offsets_start + 4 * i).map(|o| base + u64::from(o)))
            .collect();
        addrs.filter(|a| mostly_sorted(a))
    };

    let mut out = Vec::new();
    for align in [4, 8] {
        let start = align_up(tokens.index_end, align);
        for base_pos in [align_up(start + 4 * n, 8), align_up(start + 4 * n, 8) + 8] {
            out.extend(relative(start, base_pos));
        }
    }

    if let Some(base_pos) = names.num_syms_pos.checked_sub(8).map(|p| p & !7) {
        for pad in [0usize, 4] {
            if let Some(start) = base_pos.checked_sub(4 * n + pad) {
                out.extend(relative(start, base_pos));
            }
        }
        if let Some(start) = (names.num_syms_pos & !7).checked_sub(8 * n) {
            let addrs: Option<Vec<u64>> = (0..n).map(|i| u64_at(image, start + 8 * i)).collect();
            out.extend(addrs.filter(|a| a.iter().all(|&v| is_kernel_va(v)) && mostly_sorted(a)));
        }
    }
    out
}

/// With `SFA_DEBUG` set, reports which kallsyms table could not be found.
fn debug_step<T>(what: &str, v: Option<T>) -> Option<T> {
    if v.is_none() && std::env::var_os("SFA_DEBUG").is_some() {
        eprintln!("kallsyms: {what} not found");
    }
    v
}

fn mostly_sorted(a: &[u64]) -> bool {
    let unsorted = a.windows(2).filter(|w| w[0] > w[1]).count();
    a.len() > 1000 && unsorted * 100 < a.len()
}
