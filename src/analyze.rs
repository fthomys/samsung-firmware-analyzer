//! Opens the input, walks the Odin tar (directly or inside a ZIP) and fills the report.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use crate::bootimg::{self, BootHeader};
use crate::buildprop::{self, FOTA_ZIP};
use crate::checks::{self, Context};
use crate::kallsyms::Kallsyms;
use crate::kernel;
use crate::report::{Entry, KernelReport, Report};
use crate::samsung;

pub struct Options {
    /// Stop once the kernel has been analysed.
    pub quick: bool,
    pub progress: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Boot image and kernel checks are done; build properties may follow.
    Kernel,
    Done,
}

pub type OnStage<'a> = dyn FnMut(Stage, &Report) + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zip,
    Tar,
    BootImage,
    Lz4,
    Kernel,
}

fn detect(head: &[u8]) -> Option<Kind> {
    if head.starts_with(b"PK\x03\x04") {
        Some(Kind::Zip)
    } else if head.get(257..262) == Some(b"ustar") {
        Some(Kind::Tar)
    } else if head.starts_with(bootimg::MAGIC) {
        Some(Kind::BootImage)
    } else if head.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
        Some(Kind::Lz4)
    } else if head.starts_with(&[0x02, 0x21, 0x4c, 0x18])
        || head.starts_with(&[0x1f, 0x8b])
        || head.get(0x38..0x3c) == Some(b"ARMd")
    {
        Some(Kind::Kernel)
    } else {
        None
    }
}

pub fn analyze(path: &Path, opts: &Options, on_stage: &mut OnStage) -> Result<Report> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut head = vec![0u8; 512];
    let n = read_up_to(&mut file, &mut head)?;
    head.truncate(n);
    file.seek(SeekFrom::Start(0))?;

    let file_name = path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut report = Report {
        file: file_name.clone(),
        ..Report::default()
    };

    match detect(&head) {
        Some(Kind::Zip) => {
            report.input = "zip";
            analyze_zip(file, opts, &mut report, on_stage)?;
        }
        Some(Kind::Tar) => {
            report.input = "odin tar";
            report.package = samsung::parse_package_name(&file_name);
            let mut archive = tar::Archive::new(file);
            let mut walker = Walker::new(opts, Some(path));
            for entry in archive.entries_with_seek()? {
                if walker.entry(&mut entry?, &mut report, on_stage, None)? {
                    break;
                }
            }
            walker.finish(&mut report);
        }
        Some(Kind::BootImage) => {
            report.input = "boot image";
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;
            analyze_boot(&data, &mut report);
            on_stage(Stage::Kernel, &report);
        }
        Some(Kind::Lz4) => {
            let mut data = Vec::new();
            lz4_flex::frame::FrameDecoder::new(BufReader::new(file))
                .read_to_end(&mut data)
                .context("lz4 decompression failed")?;
            if data.starts_with(bootimg::MAGIC) {
                report.input = "boot image (lz4)";
                analyze_boot(&data, &mut report);
            } else {
                report.input = "kernel";
                analyze_kernel(&data, None, &mut report);
            }
            on_stage(Stage::Kernel, &report);
        }
        Some(Kind::Kernel) => {
            report.input = "kernel";
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;
            analyze_kernel(&data, None, &mut report);
            on_stage(Stage::Kernel, &report);
        }
        None => bail!(
            "{} is not a Samsung firmware ZIP, Odin tar (.tar.md5), boot image or kernel image",
            path.display()
        ),
    }
    on_stage(Stage::Done, &report);
    Ok(report)
}

/// The decompressed kernel of any supported input, for `--symbols` and `--dump-function`.
pub fn kernel_image(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut head = vec![0u8; 512];
    let n = read_up_to(&mut file, &mut head)?;
    head.truncate(n);
    file.seek(SeekFrom::Start(0))?;

    let mut data = Vec::new();
    match detect(&head) {
        Some(Kind::Zip) => {
            let mut zip = zip::ZipArchive::new(file)?;
            let names: Vec<String> = zip
                .file_names()
                .map(|n| n.map(|s| s.into_owned()))
                .collect::<Result<_, _>>()?;
            let ap = names
                .iter()
                .find(|n| base_name(n).starts_with("AP_"))
                .or_else(|| {
                    names
                        .iter()
                        .find(|n| n.ends_with(".tar.md5") || n.ends_with(".tar"))
                })
                .context("the ZIP contains no Odin package (.tar.md5)")?;
            data = boot_from_tar(tar::Archive::new(BufReader::new(zip.by_name(ap)?)))?;
        }
        Some(Kind::Tar) => data = boot_from_tar(tar::Archive::new(file))?,
        Some(Kind::Lz4) => {
            lz4_flex::frame::FrameDecoder::new(BufReader::new(file)).read_to_end(&mut data)?;
        }
        Some(Kind::BootImage | Kind::Kernel) => {
            file.read_to_end(&mut data)?;
        }
        None => bail!("{} is not a supported input", path.display()),
    }
    let raw = match bootimg::parse_header(&data) {
        Some(h) => kernel_slice(&data, &h).context("boot.img contains no kernel")?,
        None => &data[..],
    };
    Ok(kernel::decompress(raw)?.0)
}

fn boot_from_tar<R: Read>(mut archive: tar::Archive<R>) -> Result<Vec<u8>> {
    for entry in archive.entries()? {
        let entry = entry?;
        let name = entry.path()?.to_string_lossy().into_owned();
        match name.as_str() {
            "boot.img.lz4" => {
                return Ok(read_boot_prefix(lz4_flex::frame::FrameDecoder::new(entry))?);
            }
            "boot.img" => return Ok(read_boot_prefix(entry)?),
            _ => {}
        }
    }
    bail!("no boot.img in this package")
}

fn read_up_to(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

fn analyze_zip(
    file: File,
    opts: &Options,
    report: &mut Report,
    on_stage: &mut OnStage,
) -> Result<()> {
    let total = file.metadata()?.len();
    let counter = Arc::new(AtomicU64::new(0));
    let reader = CountingReader {
        inner: file,
        count: counter.clone(),
    };
    let mut zip = zip::ZipArchive::new(reader).context("cannot read the ZIP directory")?;

    let mut tars = Vec::new();
    for i in 0..zip.len() {
        let name = zip.by_index(i)?.name()?.into_owned();
        if name.ends_with(".tar.md5") || name.ends_with(".tar") {
            tars.push((i, name));
        }
    }
    let Some((index, ap_name)) = tars
        .iter()
        .find(|(_, n)| base_name(n).starts_with("AP_"))
        .or_else(|| tars.first())
        .map(|(i, n)| (*i, n.clone()))
    else {
        bail!("the ZIP contains no Odin package (.tar.md5)");
    };
    report.package = samsung::parse_package_name(&ap_name);
    report.package_file = Some(base_name(&ap_name).to_string());
    report.other_parts = tars
        .iter()
        .filter(|(i, _)| *i != index)
        .map(|(_, n)| base_name(n).to_string())
        .collect();

    let progress = opts.progress.then(|| Progress::start(counter, total));
    let entry = zip.by_index(index)?;
    let mut archive = tar::Archive::new(BufReader::with_capacity(1 << 20, entry));
    let mut walker = Walker::new(opts, None);
    for entry in archive.entries()? {
        if walker.entry(&mut entry?, report, on_stage, progress.as_ref())? {
            break;
        }
    }
    drop(progress);
    walker.finish(report);
    Ok(())
}

fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

struct Walker<'a> {
    opts: &'a Options,
    /// Set when the tar is a file on disk, so members can be read by seeking.
    tar_path: Option<&'a Path>,
    kernel_done: bool,
    stopped_early: bool,
    saw_fota: bool,
}

impl<'a> Walker<'a> {
    fn new(opts: &'a Options, tar_path: Option<&'a Path>) -> Self {
        Walker {
            opts,
            tar_path,
            kernel_done: false,
            stopped_early: false,
            saw_fota: false,
        }
    }

    /// Returns true when the walk can stop.
    fn entry<R: Read>(
        &mut self,
        entry: &mut tar::Entry<R>,
        report: &mut Report,
        on_stage: &mut OnStage,
        progress: Option<&Progress>,
    ) -> Result<bool> {
        let name = entry.path()?.to_string_lossy().into_owned();
        let size = entry.size();
        report.contents.push(Entry {
            name: name.clone(),
            size,
        });
        if let Some(p) = progress {
            p.set_current(&name);
        }

        if !self.kernel_done && (name == "boot.img.lz4" || name == "boot.img") {
            let data = if name.ends_with(".lz4") {
                read_boot_prefix(lz4_flex::frame::FrameDecoder::new(entry))
            } else {
                read_boot_prefix(entry)
            }
            .with_context(|| format!("cannot read {name}"))?;
            analyze_boot(&data, report);
            self.kernel_done = true;
            match progress {
                Some(p) => p.paused(|| on_stage(Stage::Kernel, report)),
                None => on_stage(Stage::Kernel, report),
            }
            if self.opts.quick {
                self.stopped_early = true;
                return Ok(true);
            }
        } else if name == FOTA_ZIP && !self.opts.quick {
            self.saw_fota = true;
            let files = match self.tar_path {
                Some(path) => {
                    let mut f = File::open(path)?;
                    f.seek(SeekFrom::Start(entry.raw_file_position()))?;
                    buildprop::read_members_seekable(Section::new(f, size)?)
                }
                None => buildprop::read_members_streaming(entry),
            }
            .with_context(|| format!("cannot read {FOTA_ZIP}"))?;
            report.build = buildprop::build_info(&files);
            if report.build.is_none() {
                report
                    .notes
                    .push(format!("{FOTA_ZIP} has no build.prop files"));
            }
        }
        Ok(false)
    }

    fn finish(&self, report: &mut Report) {
        report.contents_complete = !self.stopped_early;
        if !self.kernel_done {
            report
                .notes
                .push("no boot.img in this package, so no kernel to check".into());
        }
        if !self.opts.quick && !self.saw_fota {
            report.notes.push(format!(
                "no {FOTA_ZIP} in this package, so the exact patch date and build properties are unavailable"
            ));
        }
    }
}

/// Reads the boot image header and kernel, and nothing after them.
fn read_boot_prefix(mut r: impl Read) -> io::Result<Vec<u8>> {
    let mut data = vec![0u8; 4096];
    r.read_exact(&mut data)?;
    let Some(h) = bootimg::parse_header(&data) else {
        return Ok(data);
    };
    let want = h.kernel_offset + u64::from(h.kernel_size);
    let mut rest = Vec::new();
    r.take(want.saturating_sub(data.len() as u64))
        .read_to_end(&mut rest)?;
    data.extend_from_slice(&rest);
    Ok(data)
}

fn analyze_boot(data: &[u8], report: &mut Report) {
    let Some(h) = bootimg::parse_header(data) else {
        report
            .notes
            .push("boot.img has no Android boot header".into());
        return;
    };
    let kernel = kernel_slice(data, &h);
    let patch_month = h.os_patch_level.clone();
    report.boot = Some(h);
    match kernel {
        Some(k) if !k.is_empty() => analyze_kernel(k, patch_month.as_deref(), report),
        _ => report.notes.push("boot.img contains no kernel".into()),
    }
}

fn kernel_slice<'a>(data: &'a [u8], h: &BootHeader) -> Option<&'a [u8]> {
    let start = usize::try_from(h.kernel_offset).ok()?;
    data.get(start..start + h.kernel_size as usize)
}

fn analyze_kernel(raw: &[u8], patch_month: Option<&str>, report: &mut Report) {
    let (image, compression) = match kernel::decompress(raw) {
        Ok(v) => v,
        Err(e) => {
            report
                .notes
                .push(format!("kernel decompression failed: {e:#}"));
            return;
        }
    };
    let info = kernel::parse_banner(&image);
    let symbols = Kallsyms::parse(&image);
    let config = kernel::ikconfig(&image);

    report.checks = checks::run_all(&Context {
        image: &image,
        kernel: info.as_ref(),
        symbols: symbols.as_ref(),
        config: config.as_ref(),
        patch_month,
    });
    report.kernel = Some(KernelReport {
        hardening: config.as_ref().map(kernel::hardening).unwrap_or_default(),
        info,
        compression,
        symbols: symbols.as_ref().map(Kallsyms::len),
        config_embedded: config.is_some(),
    });
}

struct CountingReader<R> {
    inner: R,
    count: Arc<AtomicU64>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

impl<R: Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// A window `[start, start + len)` of a file, starting at its current position.
struct Section {
    file: File,
    start: u64,
    len: u64,
    pos: u64,
}

impl Section {
    fn new(mut file: File, len: u64) -> io::Result<Self> {
        let start = file.stream_position()?;
        Ok(Section {
            file,
            start,
            len,
            pos: 0,
        })
    }
}

impl Read for Section {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let n = (buf.len() as u64).min(left) as usize;
        let n = self.file.read(&mut buf[..n])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Section {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.pos = target as u64;
        self.file.seek(SeekFrom::Start(self.start + self.pos))?;
        Ok(self.pos)
    }
}

/// Progress line on stderr while a ZIP is decompressed.
struct Progress {
    current: Arc<Mutex<String>>,
    draw: Arc<Mutex<()>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Progress {
    fn start(counter: Arc<AtomicU64>, total: u64) -> Progress {
        let current = Arc::new(Mutex::new(String::new()));
        let draw = Arc::new(Mutex::new(()));
        let stop = Arc::new(AtomicBool::new(false));
        let (c, d, s) = (current.clone(), draw.clone(), stop.clone());
        let started = Instant::now();
        let handle = std::thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(200));
                if started.elapsed() < Duration::from_secs(1) || s.load(Ordering::Relaxed) {
                    continue;
                }
                let _guard = d.lock().unwrap();
                let done = counter.load(Ordering::Relaxed);
                let pct = (done * 100).checked_div(total).unwrap_or(0);
                let name = c.lock().unwrap().clone();
                eprint!(
                    "\r\x1b[2KReading {name}  {:.1} of {:.1} GB ({pct}%)",
                    done as f64 / 1e9,
                    total as f64 / 1e9
                );
            }
        });
        Progress {
            current,
            draw,
            stop,
            handle: Some(handle),
        }
    }

    fn set_current(&self, name: &str) {
        *self.current.lock().unwrap() = name.to_string();
    }

    /// Runs `f` with the progress line cleared, so stdout output is not mixed into it.
    fn paused(&self, f: impl FnOnce()) {
        let _guard = self.draw.lock().unwrap();
        eprint!("\r\x1b[2K");
        f();
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        eprint!("\r\x1b[2K");
    }
}
