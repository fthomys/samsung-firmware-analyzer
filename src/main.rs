mod arm64;
mod bootimg;
mod checks;
mod kallsyms;
mod kernel;

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use clap::Parser;

/// Shows the kernel inside a boot image and whether known exploits still work on it.
#[derive(Parser)]
#[command(name = "sfa", version)]
struct Cli {
    /// boot.img or kernel Image
    #[arg(required_unless_present = "list_checks")]
    file: Option<PathBuf>,

    /// List the exploit checks and exit
    #[arg(long)]
    list_checks: bool,

    /// List kernel symbols whose name contains TEXT
    #[arg(long, value_name = "TEXT")]
    symbols: Option<String>,

    /// Save the machine code of a kernel function to FUNCTION.bin
    #[arg(long, value_name = "FUNCTION")]
    dump_function: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.list_checks {
        for c in checks::all() {
            let title = format!("{} ({})", c.name(), c.cves().join(", "));
            println!("{:<12}{title:<30}{}", c.id(), c.summary());
        }
        return Ok(());
    }
    let path = cli.file.as_deref().expect("clap requires FILE here");
    let data = std::fs::read(path).with_context(|| format!("cannot open {}", path.display()))?;
    let header = bootimg::parse_header(&data);
    let raw = match &header {
        Some(h) => {
            let start = h.kernel_offset as usize;
            data.get(start..start + h.kernel_size as usize)
                .context("boot image is shorter than its kernel")?
        }
        None => &data[..],
    };
    let (image, compression) = kernel::decompress(raw)?;
    let syms = kallsyms::Kallsyms::parse(&image);

    if cli.symbols.is_some() || cli.dump_function.is_some() {
        let Some(syms) = &syms else {
            bail!("no kernel symbol table (kallsyms) found");
        };
        if let Some(text) = &cli.symbols {
            for s in syms
                .symbols()
                .iter()
                .filter(|s| s.name.contains(text.as_str()))
            {
                println!("{:#018x} {} {}", s.addr, s.kind, s.name);
            }
        }
        if let Some(name) = &cli.dump_function {
            let (start, end) = syms
                .function(name)
                .with_context(|| format!("{name} not found"))?;
            let off = syms
                .file_offset(start)
                .context("address below the kernel base")?;
            let code = image
                .get(off..off + (end - start) as usize)
                .context("function lies outside the kernel image")?;
            let out = format!("{name}.bin");
            std::fs::write(&out, code).with_context(|| format!("cannot write {out}"))?;
            println!(
                "{name}: {start:#x}, {} bytes, image offset {off:#x}, saved to {out}",
                code.len()
            );
        }
        return Ok(());
    }

    if let Some(h) = &header {
        println!("Boot header      v{}, page size {}", h.header_version, h.page_size);
        if let Some(v) = &h.os_version {
            println!("Android          {v}");
        }
        if let Some(p) = &h.os_patch_level {
            println!("Patch level      {p}");
        }
    }
    let info = kernel::parse_banner(&image);
    match &info {
        Some(k) => {
            println!("Kernel           {}", k.release);
            if let Some(b) = &k.gki_branch {
                println!("GKI branch       {b}");
            }
            if let Some(c) = &k.compiler {
                println!("Compiler         {c}");
            }
            if let Some(d) = &k.build_date {
                println!("Built            {d}");
            }
        }
        None => println!("Kernel           no Linux version string found"),
    }
    println!("Compression      {compression}");
    let config = kernel::ikconfig(&image);
    if let Some(cfg) = &config {
        println!("Hardening        {}", kernel::hardening(cfg).join(", "));
    }
    match &syms {
        Some(s) => println!("Symbols          {}", s.len()),
        None => println!("Symbols          kallsyms not found"),
    }

    let findings = checks::run_all(&checks::Context {
        image: &image,
        kernel: info.as_ref(),
        symbols: syms.as_ref(),
        config: config.as_ref(),
        patch_month: header.as_ref().and_then(|h| h.os_patch_level.as_deref()),
    });
    for f in &findings {
        println!("\n{} ({}): {:?}", f.name, f.cves.join(", "), f.verdict);
        for e in &f.evidence {
            println!("  {e}");
        }
        for n in &f.notes {
            println!("  Note: {n}");
        }
    }
    Ok(())
}
