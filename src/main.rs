mod bootimg;
mod kallsyms;
mod kernel;

use std::path::PathBuf;

use anyhow::{Context as _, Result, bail};
use clap::Parser;

/// Shows the kernel inside a boot image: version, hardening and symbols.
#[derive(Parser)]
#[command(name = "sfa", version)]
struct Cli {
    /// boot.img or kernel Image
    file: PathBuf,

    /// List kernel symbols whose name contains TEXT
    #[arg(long, value_name = "TEXT")]
    symbols: Option<String>,

    /// Save the machine code of a kernel function to FUNCTION.bin
    #[arg(long, value_name = "FUNCTION")]
    dump_function: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let data = std::fs::read(&cli.file)
        .with_context(|| format!("cannot open {}", cli.file.display()))?;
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
    match kernel::parse_banner(&image) {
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
    if let Some(cfg) = kernel::ikconfig(&image) {
        println!("Hardening        {}", kernel::hardening(&cfg).join(", "));
    }
    match &syms {
        Some(s) => println!("Symbols          {}", s.len()),
        None => println!("Symbols          kallsyms not found"),
    }
    Ok(())
}
