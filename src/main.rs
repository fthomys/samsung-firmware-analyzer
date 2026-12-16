mod analyze;
mod arm64;
mod bootimg;
mod buildprop;
mod checks;
mod kallsyms;
mod kernel;
mod report;
mod samsung;

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use clap::Parser;

use analyze::{Options, Stage};
use report::{Report, Style};

/// Reads a Samsung firmware package and reports the Android version, kernel,
/// security patch and whether known kernel exploits still work on it.
#[derive(Parser)]
// The CI sets SFA_VERSION to the tag or the nightly name.
#[command(name = "sfa", version = option_env!("SFA_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")))]
struct Cli {
    /// Firmware ZIP, Odin package (AP_*.tar.md5), boot.img(.lz4) or kernel Image
    #[arg(required_unless_present = "list_checks")]
    file: Option<std::path::PathBuf>,

    /// Stop after the kernel checks; skips the build properties behind super.img
    #[arg(long)]
    quick: bool,

    /// Print the report as JSON
    #[arg(long)]
    json: bool,

    /// Also show the kernel banner, boot header details and every package entry
    #[arg(short, long)]
    verbose: bool,

    /// Plain output without colors (NO_COLOR works too)
    #[arg(long)]
    no_color: bool,

    /// List the exploit checks and exit
    #[arg(long)]
    list_checks: bool,

    /// List kernel symbols whose name contains TEXT
    #[arg(long, value_name = "TEXT", help_heading = "Writing checks")]
    symbols: Option<String>,

    /// Save the machine code of a kernel function to FUNCTION.bin
    #[arg(long, value_name = "FUNCTION", help_heading = "Writing checks")]
    dump_function: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sfa: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    if cli.list_checks {
        let rows: Vec<_> = checks::all()
            .iter()
            .map(|c| {
                let title = format!("{} ({})", c.name(), c.cves().join(", "));
                (c.id(), title, c.summary())
            })
            .collect();
        let id_w = rows.iter().map(|r| r.0.len()).max().unwrap_or(0) + 3;
        let title_w = rows.iter().map(|r| r.1.len()).max().unwrap_or(0) + 3;
        for (id, title, summary) in rows {
            println!("{id:<id_w$}{title:<title_w$}{summary}");
        }
        return Ok(());
    }
    let path = cli.file.as_deref().expect("clap requires FILE here");

    if cli.symbols.is_some() || cli.dump_function.is_some() {
        return symbol_tools(cli, path);
    }

    let style = Style {
        color: !cli.no_color
            && std::env::var_os("NO_COLOR").is_none()
            && std::io::stdout().is_terminal(),
        verbose: cli.verbose,
    };
    let opts = Options {
        quick: cli.quick,
        progress: std::io::stderr().is_terminal(),
    };

    let mut printed_kernel = false;
    let mut on_stage = |stage: Stage, r: &Report| {
        if cli.json {
            return;
        }
        let mut out = std::io::stdout().lock();
        if stage == Stage::Kernel || !printed_kernel {
            let _ = write!(out, "{}", report::render_kernel_part(r, &style));
            printed_kernel = true;
        }
        if stage == Stage::Done {
            let _ = write!(out, "{}", report::render_rest(r, &style));
        }
        let _ = out.flush();
    };
    let report = analyze::analyze(path, &opts, &mut on_stage)?;

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

fn symbol_tools(cli: &Cli, path: &Path) -> Result<()> {
    let image = analyze::kernel_image(path)?;
    let Some(syms) = kallsyms::Kallsyms::parse(&image) else {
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
    Ok(())
}
