mod fuzzer;

use std::{
    fs::{self, File},
    io::{self, Write},
    num::NonZeroUsize,
    path::PathBuf,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;

use fuzzer::types as f_types;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::Level;

use crate::fuzzer::parsers::types::ParserKind;

#[derive(Parser)]
struct Args {
    /// Number of independent fuzzer threads to run.
    #[arg(short, long)]
    threads: NonZeroUsize,

    /// Directory in which finding files are written.
    #[arg(short, long)]
    output: PathBuf,

    /// parser 1 for fuzzing
    #[arg(short, long, value_enum)]
    right: ParserKind,

    /// parser 2 for fuzzing
    #[arg(short, long, value_enum)]
    left: ParserKind,

    /// Maximum UTF-8 byte length of a generated input.
    #[arg(long, default_value = "8192")]
    max_input_bytes: NonZeroUsize,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    fs::create_dir_all(&args.output)?;

    let tag = chrono::Local::now()
        .format("%y-%m-%d--%H-%M-%S")
        .to_string();

    rayon::ThreadPoolBuilder::new()
        .num_threads(args.threads.get())
        .build()?
        .install(|| {
            (0..args.threads.get())
                .into_par_iter()
                .try_for_each(|thread_number| {
                    run_fuzzer(
                        thread_number,
                        &args.output,
                        (args.right.to_owned(), args.left.to_owned()),
                        &tag,
                        args.max_input_bytes.get(),
                    )
                })
        })?;

    Ok(())
}

fn run_fuzzer(
    thread_number: usize,
    output: &std::path::Path,
    parsers: (ParserKind, ParserKind),
    tag: &str,
    max_input_bytes: usize,
) -> io::Result<()> {
    let _span = tracing::span!(Level::INFO, "fuzzer_thread", thread_number).entered();
    let mut output_file = File::create(output.join(format!(
        "{}-{}__{}__{thread_number}",
        &parsers.0, &parsers.1, tag,
    )))?;
    let mut fuzzer = fuzzer::Fuzzer::new(
        vec![
            // Complete hierarchical URL
            "https://user:p%40ss@example.com:8443/a/b;c?x=1&x=2#frag",
            // Basic authority variations
            "http://example.com",
            "http://example.com/",
            "https://example.com:443/path",
            "https://example.com./path",
            "http:evil.example",
            // IP address interpretations
            "http://127.0.0.1:80/a",
            "http://[::1]:8080/a",
            "http://0177.0.0.1/a",
            "http://0x7f000001/a",
            "http://127%2e0%2e0%2e1/",
            "http://127.\n1/",
            "custom://exa%mple/a",
            // Unicode and IDNA
            "https://bücher.example/café?q=✓#résumé",
            "https://xn--bcher-kva.example/%C3%A9",
            // Path normalization
            "https://example.com/a/./b/../c",
            "https://example.com//a///b",
            "https://example.com/%2e%2e/%2f/%00",
            // Other schemes
            "file:///etc/passwd",
            "file://localhost/C:/Windows/System32",
            "mailto:user@example.com?subject=test",
            "custom:opaque-data?query#fragment",
            // Deliberately questionable inputs
            "https:\\\\example.com\\a\\b",
            "http:///missing-host",
            "http://user@@example.com/",
            "http://example.com:65536/",
            "http://example.com/%",
            "http:\\evil.example\\admin",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        parsers,
        fuzzer::FuzzerConfig { max_input_bytes },
        move |seed| write_finding(&mut output_file, seed),
    )
    .expect("fuzzer configuration and initial seeds must be valid");

    fuzzer
        .run(None)
        .map_err(|error| io::Error::other(error.to_string()))
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
struct CompiledFinding {
    pub seed: f_types::Seed,
}

fn write_finding(output: &mut File, seed: &f_types::Seed) {
    // we are mostly interested in findings with segment differences. If we write all of the results
    // into files, the file size would grow really fast which is unsustainable in long runs.
    if let Some(results) = &seed.results {
        let has_segment_difference = results.species.iter().any(|species| {
            matches!(
                species,
                fuzzer::scheduler::DifferentialSpecies::Segments { .. }
            )
        });
        if !has_segment_difference {
            return;
        }
    } else {
        return;
    }

    let mut seed = seed.clone();
    // json breaks the characterization of some bytes
    seed.input = STANDARD.encode(&seed.input);
    let compiled_finding = CompiledFinding { seed };
    writeln!(
        output,
        "{}",
        serde_json::to_string(&compiled_finding).expect("finding must serialize")
    )
    .expect("finding file must remain writable");
}
