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

#[derive(Parser)]
struct Args {
    /// Number of independent fuzzer threads to run.
    #[arg(long)]
    threads: NonZeroUsize,

    /// Directory in which finding files are written.
    #[arg(long)]
    output: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    fs::create_dir_all(&args.output)?;

    rayon::ThreadPoolBuilder::new()
        .num_threads(args.threads.get())
        .build()?
        .install(|| {
            (0..args.threads.get())
                .into_par_iter()
                .try_for_each(|thread_number| run_fuzzer(thread_number, &args.output))
        })?;

    Ok(())
}

fn run_fuzzer(thread_number: usize, output: &std::path::Path) -> io::Result<()> {
    let mut output_file = File::create(output.join(format!("fuzzer_{thread_number}")))?;
    let mut fuzzer = fuzzer::Fuzzer::new(
        vec![
            String::from("https://google.com/hello/world?q1=hello&q2=there#salam"),
            String::from("/hello/there"),
        ],
        move |seed| write_finding(&mut output_file, seed),
    )
    .expect("initial fuzzer seeds must not be empty");

    fuzzer
        .run(None)
        .map_err(|error| io::Error::other(error.to_string()))
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
struct CompiledFinding {
    pub seed: f_types::Seed,
}

fn write_finding(output: &mut File, seed: &f_types::Seed) {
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
