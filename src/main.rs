mod fuzzer;

use base64::{Engine, engine::general_purpose::STANDARD};

use fuzzer::types as f_types;

use serde::{Deserialize, Serialize};

fn main() {
    let mut f = fuzzer::Fuzzer::new(
        vec![
            String::from("https://google.com/hello/world?q1=hello&q2=there#salam"),
            String::from("/hello/there"),
        ],
        print_finding,
    )
    .unwrap();
    f.run(100_000).unwrap();
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
struct CompiledFinding {
    pub seed: f_types::Seed,
    pub finding: f_types::Finding,
}

fn print_finding(finding: &f_types::Finding, seed: &f_types::Seed) {
    let mut seed = seed.clone();
    // json breaks the characterization of some bytes
    seed.input = STANDARD.encode(&seed.input);
    let compiled_finding = CompiledFinding {
        seed,
        finding: finding.clone(),
    };
    println!("{:}", serde_json::to_string(&compiled_finding).unwrap());
}
