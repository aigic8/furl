mod mutator;
pub mod types;

use types::*;

pub struct Fuzzer {
    corpus: Vec<Seed>,
}
