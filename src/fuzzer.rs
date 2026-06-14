mod mutator;
pub mod parsers;
pub mod types;

use types::*;

use crate::fuzzer::parsers::run_parsers;

pub struct Fuzzer<F>
where
    F: FnMut(Finding, &Seed),
{
    corpus: Vec<Seed>,
    mutator: mutator::Mutator,
    on_finding: F,
}

impl<F> Fuzzer<F>
where
    F: FnMut(Finding, &Seed),
{
    pub fn new(initial_inputs: Vec<String>, on_finding: F) -> Self {
        let initial_seeds = initial_inputs
            .into_iter()
            .map(|input| Seed {
                input,
                score: 1,
                times_chosen: 0,
            })
            .collect();
        Fuzzer {
            corpus: initial_seeds,
            mutator: mutator::Mutator::new(),
            on_finding,
        }
    }

    pub fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            let corpus_len = self.corpus.len();
            let seed = &mut self.corpus[rand::random_range(0..corpus_len)];
            seed.times_chosen += 1;
            let mut mutated_input = seed.input.clone();
            let _ = self.mutator.mutate(&mut mutated_input);
            let parser_results = run_parsers(&mutated_input);

            let new_seed = Seed {
                input: mutated_input,
                score: 1,
                times_chosen: 1,
            };
            (self.on_finding)(parser_results, &new_seed);

            self.corpus.push(new_seed);
        }
    }
}
