mod mutator;
pub mod parsers;
mod scheduler;
pub mod types;

use std::collections::HashMap;

use types::*;

use crate::fuzzer::parsers::run_parsers;

pub struct Fuzzer<F>
where
    F: FnMut(&Seed),
{
    corpus: HashMap<usize, Seed>,
    next_seed_id: usize,
    mutator: mutator::Mutator,
    scheduler: scheduler::PowerScheduler,
    on_finding: F,
}

impl<F> Fuzzer<F>
where
    F: FnMut(&Seed),
{
    pub fn new(initial_inputs: Vec<String>, on_finding: F) -> Result<Self, FuzzerError> {
        if initial_inputs.is_empty() {
            return Err(FuzzerError::EmptyInitialSeeds);
        }

        let mut next_seed_id = 0;
        let mut initial_seeds: HashMap<usize, Seed> = HashMap::new();
        for input in initial_inputs.into_iter() {
            initial_seeds.insert(
                next_seed_id,
                Seed {
                    input,
                    results: None,
                },
            );
            next_seed_id += 1;
        }
        let mut power_scheduler =
            scheduler::PowerScheduler::new(scheduler::SchedulerConfig::default());
        for i in 0..initial_seeds.len() {
            power_scheduler.add_seed(i);
        }

        Ok(Fuzzer {
            corpus: initial_seeds,
            mutator: mutator::Mutator::new(),
            scheduler: power_scheduler,
            on_finding,
            next_seed_id,
        })
    }

    pub fn run(&mut self, steps: u64) -> Result<(), FuzzerError> {
        for _ in 0..steps {
            let seed_id = self
                .scheduler
                .schedule()
                .ok_or(FuzzerError::NoSeedToSchedule)?;

            let seed = self
                .corpus
                .get(&seed_id)
                .ok_or(FuzzerError::SeedNotFound(seed_id))?;

            let mut mutated_input = seed.input.clone();
            let _ = self.mutator.mutate(&mut mutated_input);
            let finding = run_parsers(&mutated_input);

            self.scheduler.add_seed(self.next_seed_id);
            let species = self
                .scheduler
                .record_finding(seed_id, &finding)
                .map_err(|_| FuzzerError::SeedNotFound(seed_id))?;

            let new_seed = Seed {
                input: mutated_input,
                results: Some(SeedResults { finding, species }),
            };
            (self.on_finding)(&new_seed);
            self.corpus.insert(self.next_seed_id, new_seed);
            self.next_seed_id += 1;
        }
        Ok(())
    }
}
