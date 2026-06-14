mod mutator;
pub mod parsers;
mod scheduler;
pub mod types;

use types::*;

use crate::fuzzer::parsers::run_parsers;

pub struct Fuzzer<F>
where
    F: FnMut(&Finding, &Seed),
{
    corpus: Vec<Seed>,
    mutator: mutator::Mutator,
    scheduler: scheduler::PowerScheduler,
    on_finding: F,
}

impl<F> Fuzzer<F>
where
    F: FnMut(&Finding, &Seed),
{
    pub fn new(initial_inputs: Vec<String>, on_finding: F) -> Result<Self, FuzzerError> {
        if initial_inputs.is_empty() {
            return Err(FuzzerError::EmptyInitialSeeds);
        }
        let initial_seeds: Vec<_> = initial_inputs
            .into_iter()
            .map(|input| Seed {
                input,
                score: 1,
                times_chosen: 0,
            })
            .collect();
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
                .get(seed_id)
                .ok_or(FuzzerError::SeedNotFound(seed_id))?;

            let mut mutated_input = seed.input.clone();
            let _ = self.mutator.mutate(&mut mutated_input);
            let finding = run_parsers(&mutated_input);

            let new_seed = Seed {
                input: mutated_input,
                score: 1,
                times_chosen: 1,
            };

            (self.on_finding)(&finding, &new_seed);

            self.corpus.push(new_seed);
            let new_seed_id = self.corpus.len() - 1;
            self.scheduler.add_seed(new_seed_id);
            self.scheduler
                .record_finding(new_seed_id, &finding)
                .map_err(|_| FuzzerError::SeedNotFound(new_seed_id))?;
        }
        Ok(())
    }
}
