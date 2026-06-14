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

        let mut fuzzer = Fuzzer {
            corpus: initial_seeds,
            mutator: mutator::Mutator::new(),
            scheduler: power_scheduler,
            on_finding,
            next_seed_id,
        };
        fuzzer.compact_corpus_if_needed();
        Ok(fuzzer)
    }

    pub fn run(&mut self, max_steps: Option<u64>) -> Result<(), FuzzerError> {
        let mut step = 0;
        loop {
            step += 1;
            if let Some(max_steps) = max_steps {
                if step >= max_steps {
                    break;
                }
            }

            let seed_id = self
                .scheduler
                .schedule()
                .ok_or(FuzzerError::NoSeedToSchedule)?;

            eprintln!("GETTING NEW SEED");
            let seed = self
                .corpus
                .get(&seed_id)
                .ok_or(FuzzerError::SeedNotFound(seed_id))?;

            let mut mutated_input = seed.input.clone();
            let _ = self.mutator.mutate(&mut mutated_input);
            let finding = run_parsers(&mutated_input);

            eprintln!("ADDING NEW FINDING");
            self.scheduler.add_seed(self.next_seed_id);
            let species = self
                .scheduler
                .record_finding(seed_id, &finding)
                .map_err(|err| {
                    eprintln!("{:?}: {:?}", err, &finding);
                    FuzzerError::SeedNotFound(seed_id)
                })?;

            let new_seed = Seed {
                input: mutated_input,
                results: Some(SeedResults { finding, species }),
            };
            (self.on_finding)(&new_seed);
            self.corpus.insert(self.next_seed_id, new_seed);
            self.next_seed_id += 1;
            self.compact_corpus_if_needed();
        }
        Ok(())
    }

    fn compact_corpus_if_needed(&mut self) {
        let Some(retained) = self.scheduler.compact_if_needed() else {
            return;
        };

        self.corpus.retain(|seed_id, _| retained.contains(seed_id));
        self.corpus.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_compaction_matches_scheduler_membership() {
        let mut fuzzer = Fuzzer::new(vec!["initial".to_owned()], |_| {}).unwrap();
        fuzzer.scheduler = scheduler::PowerScheduler::new(scheduler::SchedulerConfig {
            max_number_of_seeds: 3,
            number_of_retained_seeds: 1,
            ..scheduler::SchedulerConfig::default()
        });

        for seed_id in 0..3 {
            fuzzer.scheduler.add_seed(seed_id);
            fuzzer.corpus.insert(
                seed_id,
                Seed {
                    input: seed_id.to_string(),
                    results: None,
                },
            );
        }

        fuzzer.compact_corpus_if_needed();

        assert_eq!(fuzzer.corpus.keys().copied().collect::<Vec<_>>(), vec![2]);
        assert_eq!(fuzzer.scheduler.energies(), vec![(2, 0.0)]);
    }
}
