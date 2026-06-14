mod mutator;
pub mod parsers;
pub mod scheduler;
pub mod types;

use std::collections::HashMap;

use types::*;

use crate::fuzzer::parsers::{Parser, types::ParserKind};

#[derive(Debug, Clone, Copy)]
pub struct FuzzerConfig {
    pub max_input_bytes: usize,
}

impl Default for FuzzerConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: 8 * 1024,
        }
    }
}

pub struct Fuzzer<F>
where
    F: FnMut(&Seed),
{
    corpus: HashMap<usize, Seed>,
    next_seed_id: usize,
    parsers: parsers::Parser,
    mutator: mutator::Mutator,
    scheduler: scheduler::PowerScheduler,
    on_finding: F,
    max_input_bytes: usize,
}

impl<F> Fuzzer<F>
where
    F: FnMut(&Seed),
{
    pub fn new(
        initial_inputs: Vec<String>,
        parsers: (ParserKind, ParserKind),
        config: FuzzerConfig,
        on_finding: F,
    ) -> Result<Self, FuzzerError> {
        if initial_inputs.is_empty() {
            tracing::warn!("refusing to initialize fuzzer without seeds");
            return Err(FuzzerError::EmptyInitialSeeds);
        }
        if config.max_input_bytes == 0 {
            return Err(FuzzerError::InvalidMaxInputBytes);
        }
        if let Some(input) = initial_inputs
            .iter()
            .find(|input| input.len() > config.max_input_bytes)
        {
            return Err(FuzzerError::InitialSeedTooLarge {
                size: input.len(),
                max: config.max_input_bytes,
            });
        }

        tracing::info!(initial_seeds = initial_inputs.len(), "initializing fuzzer");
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
            mutator: mutator::Mutator::new(config.max_input_bytes),
            scheduler: power_scheduler,
            parsers: Parser::new(parsers),
            on_finding,
            next_seed_id,
            max_input_bytes: config.max_input_bytes,
        };
        fuzzer.compact_corpus_if_needed();
        Ok(fuzzer)
    }

    pub fn run(&mut self, max_steps: Option<u64>) -> Result<(), FuzzerError> {
        tracing::info!(
            ?max_steps,
            corpus_size = self.corpus.len(),
            "starting fuzzing run"
        );
        let mut step = 0;
        loop {
            step += 1;
            if let Some(max_steps) = max_steps {
                if step >= max_steps {
                    tracing::info!(steps = step - 1, "fuzzing run reached step limit");
                    break;
                }
            }

            let seed_id = self.scheduler.schedule().ok_or_else(|| {
                tracing::error!(
                    corpus_size = self.corpus.len(),
                    "scheduler returned no seed"
                );
                FuzzerError::NoSeedToSchedule
            })?;

            let seed = self.corpus.get(&seed_id).ok_or_else(|| {
                tracing::error!(seed_id, "scheduled seed is missing from corpus");
                FuzzerError::SeedNotFound(seed_id)
            })?;

            let mut mutated_input = seed.input.clone();
            let _ = self.mutator.mutate(&mut mutated_input);
            if mutated_input.len() > self.max_input_bytes {
                tracing::warn!(
                    input_bytes = mutated_input.len(),
                    max_input_bytes = self.max_input_bytes,
                    "discarding oversized mutated input"
                );
                continue;
            }
            let finding = self.parsers.fuzz_parsers(&mutated_input);

            self.scheduler.add_seed(self.next_seed_id);
            let species = self
                .scheduler
                .record_finding(seed_id, &finding)
                .map_err(|error| {
                    tracing::warn!(seed_id, %error, "could not record parser finding");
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
        let mut fuzzer = Fuzzer::new(
            vec!["initial".to_owned()],
            (ParserKind::Rust, ParserKind::Go),
            FuzzerConfig::default(),
            |_| {},
        )
        .unwrap();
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

    #[test]
    fn rejects_initial_seed_over_byte_limit() {
        let result = Fuzzer::new(
            vec!["12345".to_owned()],
            (ParserKind::Rust, ParserKind::Go),
            FuzzerConfig { max_input_bytes: 4 },
            |_| {},
        );

        assert!(matches!(
            result,
            Err(FuzzerError::InitialSeedTooLarge { size: 5, max: 4 })
        ));
    }

    #[test]
    fn rejects_zero_byte_limit() {
        let result = Fuzzer::new(
            vec!["initial".to_owned()],
            (ParserKind::Rust, ParserKind::Go),
            FuzzerConfig { max_input_bytes: 0 },
            |_| {},
        );

        assert!(matches!(result, Err(FuzzerError::InvalidMaxInputBytes)));
    }
}
