//! Entropy-based power scheduling for differential URL fuzzing.
//!
//! A mutation may belong to multiple species. A species is either the complete
//! set of URL segments that disagree, a validity disagreement, or a crash
//! disagreement between a pair of parsers. The scheduler tracks the incidence
//! of those species in each seed's mutation neighborhood and gives more energy
//! to seeds with greater local Shannon entropy.
//!

use std::collections::{BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::fuzzer::{
    parsers::types::{ParserError, ParserKind, ParserResult, ParserURL},
    types::Finding,
};

pub type SeedId = usize;
type SpeciesId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum UrlSegment {
    Scheme,
    Username,
    Password,
    Host,
    Port,
    Path,
    Query,
    Fragment,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DifferentialSpecies {
    Segments {
        left_parser: ParserKind,
        right_parser: ParserKind,
        segments: BTreeSet<UrlSegment>,
    },
    Validity {
        left_parser: ParserKind,
        right_parser: ParserKind,
        valid_parser: ParserKind,
    },
    Crash {
        left_parser: ParserKind,
        right_parser: ParserKind,
        crashed_parser: ParserKind,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedulerConfig {
    /// Keep at least this many of the globally least frequent species.
    pub number_of_rarest_species: usize,
    /// Also keep every species whose global incidence is at most this value.
    pub species_frequency_threshold: u64,
    /// Temporarily suppress a seed fuzzed this many times more than average.
    pub max_mutation_factor: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            number_of_rarest_species: 100,
            species_frequency_threshold: 0xff,
            max_mutation_factor: 20,
        }
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerError {
    #[error("unknown scheduler seed {0}")]
    UnknownSeed(SeedId),
    #[error("finding has fewer than two parser results or contains an application error")]
    InconclusiveFinding,
}

#[derive(Debug)]
struct SeedStatistics {
    executions: u64,
    local_incidence: HashMap<SpeciesId, u64>,
    sum_incidence: f64,
    incidence_log_sum: f64,
}

impl SeedStatistics {
    fn new(number_of_rare_species: usize) -> Self {
        Self {
            executions: 0,
            local_incidence: HashMap::new(),
            // One prior incidence per rare species and one background prior.
            sum_incidence: number_of_rare_species as f64 + 1.0,
            incidence_log_sum: 0.0,
        }
    }

    fn entropy(&self) -> f64 {
        if self.sum_incidence <= 1.0 {
            return 0.0;
        }

        (self.sum_incidence.ln() - self.incidence_log_sum / self.sum_incidence).max(0.0)
    }
}

#[derive(Debug)]
struct GlobalSpecies {
    incidence: u64,
}

/// Stateful implementation of the Entropic power schedule.
///
/// Register corpus entries with [`PowerScheduler::add_seed`]. After mutating a
/// seed, pass the parent seed ID and parser results to
/// [`PowerScheduler::record_finding`]. [`PowerScheduler::schedule`] then samples
/// a parent according to the current entropy-derived distribution.
#[derive(Debug)]
pub struct PowerScheduler {
    config: SchedulerConfig,
    seeds: HashMap<SeedId, SeedStatistics>,
    seed_order: Vec<SeedId>,
    species_ids: HashMap<DifferentialSpecies, SpeciesId>,
    species: Vec<GlobalSpecies>,
    threshold_rare_count: usize,
    abundant_species: BTreeSet<(u64, SpeciesId)>,
    rare_above_threshold_species: HashSet<SpeciesId>,
    pub total_executions: u64,
    active_executions: u64,
}

impl Default for PowerScheduler {
    fn default() -> Self {
        Self::new(SchedulerConfig::default())
    }
}

impl PowerScheduler {
    pub fn new(config: SchedulerConfig) -> Self {
        assert!(
            config.max_mutation_factor > 0,
            "max_mutation_factor must be greater than zero"
        );

        Self {
            config,
            seeds: HashMap::new(),
            seed_order: Vec::new(),
            species_ids: HashMap::new(),
            species: Vec::new(),
            threshold_rare_count: 0,
            abundant_species: BTreeSet::new(),
            rare_above_threshold_species: HashSet::new(),
            total_executions: 0,
            active_executions: 0,
        }
    }

    pub fn add_seed(&mut self, seed_id: SeedId) -> bool {
        if self.seeds.contains_key(&seed_id) {
            return false;
        }

        let number_of_rare_species =
            self.threshold_rare_count + self.rare_above_threshold_species.len();
        self.seeds
            .insert(seed_id, SeedStatistics::new(number_of_rare_species));
        self.seed_order.push(seed_id);
        true
    }

    pub fn remove_seed(&mut self, seed_id: SeedId) -> bool {
        let Some(seed) = self.seeds.remove(&seed_id) else {
            return false;
        };

        self.active_executions = self.active_executions.saturating_sub(seed.executions);
        self.seed_order.retain(|candidate| *candidate != seed_id);
        true
    }

    pub fn local_incidence(&self, seed_id: SeedId, species: &DifferentialSpecies) -> Option<u64> {
        let seed = self.seeds.get(&seed_id)?;
        Some(
            self.species_ids
                .get(species)
                .and_then(|species_id| seed.local_incidence.get(species_id))
                .copied()
                .unwrap_or(0),
        )
    }

    /// Records one generated input in the mutation neighborhood of `seed_id`.
    ///
    /// Each species is counted at most once for an input, matching species
    /// incidence rather than the number of equivalent observations in a run.
    pub fn record_finding(
        &mut self,
        seed_id: SeedId,
        finding: &Finding,
    ) -> Result<Vec<DifferentialSpecies>, SchedulerError> {
        if !self.seeds.contains_key(&seed_id) {
            return Err(SchedulerError::UnknownSeed(seed_id));
        }
        if finding.len() < 2
            || finding
                .values()
                .any(|result| matches!(result, Err(ParserError::AppError(_))))
        {
            return Err(SchedulerError::InconclusiveFinding);
        }

        let species = species_for_finding(finding);
        self.record_species(seed_id, species.clone())?;
        Ok(species)
    }

    /// Records one generated input with an already computed set of species.
    fn record_species<I>(&mut self, seed_id: SeedId, species: I) -> Result<(), SchedulerError>
    where
        I: IntoIterator<Item = DifferentialSpecies>,
    {
        if !self.seeds.contains_key(&seed_id) {
            return Err(SchedulerError::UnknownSeed(seed_id));
        }

        let unique_species: HashSet<_> = species.into_iter().collect();
        let mut observed_species = Vec::with_capacity(unique_species.len());
        for species in unique_species {
            observed_species.push(self.increment_global_incidence(species));
        }
        self.rebalance_rare_abundant_species();

        let observed_species = observed_species
            .into_iter()
            .map(|species_id| (species_id, self.is_rare(species_id)))
            .collect::<Vec<_>>();
        let seed = self
            .seeds
            .get_mut(&seed_id)
            .ok_or(SchedulerError::UnknownSeed(seed_id))?;

        let old_background = seed.executions as f64 + 1.0;
        seed.executions = seed.executions.saturating_add(1);
        let new_background = seed.executions as f64 + 1.0;
        seed.sum_incidence += new_background - old_background;
        seed.incidence_log_sum += incidence_log(new_background) - incidence_log(old_background);

        for (species_id, is_rare) in observed_species {
            let incidence = seed.local_incidence.entry(species_id).or_default();
            let old_smoothed_incidence = *incidence as f64 + 1.0;
            *incidence = incidence.saturating_add(1);
            if is_rare {
                let new_smoothed_incidence = *incidence as f64 + 1.0;
                seed.sum_incidence += new_smoothed_incidence - old_smoothed_incidence;
                seed.incidence_log_sum +=
                    incidence_log(new_smoothed_incidence) - incidence_log(old_smoothed_incidence);
            }
        }

        self.total_executions = self.total_executions.saturating_add(1);
        self.active_executions = self.active_executions.saturating_add(1);

        Ok(())
    }

    /// Returns the unnormalized energy of a seed.
    pub fn energy(&self, seed_id: SeedId) -> Option<f64> {
        self.seeds.get(&seed_id).map(SeedStatistics::entropy)
    }

    /// Returns seed energies in insertion order.
    pub fn energies(&self) -> Vec<(SeedId, f64)> {
        self.seed_order
            .iter()
            .map(|seed_id| (*seed_id, self.seeds[seed_id].entropy()))
            .collect()
    }

    /// Returns the normalized scheduling distribution in seed insertion order.
    pub fn probabilities(&self) -> Vec<(SeedId, f64)> {
        let mut weights = self.scheduling_weights();
        let total: f64 = weights.iter().map(|(_, weight)| *weight).sum();

        if total > 0.0 && total.is_finite() {
            for (_, weight) in &mut weights {
                *weight /= total;
            }
        }

        weights
    }

    /// Samples a seed from the entropy-derived scheduling distribution.
    pub fn schedule(&self) -> Option<SeedId> {
        self.schedule_from_unit_interval(rand::random::<f64>())
    }

    /// Deterministic form of [`PowerScheduler::schedule`] for replay and tests.
    pub fn schedule_from_unit_interval(&self, sample: f64) -> Option<SeedId> {
        let probabilities = self.probabilities();
        if probabilities.is_empty() {
            return None;
        }

        let sample = sample.clamp(0.0, 1.0 - f64::EPSILON);
        let mut cumulative = 0.0;
        for (seed_id, probability) in &probabilities {
            cumulative += probability;
            if sample < cumulative {
                return Some(*seed_id);
            }
        }

        probabilities.last().map(|(seed_id, _)| *seed_id)
    }

    fn scheduling_weights(&self) -> Vec<(SeedId, f64)> {
        if self.seed_order.is_empty() {
            return Vec::new();
        }

        let average_executions = self.active_executions / self.seed_order.len() as u64;
        let mut weights = self
            .seed_order
            .iter()
            .map(|seed_id| {
                let seed = &self.seeds[seed_id];
                let over_fuzzed =
                    seed.executions / self.config.max_mutation_factor > average_executions;
                let weight = if over_fuzzed { 0.0 } else { seed.entropy() };
                (*seed_id, weight)
            })
            .collect::<Vec<_>>();

        if weights.iter().all(|(_, weight)| *weight <= 0.0) {
            for (_, weight) in &mut weights {
                *weight = 1.0;
            }
        }

        weights
    }

    fn increment_global_incidence(&mut self, species: DifferentialSpecies) -> SpeciesId {
        let species_id = if let Some(species_id) = self.species_ids.get(&species) {
            *species_id
        } else {
            let species_id = self.species.len();
            self.species.push(GlobalSpecies { incidence: 0 });
            self.species_ids.insert(species, species_id);
            species_id
        };

        let old_incidence = self.species[species_id].incidence;
        if old_incidence > self.config.species_frequency_threshold {
            self.abundant_species.remove(&(old_incidence, species_id));
        }

        let new_incidence = old_incidence.saturating_add(1);
        self.species[species_id].incidence = new_incidence;

        if old_incidence == 0 {
            if new_incidence <= self.config.species_frequency_threshold {
                self.threshold_rare_count += 1;
                self.add_rare_species(species_id);
            } else {
                self.abundant_species.insert((new_incidence, species_id));
            }
        } else if old_incidence <= self.config.species_frequency_threshold
            && new_incidence > self.config.species_frequency_threshold
        {
            self.threshold_rare_count -= 1;
            self.remove_rare_species(species_id);
            self.abundant_species.insert((new_incidence, species_id));
        } else if old_incidence > self.config.species_frequency_threshold {
            self.abundant_species.insert((new_incidence, species_id));
        }

        species_id
    }

    fn rebalance_rare_abundant_species(&mut self) {
        let wanted_count = self
            .config
            .number_of_rarest_species
            .saturating_sub(self.threshold_rare_count);
        let wanted = self
            .abundant_species
            .iter()
            .take(wanted_count)
            .map(|(_, species_id)| *species_id)
            .collect::<HashSet<_>>();

        let removed = self
            .rare_above_threshold_species
            .difference(&wanted)
            .copied()
            .collect::<Vec<_>>();
        let added = wanted
            .difference(&self.rare_above_threshold_species)
            .copied()
            .collect::<Vec<_>>();

        for species_id in removed {
            self.remove_rare_species(species_id);
        }
        for species_id in added {
            self.add_rare_species(species_id);
        }
        self.rare_above_threshold_species = wanted;
    }

    fn add_rare_species(&mut self, species_id: SpeciesId) {
        for seed in self.seeds.values_mut() {
            let incidence =
                seed.local_incidence.get(&species_id).copied().unwrap_or(0) as f64 + 1.0;
            seed.sum_incidence += incidence;
            seed.incidence_log_sum += incidence_log(incidence);
        }
    }

    fn remove_rare_species(&mut self, species_id: SpeciesId) {
        for seed in self.seeds.values_mut() {
            let incidence =
                seed.local_incidence.get(&species_id).copied().unwrap_or(0) as f64 + 1.0;
            seed.sum_incidence -= incidence;
            seed.incidence_log_sum -= incidence_log(incidence);
        }
    }

    fn is_rare(&self, species_id: SpeciesId) -> bool {
        self.species[species_id].incidence <= self.config.species_frequency_threshold
            || self.rare_above_threshold_species.contains(&species_id)
    }
}

/// Extracts all differential species exhibited by one parser execution.
pub fn species_for_finding(finding: &Finding) -> Vec<DifferentialSpecies> {
    let mut parsers = finding.keys().collect::<Vec<_>>();
    parsers.sort_unstable_by_key(|parser| parser_rank(parser));

    let mut species = Vec::new();
    for left_index in 0..parsers.len() {
        for right_index in left_index + 1..parsers.len() {
            let left_parser = parsers[left_index];
            let right_parser = parsers[right_index];
            compare_parser_results(
                left_parser,
                &finding[left_parser],
                right_parser,
                &finding[right_parser],
                &mut species,
            );
        }
    }
    species
}

fn compare_parser_results(
    left_parser: &ParserKind,
    left_result: &ParserResult,
    right_parser: &ParserKind,
    right_result: &ParserResult,
    species: &mut Vec<DifferentialSpecies>,
) {
    let parser_pair = || (left_parser.clone(), right_parser.clone());

    match (left_result, right_result) {
        (Err(ParserError::Crash), Err(ParserError::Crash)) => {}
        (Err(ParserError::Crash), _) => {
            let (left_parser, right_parser) = parser_pair();
            species.push(DifferentialSpecies::Crash {
                crashed_parser: left_parser.clone(),
                left_parser,
                right_parser,
            });
        }
        (_, Err(ParserError::Crash)) => {
            let (left_parser, right_parser) = parser_pair();
            species.push(DifferentialSpecies::Crash {
                crashed_parser: right_parser.clone(),
                left_parser,
                right_parser,
            });
        }
        (Ok(_), Err(ParserError::ParseError(_))) => {
            let (left_parser, right_parser) = parser_pair();
            species.push(DifferentialSpecies::Validity {
                valid_parser: left_parser.clone(),
                left_parser,
                right_parser,
            });
        }
        (Err(ParserError::ParseError(_)), Ok(_)) => {
            let (left_parser, right_parser) = parser_pair();
            species.push(DifferentialSpecies::Validity {
                valid_parser: right_parser.clone(),
                left_parser,
                right_parser,
            });
        }
        (Ok(left_url), Ok(right_url)) => {
            compare_urls(left_parser, left_url, right_parser, right_url, species);
        }
        _ => {}
    }
}

fn compare_urls(
    left_parser: &ParserKind,
    left_url: &ParserURL,
    right_parser: &ParserKind,
    right_url: &ParserURL,
    species: &mut Vec<DifferentialSpecies>,
) {
    let segments = [
        (UrlSegment::Scheme, &left_url.scheme, &right_url.scheme),
        (
            UrlSegment::Username,
            &left_url.username,
            &right_url.username,
        ),
        (
            UrlSegment::Password,
            &left_url.password,
            &right_url.password,
        ),
        (UrlSegment::Host, &left_url.host, &right_url.host),
        (UrlSegment::Port, &left_url.port, &right_url.port),
        (UrlSegment::Path, &left_url.path, &right_url.path),
        (UrlSegment::Query, &left_url.query, &right_url.query),
        (
            UrlSegment::Fragment,
            &left_url.fragment,
            &right_url.fragment,
        ),
    ];

    let differing_segments = segments
        .into_iter()
        .filter_map(|(segment, left_value, right_value)| {
            (left_value != right_value).then_some(segment)
        })
        .collect::<BTreeSet<_>>();

    if !differing_segments.is_empty() {
        species.push(DifferentialSpecies::Segments {
            left_parser: left_parser.clone(),
            right_parser: right_parser.clone(),
            segments: differing_segments,
        });
    }
}

fn incidence_log(incidence: f64) -> f64 {
    incidence * incidence.ln()
}

fn parser_rank(parser: &ParserKind) -> u8 {
    match parser {
        ParserKind::Go => 0,
        ParserKind::Rust => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(prefix: &str) -> ParserURL {
        ParserURL {
            scheme: format!("{prefix}-scheme"),
            username: format!("{prefix}-username"),
            password: format!("{prefix}-password"),
            host: format!("{prefix}-host"),
            port: format!("{prefix}-port"),
            path: format!("{prefix}-path"),
            query: format!("{prefix}-query"),
            fragment: format!("{prefix}-fragment"),
        }
    }

    fn finding(go: ParserResult, rust: ParserResult) -> Finding {
        HashMap::from([(ParserKind::Rust, rust), (ParserKind::Go, go)])
    }

    fn species<I>(segments: I) -> DifferentialSpecies
    where
        I: IntoIterator<Item = UrlSegment>,
    {
        DifferentialSpecies::Segments {
            left_parser: ParserKind::Go,
            right_parser: ParserKind::Rust,
            segments: segments.into_iter().collect(),
        }
    }

    fn recompute_entropy(scheduler: &PowerScheduler, seed_id: SeedId) -> f64 {
        let seed = &scheduler.seeds[&seed_id];
        let mut sum_incidence = seed.executions as f64 + 1.0;
        let mut incidence_log_sum = incidence_log(sum_incidence);

        for species_id in 0..scheduler.species.len() {
            if scheduler.is_rare(species_id) {
                let incidence =
                    seed.local_incidence.get(&species_id).copied().unwrap_or(0) as f64 + 1.0;
                sum_incidence += incidence;
                incidence_log_sum += incidence_log(incidence);
            }
        }

        (sum_incidence.ln() - incidence_log_sum / sum_incidence).max(0.0)
    }

    #[test]
    fn creates_one_species_for_the_complete_differential_shape() {
        let species = species_for_finding(&finding(Ok(url("go")), Ok(url("rust"))));

        assert_eq!(
            species,
            vec![DifferentialSpecies::Segments {
                left_parser: ParserKind::Go,
                right_parser: ParserKind::Rust,
                segments: BTreeSet::from([
                    UrlSegment::Scheme,
                    UrlSegment::Username,
                    UrlSegment::Password,
                    UrlSegment::Host,
                    UrlSegment::Port,
                    UrlSegment::Path,
                    UrlSegment::Query,
                    UrlSegment::Fragment,
                ]),
            }]
        );
    }

    #[test]
    fn exact_values_do_not_change_the_differential_species() {
        let mut first_go = url("same");
        let mut first_rust = first_go.clone();
        first_go.host = "first-go-host".to_owned();
        first_rust.host = "first-rust-host".to_owned();

        let mut second_go = url("same");
        let mut second_rust = second_go.clone();
        second_go.host = "second-go-host".to_owned();
        second_rust.host = "second-rust-host".to_owned();

        assert_eq!(
            species_for_finding(&finding(Ok(first_go), Ok(first_rust))),
            species_for_finding(&finding(Ok(second_go), Ok(second_rust)))
        );
    }

    #[test]
    fn equal_urls_do_not_create_a_species() {
        let parsed = url("same");
        assert!(species_for_finding(&finding(Ok(parsed.clone()), Ok(parsed))).is_empty());
    }

    #[test]
    fn creates_validity_species_only_for_valid_parse_error_pairs() {
        let species = species_for_finding(&finding(
            Ok(url("go")),
            Err(ParserError::ParseError("invalid".to_owned())),
        ));

        assert_eq!(
            species,
            vec![DifferentialSpecies::Validity {
                left_parser: ParserKind::Go,
                right_parser: ParserKind::Rust,
                valid_parser: ParserKind::Go,
            }]
        );
        assert!(
            species_for_finding(&finding(
                Err(ParserError::ParseError("a".to_owned())),
                Err(ParserError::ParseError("b".to_owned())),
            ))
            .is_empty()
        );
    }

    #[test]
    fn creates_crash_species_when_exactly_one_parser_crashes() {
        let species = species_for_finding(&finding(
            Err(ParserError::Crash),
            Err(ParserError::ParseError("invalid".to_owned())),
        ));

        assert_eq!(
            species,
            vec![DifferentialSpecies::Crash {
                left_parser: ParserKind::Go,
                right_parser: ParserKind::Rust,
                crashed_parser: ParserKind::Go,
            }]
        );
        assert!(
            species_for_finding(&finding(Err(ParserError::Crash), Err(ParserError::Crash)))
                .is_empty()
        );
    }

    #[test]
    fn records_each_species_once_per_execution() {
        let mut scheduler = PowerScheduler::default();
        let differential = species([UrlSegment::Host]);
        scheduler.add_seed(7);

        scheduler
            .record_species(7, [differential.clone(), differential.clone()])
            .unwrap();

        let seed_executions = scheduler.seeds.get(&7).map(|seed| seed.executions);
        assert_eq!(seed_executions, Some(1));
        assert_eq!(scheduler.local_incidence(7, &differential), Some(1));

        let global_indices = scheduler
            .species_ids
            .get(&differential)
            .map(|species_id| scheduler.species[*species_id].incidence)
            .unwrap_or(0);
        assert_eq!(global_indices, 1);
    }

    #[test]
    fn rejects_inconclusive_findings_without_counting_an_execution() {
        let mut scheduler = PowerScheduler::default();
        scheduler.add_seed(1);
        let app_error = finding(
            Ok(url("go")),
            Err(ParserError::AppError("could not start parser".to_owned())),
        );

        assert_eq!(
            scheduler.record_finding(1, &app_error),
            Err(SchedulerError::InconclusiveFinding)
        );
        assert_eq!(
            scheduler.record_finding(1, &HashMap::new()),
            Err(SchedulerError::InconclusiveFinding)
        );

        let seed_executions = scheduler.seeds.get(&1).map(|seed| seed.executions);
        assert_eq!(seed_executions, Some(0));
        assert_eq!(scheduler.total_executions, 0);
    }

    #[test]
    fn high_diversity_seed_receives_more_energy_than_repetitive_seed() {
        let mut scheduler = PowerScheduler::default();
        scheduler.add_seed(1);
        scheduler.add_seed(2);

        let distinct_segments = [
            UrlSegment::Scheme,
            UrlSegment::Username,
            UrlSegment::Password,
            UrlSegment::Host,
            UrlSegment::Port,
            UrlSegment::Path,
            UrlSegment::Query,
            UrlSegment::Fragment,
        ];
        for segment in distinct_segments {
            scheduler.record_species(1, [species([segment])]).unwrap();
            scheduler
                .record_species(2, [species([UrlSegment::Host])])
                .unwrap();
        }

        assert!(scheduler.energy(1).unwrap() > scheduler.energy(2).unwrap());
    }

    #[test]
    fn agreement_only_executions_reduce_energy() {
        let mut scheduler = PowerScheduler::default();
        scheduler.add_seed(1);
        scheduler.add_seed(2);
        scheduler
            .record_species(1, [species([UrlSegment::Host])])
            .unwrap();

        let fresh_energy = scheduler.energy(2).unwrap();
        for _ in 0..10 {
            scheduler.record_species(2, []).unwrap();
        }

        assert!(scheduler.energy(2).unwrap() < fresh_energy);
    }

    #[test]
    fn updates_cached_entropy_when_rare_membership_changes() {
        let mut scheduler = PowerScheduler::new(SchedulerConfig {
            number_of_rarest_species: 1,
            species_frequency_threshold: 1,
            max_mutation_factor: 20,
        });
        let first = species([UrlSegment::Host]);
        let second = species([UrlSegment::Path]);
        scheduler.add_seed(1);

        scheduler.record_species(1, [first.clone()]).unwrap();
        assert!((scheduler.energy(1).unwrap() - recompute_entropy(&scheduler, 1)).abs() < 1e-12);
        scheduler.record_species(1, [first.clone()]).unwrap();
        assert!((scheduler.energy(1).unwrap() - recompute_entropy(&scheduler, 1)).abs() < 1e-12);
        scheduler.record_species(1, [second.clone()]).unwrap();
        assert!((scheduler.energy(1).unwrap() - recompute_entropy(&scheduler, 1)).abs() < 1e-12);

        let first_id = scheduler.species_ids[&first];
        let second_id = scheduler.species_ids[&second];
        let number_of_rare_species =
            scheduler.threshold_rare_count + scheduler.rare_above_threshold_species.len();
        assert_eq!(number_of_rare_species, 1);
        assert!(!scheduler.is_rare(first_id));
        assert!(scheduler.is_rare(second_id));
        assert!(scheduler.energy(1).unwrap().is_finite());
    }

    #[test]
    fn probabilities_are_normalized_and_fall_back_to_uniform() {
        let mut scheduler = PowerScheduler::default();
        scheduler.add_seed(10);
        scheduler.add_seed(20);

        assert_eq!(scheduler.probabilities(), vec![(10, 0.5), (20, 0.5)]);
        scheduler
            .record_species(10, [species([UrlSegment::Host])])
            .unwrap();

        let probabilities = scheduler.probabilities();
        assert!((probabilities.iter().map(|(_, p)| p).sum::<f64>() - 1.0).abs() < 1e-12);
        assert_eq!(scheduler.schedule_from_unit_interval(0.0), Some(10));
        assert!(scheduler.schedule_from_unit_interval(1.0).is_some());
    }

    #[test]
    fn unknown_seed_is_reported_without_updating_global_state() {
        let mut scheduler = PowerScheduler::default();

        assert_eq!(
            scheduler.record_species(99, [species([UrlSegment::Host])]),
            Err(SchedulerError::UnknownSeed(99))
        );
        assert_eq!(scheduler.total_executions, 0);
    }
}
