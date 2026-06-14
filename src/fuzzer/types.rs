use std::collections::HashMap;

use crate::fuzzer::{parsers, scheduler};

use thiserror::Error;

use serde::{Deserialize, Serialize};

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum FuzzerError {
    #[error("initial seeds can not be empty")]
    EmptyInitialSeeds,
    #[error("could not find a seed to schedule")]
    NoSeedToSchedule,
    #[error("seed with id `{0}` was tried to be accessed but not found")]
    SeedNotFound(usize),
    #[error("max input bytes must be greater than zero")]
    InvalidMaxInputBytes,
    #[error("initial seed is {size} bytes, exceeding the {max} byte limit")]
    InitialSeedTooLarge { size: usize, max: usize },
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Seed {
    pub input: String,
    pub results: Option<SeedResults>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct SeedResults {
    pub finding: Finding,
    pub species: Vec<scheduler::DifferentialSpecies>,
}

pub type MutatorFunc = fn(input: &mut String) -> MutationKind;

pub enum MutationKind {
    InsertionSpecialChar(char),
    InsertionSpecialSequence(String),
    InsertionRandomChar(char),
    InsertionWindowDriveSegment,
    InsertionEnclosedAlphaNumeric(char),
    InsertionHalfFullWidth(char),
    InsertionNkfc(char),
    InsertionURLEncodedSpecial,
    URLEncoding,
    Deletion,
    ReplacementRandomChar(char),
    ReplacementSpecialChar(char),
}

pub type Finding = HashMap<parsers::types::ParserKind, parsers::types::ParserResult>;
