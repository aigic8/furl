use std::collections::HashMap;

use crate::fuzzer::parsers;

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
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Seed {
    pub input: String,
    pub score: u8,
    pub times_chosen: u64,
}

pub type MutatorFunc = fn(input: &mut String) -> MutationKind;

pub enum MutationKind {
    InsertionSpecialChar(char),
    InsertionSpecialSequence(String),
    InsertionRandomChar(char),
}

pub type Finding = HashMap<parsers::types::ParserKind, parsers::types::ParserResult>;
