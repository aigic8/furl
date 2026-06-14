use std::collections::HashMap;

use crate::fuzzer::parsers;

use serde::{Deserialize, Serialize};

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
