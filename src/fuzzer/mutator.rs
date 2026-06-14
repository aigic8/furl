pub mod funcs;

use crate::fuzzer::types::*;

const DEFAULT_MAX_ALTERATIONS: u8 = 4;

pub struct Mutator {
    pub functions: Vec<MutatorFunc>,
    pub max_alterations: u8,
}

impl Mutator {
    pub fn new() -> Self {
        let mutator = Mutator {
            functions: vec![
                funcs::mutate_insert_random,
                funcs::mutate_insert_special_char,
                funcs::mutate_insert_special_sequence,
                funcs::mutate_insert_enclosed_alpha_numeric,
                funcs::mutate_insert_half_full_width,
                funcs::mutate_insert_nkfc,
                funcs::mutate_insert_windows_drive_segment,
                funcs::mutate_url_encode,
            ],
            max_alterations: DEFAULT_MAX_ALTERATIONS,
        };
        tracing::debug!(
            functions = mutator.functions.len(),
            max_alterations = mutator.max_alterations,
            "initialized mutator"
        );
        mutator
    }

    pub fn mutate(&self, input: &mut String) -> Vec<MutationKind> {
        let alterations = rand::random_range(1..self.max_alterations + 1);
        let mut res: Vec<MutationKind> = Vec::with_capacity(alterations as usize);
        for _ in 0..alterations {
            let mutator_func = self.functions[rand::random_range(0..self.functions.len())];
            res.push(mutator_func(input));
        }
        return res;
    }
}
