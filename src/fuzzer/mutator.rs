pub mod funcs;

use crate::fuzzer::types::*;

const DEFAULT_MAX_ALTERATIONS: u8 = 4;
const MUTATION_ATTEMPTS: usize = 4;

pub struct Mutator {
    /// end range for delete and replace mutations
    funcs_delete_replace_end_range: usize,
    funcs: Vec<MutatorFunc>,
    pub max_alterations: u8,
    max_input_bytes: usize,
}

impl Mutator {
    pub fn new(max_input_bytes: usize) -> Self {
        let mutator = Mutator {
            funcs: vec![
                funcs::mutate_delete_range,
                funcs::mutate_replace_random,
                funcs::mutate_replace_special_char,
                funcs::mutate_url_encode,
                funcs::mutate_insert_windows_drive_segment,
                funcs::mutate_insert_random,
                funcs::mutate_insert_special_char,
                funcs::mutate_insert_special_sequence,
                funcs::mutate_insert_enclosed_alpha_numeric,
                funcs::mutate_insert_url_encoded_char_special,
                funcs::mutate_insert_half_full_width,
                funcs::mutate_insert_nkfc,
            ],
            funcs_delete_replace_end_range: 2,
            max_alterations: DEFAULT_MAX_ALTERATIONS,
            max_input_bytes,
        };
        tracing::debug!(
            functions = mutator.funcs.len(),
            max_alterations = mutator.max_alterations,
            max_input_bytes,
            "initialized mutator"
        );
        mutator
    }

    pub fn mutate(&self, input: &mut String) -> Vec<MutationKind> {
        let alterations = rand::random_range(1..self.max_alterations + 1);
        let mut res: Vec<MutationKind> = Vec::with_capacity(alterations as usize);
        for _ in 0..alterations {
            let mut accepted = false;
            for _ in 0..MUTATION_ATTEMPTS {
                let mutation_func = self.funcs[rand::random_range(0..self.funcs.len())];
                let mut candidate = input.clone();
                let mutation = mutation_func(&mut candidate);
                if candidate.len() <= self.max_input_bytes {
                    res.push(mutation);
                    accepted = true;
                    *input = candidate;
                    break;
                }
            }

            // we will force a delete/replace mutation if we can not mutate the input after some time
            if !accepted {
                let mutation_func =
                    self.funcs[rand::random_range(0..=self.funcs_delete_replace_end_range)];
                let mutation = mutation_func(input);
                res.push(mutation);
            }
        }
        return res;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_mutation_never_exceeds_byte_limit() {
        let mut input = "https://example.com/a".to_owned();
        let mutator = Mutator::new(32);

        for _ in 0..10_000 {
            mutator.mutate(&mut input);
            assert!(input.len() <= 32);
        }
    }

    #[test]
    fn mutation_can_continue_at_byte_limit() {
        let mutator = Mutator::new(8);

        for _ in 0..100 {
            let mut input = "12345678".to_owned();
            let mutations = mutator.mutate(&mut input);

            assert!(input.len() <= 8);
            assert!(!mutations.is_empty());
            assert!(mutations.len() <= mutator.max_alterations as usize);
        }
    }
}
