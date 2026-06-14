use crate::fuzzer::types::*;

static SPECIAL_CHARS: [char; 13] = [
    '@', ':', '\\', '/', '?', '&', '#', '.', ';', ' ', '\0', '\n', '\r',
];

fn random_char_boundary(input: &str) -> usize {
    let char_index = rand::random_range(..input.chars().count());
    return input.char_indices().nth(char_index).unwrap().0;
}

pub fn mutate_insert_random(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input);
    let random_special_char: char = rand::random();
    input.insert(rand_position, random_special_char);
    return MutationKind::InsertionRandomChar(random_special_char);
}

pub fn mutate_insert_special_char(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input);
    let random_special_char = SPECIAL_CHARS[rand::random_range(..SPECIAL_CHARS.len())];
    input.insert(rand_position, random_special_char);
    return MutationKind::InsertionSpecialChar(random_special_char);
}

pub fn mutate_insert_special_sequence(input: &mut String) -> MutationKind {
    let combo_len = rand::random_range(2..4);
    let mut chars_vec = Vec::with_capacity(combo_len);
    for _ in 0..combo_len {
        let random_special_char = SPECIAL_CHARS[rand::random_range(..SPECIAL_CHARS.len())];
        chars_vec.push(random_special_char);
    }
    let rand_position = random_char_boundary(input);
    let combo: String = chars_vec.into_iter().collect();
    input.insert_str(rand_position, &combo);
    return MutationKind::InsertionSpecialSequence(combo);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_random_adds_the_reported_character() {
        let original = "fuzz cafe 🦀";
        let mut input = original.to_owned();

        let mutation = mutate_insert_random(&mut input);

        let MutationKind::InsertionRandomChar(character) = mutation else {
            panic!("expected a random-character insertion");
        };
        assert_eq!(input.chars().count(), original.chars().count() + 1);
        assert!(contains_insertion(&input, original, &character.to_string()));
    }

    #[test]
    fn insert_special_char_adds_a_reported_special_character() {
        let original = "fuzz cafe 🦀";
        let mut input = original.to_owned();

        let mutation = mutate_insert_special_char(&mut input);

        let MutationKind::InsertionSpecialChar(character) = mutation else {
            panic!("expected a special-character insertion");
        };
        assert!(SPECIAL_CHARS.contains(&character));
        assert_eq!(input.chars().count(), original.chars().count() + 1);
        assert!(contains_insertion(&input, original, &character.to_string()));
    }

    #[test]
    fn insert_special_sequence_adds_a_reported_special_sequence() {
        let original = "fuzz cafe 🦀";
        let mut input = original.to_owned();

        let mutation = mutate_insert_special_sequence(&mut input);

        let MutationKind::InsertionSpecialSequence(sequence) = mutation else {
            panic!("expected a special-sequence insertion");
        };
        assert!((2..=3).contains(&sequence.chars().count()));
        assert!(
            sequence
                .chars()
                .all(|character| SPECIAL_CHARS.contains(&character))
        );
        assert_eq!(
            input.chars().count(),
            original.chars().count() + sequence.chars().count()
        );
        assert!(contains_insertion(&input, original, &sequence));
    }

    fn remove_chars_at(input: &str, start: usize, count: usize) -> String {
        input
            .chars()
            .enumerate()
            .filter_map(|(index, character)| {
                (!(start..start + count).contains(&index)).then_some(character)
            })
            .collect()
    }

    fn contains_insertion(input: &str, original: &str, insertion: &str) -> bool {
        input.match_indices(insertion).any(|(byte_index, _)| {
            let char_index = input[..byte_index].chars().count();
            remove_chars_at(input, char_index, insertion.chars().count()) == original
        })
    }
}
