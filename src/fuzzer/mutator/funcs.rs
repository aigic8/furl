use crate::fuzzer::types::*;

static SPECIAL_CHARS: [char; 14] = [
    '@', ':', '\\', '/', '?', '&', '#', '.', ';', ' ', '\0', '\n', '\r', '\t',
];

static ENCLOSED_ALPHA_NUMERIC: [char; 160] = [
    '\u{2460}', '\u{2461}', '\u{2462}', '\u{2463}', '\u{2464}', '\u{2465}', '\u{2466}', '\u{2467}',
    '\u{2468}', '\u{2469}', '\u{246a}', '\u{246b}', '\u{246c}', '\u{246d}', '\u{246e}', '\u{246f}',
    '\u{2470}', '\u{2471}', '\u{2472}', '\u{2473}', '\u{2474}', '\u{2475}', '\u{2476}', '\u{2477}',
    '\u{2478}', '\u{2479}', '\u{247a}', '\u{247b}', '\u{247c}', '\u{247d}', '\u{247e}', '\u{247f}',
    '\u{2480}', '\u{2481}', '\u{2482}', '\u{2483}', '\u{2484}', '\u{2485}', '\u{2486}', '\u{2487}',
    '\u{2488}', '\u{2489}', '\u{248a}', '\u{248b}', '\u{248c}', '\u{248d}', '\u{248e}', '\u{248f}',
    '\u{2490}', '\u{2491}', '\u{2492}', '\u{2493}', '\u{2494}', '\u{2495}', '\u{2496}', '\u{2497}',
    '\u{2498}', '\u{2499}', '\u{249a}', '\u{249b}', '\u{249c}', '\u{249d}', '\u{249e}', '\u{249f}',
    '\u{24a0}', '\u{24a1}', '\u{24a2}', '\u{24a3}', '\u{24a4}', '\u{24a5}', '\u{24a6}', '\u{24a7}',
    '\u{24a8}', '\u{24a9}', '\u{24aa}', '\u{24ab}', '\u{24ac}', '\u{24ad}', '\u{24ae}', '\u{24af}',
    '\u{24b0}', '\u{24b1}', '\u{24b2}', '\u{24b3}', '\u{24b4}', '\u{24b5}', '\u{24b6}', '\u{24b7}',
    '\u{24b8}', '\u{24b9}', '\u{24ba}', '\u{24bb}', '\u{24bc}', '\u{24bd}', '\u{24be}', '\u{24bf}',
    '\u{24c0}', '\u{24c1}', '\u{24c2}', '\u{24c3}', '\u{24c4}', '\u{24c5}', '\u{24c6}', '\u{24c7}',
    '\u{24c8}', '\u{24c9}', '\u{24ca}', '\u{24cb}', '\u{24cc}', '\u{24cd}', '\u{24ce}', '\u{24cf}',
    '\u{24d0}', '\u{24d1}', '\u{24d2}', '\u{24d3}', '\u{24d4}', '\u{24d5}', '\u{24d6}', '\u{24d7}',
    '\u{24d8}', '\u{24d9}', '\u{24da}', '\u{24db}', '\u{24dc}', '\u{24dd}', '\u{24de}', '\u{24df}',
    '\u{24e0}', '\u{24e1}', '\u{24e2}', '\u{24e3}', '\u{24e4}', '\u{24e5}', '\u{24e6}', '\u{24e7}',
    '\u{24e8}', '\u{24e9}', '\u{24ea}', '\u{24eb}', '\u{24ec}', '\u{24ed}', '\u{24ee}', '\u{24ef}',
    '\u{24f0}', '\u{24f1}', '\u{24f2}', '\u{24f3}', '\u{24f4}', '\u{24f5}', '\u{24f6}', '\u{24f7}',
    '\u{24f8}', '\u{24f9}', '\u{24fa}', '\u{24fb}', '\u{24fc}', '\u{24fd}', '\u{24fe}', '\u{24ff}',
];

static HALF_FULL_WIDTH: [char; 176] = [
    '\u{ff00}', '\u{ff01}', '\u{ff02}', '\u{ff03}', '\u{ff04}', '\u{ff05}', '\u{ff06}', '\u{ff07}',
    '\u{ff08}', '\u{ff09}', '\u{ff0a}', '\u{ff0b}', '\u{ff0c}', '\u{ff0d}', '\u{ff0e}', '\u{ff0f}',
    '\u{ff10}', '\u{ff11}', '\u{ff12}', '\u{ff13}', '\u{ff14}', '\u{ff15}', '\u{ff16}', '\u{ff17}',
    '\u{ff18}', '\u{ff19}', '\u{ff1a}', '\u{ff1b}', '\u{ff1c}', '\u{ff1d}', '\u{ff1e}', '\u{ff1f}',
    '\u{ff20}', '\u{ff61}', '\u{ff62}', '\u{ff63}', '\u{ff64}', '\u{ff65}', '\u{ff66}', '\u{ff67}',
    '\u{ff68}', '\u{ff69}', '\u{ff6a}', '\u{ff6b}', '\u{ff6c}', '\u{ff6d}', '\u{ff6e}', '\u{ff6f}',
    '\u{ff70}', '\u{ff71}', '\u{ff72}', '\u{ff73}', '\u{ff74}', '\u{ff75}', '\u{ff76}', '\u{ff77}',
    '\u{ff78}', '\u{ff79}', '\u{ff7a}', '\u{ff7b}', '\u{ff7c}', '\u{ff7d}', '\u{ff7e}', '\u{ff7f}',
    '\u{ff80}', '\u{ff81}', '\u{ff82}', '\u{ff83}', '\u{ff84}', '\u{ff85}', '\u{ff86}', '\u{ff87}',
    '\u{ff88}', '\u{ff89}', '\u{ff8a}', '\u{ff8b}', '\u{ff8c}', '\u{ff8d}', '\u{ff8e}', '\u{ff8f}',
    '\u{ff90}', '\u{ff91}', '\u{ff92}', '\u{ff93}', '\u{ff94}', '\u{ff95}', '\u{ff96}', '\u{ff97}',
    '\u{ff98}', '\u{ff99}', '\u{ff9a}', '\u{ff9b}', '\u{ff9c}', '\u{ff9d}', '\u{ff9e}', '\u{ff9f}',
    '\u{ffa0}', '\u{ffa1}', '\u{ffa2}', '\u{ffa3}', '\u{ffa4}', '\u{ffa5}', '\u{ffa6}', '\u{ffa7}',
    '\u{ffa8}', '\u{ffa9}', '\u{ffaa}', '\u{ffab}', '\u{ffac}', '\u{ffad}', '\u{ffae}', '\u{ffaf}',
    '\u{ffb0}', '\u{ffb1}', '\u{ffb2}', '\u{ffb3}', '\u{ffb4}', '\u{ffb5}', '\u{ffb6}', '\u{ffb7}',
    '\u{ffb8}', '\u{ffb9}', '\u{ffba}', '\u{ffbb}', '\u{ffbc}', '\u{ffbd}', '\u{ffbe}', '\u{ffbf}',
    '\u{ffc0}', '\u{ffc1}', '\u{ffc2}', '\u{ffc3}', '\u{ffc4}', '\u{ffc5}', '\u{ffc6}', '\u{ffc7}',
    '\u{ffc8}', '\u{ffc9}', '\u{ffca}', '\u{ffcb}', '\u{ffcc}', '\u{ffcd}', '\u{ffce}', '\u{ffcf}',
    '\u{ffd0}', '\u{ffd1}', '\u{ffd2}', '\u{ffd3}', '\u{ffd4}', '\u{ffd5}', '\u{ffd6}', '\u{ffd7}',
    '\u{ffd8}', '\u{ffd9}', '\u{ffda}', '\u{ffdb}', '\u{ffdc}', '\u{ffdd}', '\u{ffde}', '\u{ffdf}',
    '\u{ffe0}', '\u{ffe1}', '\u{ffe2}', '\u{ffe3}', '\u{ffe4}', '\u{ffe5}', '\u{ffe6}', '\u{ffe7}',
    '\u{ffe8}', '\u{ffe9}', '\u{ffea}', '\u{ffeb}', '\u{ffec}', '\u{ffed}', '\u{ffee}', '\u{ffef}',
];

static NKFC: [char; 176] = [
    '\u{ff00}', '\u{ff01}', '\u{ff02}', '\u{ff03}', '\u{ff04}', '\u{ff05}', '\u{ff06}', '\u{ff07}',
    '\u{ff08}', '\u{ff09}', '\u{ff0a}', '\u{ff0b}', '\u{ff0c}', '\u{ff0d}', '\u{ff0e}', '\u{ff0f}',
    '\u{ff10}', '\u{ff11}', '\u{ff12}', '\u{ff13}', '\u{ff14}', '\u{ff15}', '\u{ff16}', '\u{ff17}',
    '\u{ff18}', '\u{ff19}', '\u{ff1a}', '\u{ff1b}', '\u{ff1c}', '\u{ff1d}', '\u{ff1e}', '\u{ff1f}',
    '\u{ff20}', '\u{ff61}', '\u{ff62}', '\u{ff63}', '\u{ff64}', '\u{ff65}', '\u{ff66}', '\u{ff67}',
    '\u{ff68}', '\u{ff69}', '\u{ff6a}', '\u{ff6b}', '\u{ff6c}', '\u{ff6d}', '\u{ff6e}', '\u{ff6f}',
    '\u{ff70}', '\u{ff71}', '\u{ff72}', '\u{ff73}', '\u{ff74}', '\u{ff75}', '\u{ff76}', '\u{ff77}',
    '\u{ff78}', '\u{ff79}', '\u{ff7a}', '\u{ff7b}', '\u{ff7c}', '\u{ff7d}', '\u{ff7e}', '\u{ff7f}',
    '\u{ff80}', '\u{ff81}', '\u{ff82}', '\u{ff83}', '\u{ff84}', '\u{ff85}', '\u{ff86}', '\u{ff87}',
    '\u{ff88}', '\u{ff89}', '\u{ff8a}', '\u{ff8b}', '\u{ff8c}', '\u{ff8d}', '\u{ff8e}', '\u{ff8f}',
    '\u{ff90}', '\u{ff91}', '\u{ff92}', '\u{ff93}', '\u{ff94}', '\u{ff95}', '\u{ff96}', '\u{ff97}',
    '\u{ff98}', '\u{ff99}', '\u{ff9a}', '\u{ff9b}', '\u{ff9c}', '\u{ff9d}', '\u{ff9e}', '\u{ff9f}',
    '\u{ffa0}', '\u{ffa1}', '\u{ffa2}', '\u{ffa3}', '\u{ffa4}', '\u{ffa5}', '\u{ffa6}', '\u{ffa7}',
    '\u{ffa8}', '\u{ffa9}', '\u{ffaa}', '\u{ffab}', '\u{ffac}', '\u{ffad}', '\u{ffae}', '\u{ffaf}',
    '\u{ffb0}', '\u{ffb1}', '\u{ffb2}', '\u{ffb3}', '\u{ffb4}', '\u{ffb5}', '\u{ffb6}', '\u{ffb7}',
    '\u{ffb8}', '\u{ffb9}', '\u{ffba}', '\u{ffbb}', '\u{ffbc}', '\u{ffbd}', '\u{ffbe}', '\u{ffbf}',
    '\u{ffc0}', '\u{ffc1}', '\u{ffc2}', '\u{ffc3}', '\u{ffc4}', '\u{ffc5}', '\u{ffc6}', '\u{ffc7}',
    '\u{ffc8}', '\u{ffc9}', '\u{ffca}', '\u{ffcb}', '\u{ffcc}', '\u{ffcd}', '\u{ffce}', '\u{ffcf}',
    '\u{ffd0}', '\u{ffd1}', '\u{ffd2}', '\u{ffd3}', '\u{ffd4}', '\u{ffd5}', '\u{ffd6}', '\u{ffd7}',
    '\u{ffd8}', '\u{ffd9}', '\u{ffda}', '\u{ffdb}', '\u{ffdc}', '\u{ffdd}', '\u{ffde}', '\u{ffdf}',
    '\u{ffe0}', '\u{ffe1}', '\u{ffe2}', '\u{ffe3}', '\u{ffe4}', '\u{ffe5}', '\u{ffe6}', '\u{ffe7}',
    '\u{ffe8}', '\u{ffe9}', '\u{ffea}', '\u{ffeb}', '\u{ffec}', '\u{ffed}', '\u{ffee}', '\u{ffef}',
];

pub fn mutate_insert_url_encoded_char_special(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input, None, None);
    let random_special_char =
        String::from(SPECIAL_CHARS[rand::random_range(..SPECIAL_CHARS.len())]);
    let url_encoded = urlencoding::encode(&random_special_char);
    input.insert_str(rand_position, &url_encoded);
    return MutationKind::InsertionURLEncodedSpecial;
}

pub fn mutate_insert_random(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input, None, None);
    let random_special_char: char = rand::random();
    input.insert(rand_position, random_special_char);
    return MutationKind::InsertionRandomChar(random_special_char);
}

pub fn mutate_insert_special_char(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input, None, None);
    let random_special_char = SPECIAL_CHARS[rand::random_range(..SPECIAL_CHARS.len())];
    input.insert(rand_position, random_special_char);
    return MutationKind::InsertionSpecialChar(random_special_char);
}

pub fn mutate_insert_enclosed_alpha_numeric(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input, None, None);
    let random_char = ENCLOSED_ALPHA_NUMERIC[rand::random_range(..ENCLOSED_ALPHA_NUMERIC.len())];
    input.insert(rand_position, random_char);
    return MutationKind::InsertionEnclosedAlphaNumeric(random_char);
}

pub fn mutate_insert_half_full_width(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input, None, None);
    let random_char = HALF_FULL_WIDTH[rand::random_range(..HALF_FULL_WIDTH.len())];
    input.insert(rand_position, random_char);
    return MutationKind::InsertionHalfFullWidth(random_char);
}

pub fn mutate_insert_nkfc(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input, None, None);
    let random_char = NKFC[rand::random_range(..NKFC.len())];
    input.insert(rand_position, random_char);
    return MutationKind::InsertionNkfc(random_char);
}

/// windows drive segments are handled specially in rust
pub fn mutate_insert_windows_drive_segment(input: &mut String) -> MutationKind {
    let rand_position = random_char_boundary(input, None, None);
    let drive_segment = format!("{}:/", rand::random_range('a'..='z'));
    input.insert_str(rand_position, &drive_segment);
    return MutationKind::InsertionWindowDriveSegment;
}

pub fn mutate_insert_special_sequence(input: &mut String) -> MutationKind {
    let combo_len = rand::random_range(2..4);
    let mut chars_vec = Vec::with_capacity(combo_len);
    for _ in 0..combo_len {
        let random_special_char = SPECIAL_CHARS[rand::random_range(..SPECIAL_CHARS.len())];
        chars_vec.push(random_special_char);
    }
    let rand_position = random_char_boundary(input, None, None);
    let combo: String = chars_vec.into_iter().collect();
    input.insert_str(rand_position, &combo);
    return MutationKind::InsertionSpecialSequence(combo);
}

pub fn mutate_delete_range(input: &mut String) -> MutationKind {
    let char_count = input.chars().count();
    if char_count == 0 {
        return MutationKind::Deletion;
    }

    let start_char = rand::random_range(0..char_count);
    let max_delete_chars = (char_count - start_char).min(16);
    let delete_chars = rand::random_range(1..=max_delete_chars);
    let end_char = start_char + delete_chars;
    let start = char_index_to_byte(input, start_char);
    let end = char_index_to_byte(input, end_char);
    input.replace_range(start..end, "");
    return MutationKind::Deletion;
}

pub fn mutate_replace_random(input: &mut String) -> MutationKind {
    let random_char: char = rand::random();
    replace_random_char(input, random_char);
    return MutationKind::ReplacementRandomChar(random_char);
}

pub fn mutate_replace_special_char(input: &mut String) -> MutationKind {
    let random_char = SPECIAL_CHARS[rand::random_range(..SPECIAL_CHARS.len())];
    replace_random_char(input, random_char);
    return MutationKind::ReplacementSpecialChar(random_char);
}

pub fn mutate_url_encode(input: &mut String) -> MutationKind {
    let char_count = input.chars().count();
    if char_count == 0 {
        return MutationKind::URLEncoding;
    }

    let start_char = rand::random_range(0..char_count);
    let end_char = rand::random_range(start_char + 1..=char_count);
    let start = input.char_indices().nth(start_char).unwrap().0;
    let end = input
        .char_indices()
        .nth(end_char)
        .map_or(input.len(), |(index, _)| index);
    let url_encoded_section = urlencoding::encode(&input[start..end]).into_owned();
    input.replace_range(start..end, &url_encoded_section);
    return MutationKind::URLEncoding;
}

fn random_char_boundary(input: &str, start: Option<usize>, end: Option<usize>) -> usize {
    let char_count = input.chars().count();
    let start = start.unwrap_or(0).min(char_count);
    let end = end.unwrap_or(char_count).min(char_count).max(start);
    let char_index = rand::random_range(start..=end);
    return char_index_to_byte(input, char_index);
}

fn replace_random_char(input: &mut String, replacement: char) {
    let char_count = input.chars().count();
    if char_count == 0 {
        return;
    }

    let char_index = rand::random_range(0..char_count);
    let start = char_index_to_byte(input, char_index);
    let end = char_index_to_byte(input, char_index + 1);
    input.replace_range(start..end, &replacement.to_string());
}

fn char_index_to_byte(input: &str, char_index: usize) -> usize {
    input
        .char_indices()
        .nth(char_index)
        .map_or(input.len(), |(index, _)| index)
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

    #[test]
    fn url_encode_handles_empty_input() {
        let mut input = String::new();

        let mutation = mutate_url_encode(&mut input);

        assert!(matches!(mutation, MutationKind::URLEncoding));
        assert!(input.is_empty());
    }

    #[test]
    fn url_encode_handles_single_character_input() {
        let mut input = " ".to_owned();

        mutate_url_encode(&mut input);

        assert_eq!(input, "%20");
    }

    #[test]
    fn url_encode_uses_character_boundaries() {
        for _ in 0..100 {
            let mut input = "😀🦀".to_owned();

            mutate_url_encode(&mut input);

            assert!(input.contains('%'));
        }
    }

    #[test]
    fn delete_range_preserves_character_boundaries() {
        let original = "ab😀🦀cd";

        for _ in 0..100 {
            let mut input = original.to_owned();
            mutate_delete_range(&mut input);

            assert!(input.chars().count() < original.chars().count());
            assert_ne!(input, original);
        }
    }

    #[test]
    fn replacement_preserves_character_count() {
        let original = "ab😀🦀cd";

        for _ in 0..100 {
            let mut input = original.to_owned();
            let mutation = mutate_replace_random(&mut input);
            let MutationKind::ReplacementRandomChar(replacement) = mutation else {
                panic!("expected a random-character replacement");
            };

            assert_eq!(input.chars().count(), original.chars().count());
            assert!(input.contains(replacement));
        }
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
