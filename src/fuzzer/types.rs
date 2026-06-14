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
