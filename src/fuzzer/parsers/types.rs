use serde::{Deserialize, Serialize};

use clap::ValueEnum;

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Serialize, Deserialize)]
pub enum ParserError {
    #[error("application crashed during execution")]
    Crash,
    #[error("application had a parse error during execution: `{0}`")]
    ParseError(String),
    #[error("had application error during executing the parser (reading io, or...): `{0}`)")]
    AppError(String),
    #[error("http error: `{0}`")]
    HttpError(String),
}

/// derived from Result, abstraction over the raw json parser result to be more usable with rust
/// tooling
pub type ParserResult = Result<ParserURL, ParserError>;

/// the shape of json data the parser app (Go, Rust, Node.js or ...) would
/// send when the parser parsed the input successfully
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ParserAppRawSuccess {
    pub url: ParserURL,
}

/// the shape of json data the parser app (Go, Rust, Node.js or ...) would
/// send when the parser parsed the input with error
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ParserAppRawFailure {
    pub error: String,
}
/// the shape of json data the parser app (Go, Rust, Node.js or ...)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParserAppRawResult {
    Success(ParserAppRawSuccess),
    Failure(ParserAppRawFailure),
}

/// Parsed URL components encoded with standard padded base64 for byte-safe comparison.
#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub struct ParserURL {
    pub scheme: String,
    pub username: String,
    pub password: String,
    pub host: String,
    pub port: String,
    pub path: String,
    pub query: String,
    pub fragment: String,
}

/// types of parsers
#[derive(Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Clone, ValueEnum)]
pub enum ParserKind {
    Python,
    Go,
    Rust,
    Node,
}

impl std::fmt::Display for ParserKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Python => "python",
                Self::Go => "go",
                Self::Rust => "rust",
                Self::Node => "node",
            }
        )
    }
}
