pub mod types;

use url::Url;

use types::*;

use std::{cell::Cell, collections::HashMap};

use base64::{Engine, engine::general_purpose::STANDARD};

const DEFAULT_GO_APP_PORT: u32 = 8080;
const DEFAULT_PYTHON_APP_PORT: u32 = 8081;
const DEFAULT_NODE_APP_PORT: u32 = 8082;

pub struct Parser {
    http_client: reqwest::blocking::Client,
    fuzz_urls: HashMap<ParserKind, String>,
    parsers_healthy: HashMap<ParserKind, Cell<bool>>,
    active_parsers: Vec<ParserKind>,
}

impl Parser {
    pub fn new(active_parsers: (ParserKind, ParserKind)) -> Self {
        let active_parsers = vec![active_parsers.0.clone(), active_parsers.1.clone()];
        let fuzz_urls = HashMap::from_iter(active_parsers.iter().filter_map(|parser| {
            if parser == &ParserKind::Rust {
                return None;
            }
            return Some((parser.to_owned(), get_parser_fuzz_url(parser)));
        }));

        let parsers_healthy = HashMap::from_iter(active_parsers.iter().filter_map(|parser| {
            if parser == &ParserKind::Rust {
                return None;
            }
            return Some((parser.to_owned(), Cell::new(true)));
        }));

        let parser = Self {
            http_client: reqwest::blocking::Client::new(),
            fuzz_urls,
            parsers_healthy,
            active_parsers,
        };
        parser
    }
}

impl Parser {
    pub fn fuzz_parsers(&self, input: &str) -> HashMap<ParserKind, ParserResult> {
        return HashMap::<ParserKind, ParserResult>::from_iter(self.active_parsers.iter().map(
            |parser| {
                let parser_result = match parser {
                    ParserKind::Rust => self.fuzz_rust_parser(input),
                    ParserKind::Go => self.fuzz_go_parser(input),
                    ParserKind::Python => self.fuzz_python_parser(input),
                    ParserKind::Node => self.fuzz_node_parser(input),
                };
                (parser.to_owned(), parser_result)
            },
        ));
    }

    pub fn fuzz_go_parser(&self, input: &str) -> ParserResult {
        self.fuzz_http_based_parser(&ParserKind::Go, input)
    }

    pub fn fuzz_python_parser(&self, input: &str) -> ParserResult {
        self.fuzz_http_based_parser(&ParserKind::Python, input)
    }

    pub fn fuzz_node_parser(&self, input: &str) -> ParserResult {
        self.fuzz_http_based_parser(&ParserKind::Node, input)
    }

    pub fn fuzz_rust_parser(&self, input: &str) -> ParserResult {
        match Url::parse(input) {
            Ok(url) => Ok(encode_parser_url(ParserURL {
                scheme: url.scheme().to_owned(),
                username: url.username().to_owned(),
                password: url.password().unwrap_or("").to_owned(),
                host: url.host().map_or(String::from(""), |host| host.to_string()),
                port: url.port().map_or(String::from(""), |port| port.to_string()),
                path: url.path().to_string(),
                query: url
                    .query()
                    .map_or(String::from(""), |query| query.to_string()),
                fragment: url
                    .fragment()
                    .map_or(String::from(""), |frag| frag.to_string()),
            })),
            Err(err) => Err(ParserError::ParseError(err.to_string())),
        }
    }

    pub fn fuzz_http_based_parser(&self, parser: &ParserKind, input: &str) -> ParserResult {
        let input_b64 = STANDARD.encode(input);
        let response = self
            .http_client
            .post(&self.fuzz_urls[parser])
            .body(input_b64)
            .send()
            .map_err(|err| {
                ParserError::HttpError(format!(
                    "error sending post request to {parser} app: {:}",
                    err
                ))
            })?;
        let response_body = response.bytes().map_err(|err| {
            ParserError::HttpError(format!("error getting response bytes: {err}"))
        })?;
        let result = parse_raw_parser_json(&response_body);

        match &result {
            Err(error @ (ParserError::HttpError(_) | ParserError::AppError(_))) => {
                if self.parsers_healthy[parser].replace(false) {
                    tracing::warn!(%error, "{parser} parser service became unavailable");
                }
            }
            _ => {
                if !self.parsers_healthy[parser].replace(true) {
                    tracing::info!("{parser} parser service recovered");
                }
            }
        }
        result
    }
}

fn encode_parser_url(url: ParserURL) -> ParserURL {
    let encode = |value: String| STANDARD.encode(value);

    ParserURL {
        scheme: encode(url.scheme),
        username: encode(url.username),
        password: encode(url.password),
        host: encode(url.host),
        port: encode(url.port),
        path: encode(url.path),
        query: encode(url.query),
        fragment: encode(url.fragment),
    }
}

fn parse_raw_parser_json(raw_json: &[u8]) -> ParserResult {
    let result = serde_json::from_slice::<ParserAppRawResult>(raw_json).map_err(|err| {
        ParserError::AppError(format!(
            "error parsing raw json app response: {:?}",
            err.to_string()
        ))
    })?;

    match result {
        ParserAppRawResult::Success(res) => {
            let validate = |value: String| {
                STANDARD.decode(&value).map_err(|err| {
                    ParserError::AppError(format!(
                        "error parsing json field value: {:?}",
                        err.to_string()
                    ))
                })?;
                Ok(value)
            };

            Ok(ParserURL {
                scheme: validate(res.url.scheme)?,
                username: validate(res.url.username)?,
                password: validate(res.url.password)?,
                host: validate(res.url.host)?,
                port: validate(res.url.port)?,
                path: validate(res.url.path)?,
                query: validate(res.url.query)?,
                fragment: validate(res.url.fragment)?,
            })
        }
        ParserAppRawResult::Failure(err) => Err(ParserError::ParseError(err.error)),
    }
}

fn get_parser_fuzz_url(parser: &ParserKind) -> String {
    match parser {
        ParserKind::Rust => {
            panic!("fuzz url is not defined for rust, but is tried to be accessed")
        }
        ParserKind::Python => format!("http://127.0.0.1:{DEFAULT_PYTHON_APP_PORT}/fuzz"),
        ParserKind::Go => format!("http://127.0.0.1:{DEFAULT_GO_APP_PORT}/fuzz"),
        ParserKind::Node => format!("http://127.0.0.1:{DEFAULT_NODE_APP_PORT}/fuzz"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_preserves_base64_raw_parser_json() {
        let raw_json = br#"{
            "url": {
                "scheme": "aHR0cHM=",
                "username": "dXNlcg==",
                "password": "cEBzcw==",
                "host": "ZXhhbXBsZS5jb20=",
                "port": "ODQ0Mw==",
                "path": "L2ElMjBi",
                "query": "cT0lMjY=",
                "fragment": "c2Vj"
            }
        }"#;

        assert_eq!(
            parse_raw_parser_json(raw_json),
            Ok(ParserURL {
                scheme: "aHR0cHM=".to_owned(),
                username: "dXNlcg==".to_owned(),
                password: "cEBzcw==".to_owned(),
                host: "ZXhhbXBsZS5jb20=".to_owned(),
                port: "ODQ0Mw==".to_owned(),
                path: "L2ElMjBi".to_owned(),
                query: "cT0lMjY=".to_owned(),
                fragment: "c2Vj".to_owned(),
            })
        );
    }

    #[test]
    fn preserves_base64_fields_containing_invalid_utf8() {
        let raw_json = br#"{
            "url": {
                "scheme": "aHR0cA==",
                "username": "w1ip",
                "password": "",
                "host": "ZXhhbXBsZS5jb20=",
                "port": "",
                "path": "Lw==",
                "query": "",
                "fragment": ""
            }
        }"#;

        let result = parse_raw_parser_json(raw_json).unwrap();

        assert_eq!(result.username, "w1ip");
        assert_eq!(
            STANDARD.decode(result.username).unwrap(),
            [0xc3, 0x58, 0xa9]
        );
    }

    #[test]
    fn rust_parser_returns_base64_encoded_fields() {
        let p = Parser::new((ParserKind::Rust, ParserKind::Go));
        assert_eq!(
            p.fuzz_rust_parser("https://user:p%40ss@example.com:8443/a%20b?q=%26#sec"),
            Ok(ParserURL {
                scheme: "aHR0cHM=".to_owned(),
                username: "dXNlcg==".to_owned(),
                password: "cCU0MHNz".to_owned(),
                host: "ZXhhbXBsZS5jb20=".to_owned(),
                port: "ODQ0Mw==".to_owned(),
                path: "L2ElMjBi".to_owned(),
                query: "cT0lMjY=".to_owned(),
                fragment: "c2Vj".to_owned(),
            })
        );
    }
}
