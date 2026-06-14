pub mod types;

use url::Url;

use types::*;

use std::{cell::Cell, collections::HashMap};

use base64::{Engine, engine::general_purpose::STANDARD};

const DEFAULT_GO_APP_PORT: u32 = 8080;

pub struct Parser {
    http_client: reqwest::blocking::Client,
    go_fuzz_url: String,
    go_parser_healthy: Cell<bool>,
}

impl Default for Parser {
    fn default() -> Self {
        let parser = Self {
            http_client: reqwest::blocking::Client::new(),
            go_fuzz_url: format!("http://localhost:{DEFAULT_GO_APP_PORT}/fuzz"),
            go_parser_healthy: Cell::new(true),
        };
        tracing::debug!(go_parser_url = %parser.go_fuzz_url, "initialized parser clients");
        parser
    }
}

impl Parser {
    pub fn fuzz_go_parser(&self, input: &str) -> ParserResult {
        let input_b64 = STANDARD.encode(input);
        let result = (|| {
            let response = self
                .http_client
                .post(&self.go_fuzz_url)
                .body(input_b64)
                .send()
                .map_err(|err| {
                    ParserError::HttpError(format!(
                        "error sending post request to go app: {:}",
                        err
                    ))
                })?;
            let response_body = response.bytes().map_err(|err| {
                ParserError::HttpError(format!("error getting response bytes: {err}"))
            })?;
            parse_raw_parser_json(&response_body)
        })();

        match &result {
            Err(error @ (ParserError::HttpError(_) | ParserError::AppError(_))) => {
                if self.go_parser_healthy.replace(false) {
                    tracing::warn!(%error, "Go parser service became unavailable");
                }
            }
            _ => {
                if !self.go_parser_healthy.replace(true) {
                    tracing::info!("Go parser service recovered");
                }
            }
        }
        result
    }

    pub fn fuzz_parsers(&self, input: &str) -> HashMap<ParserKind, ParserResult> {
        let mut res = HashMap::<ParserKind, ParserResult>::new();
        res.insert(ParserKind::Rust, self.fuzz_rust_parser(input));
        res.insert(ParserKind::Go, self.fuzz_go_parser(input));
        return res;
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
        let p = Parser::default();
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
