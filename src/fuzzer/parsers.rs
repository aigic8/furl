pub mod types;

use url::Url;

use types::*;

use std::{collections::HashMap, process::Command};

use base64::{Engine, engine::general_purpose::STANDARD};

const GO_APP_BINARY_PATH: &'static str = "./subApps/bin/go";

pub fn run_parsers(input: &str) -> HashMap<ParserKind, ParserResult> {
    let mut res = HashMap::<ParserKind, ParserResult>::new();
    res.insert(ParserKind::Rust, run_rust_parser(input));
    res.insert(ParserKind::Go, run_go_parser(input));
    return res;
}

pub fn run_rust_parser(input: &str) -> ParserResult {
    match Url::parse(input) {
        Ok(url) => Ok(ParserURL {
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
        }),
        Err(err) => Err(ParserError::ParseError(err.to_string())),
    }
}

pub fn run_go_parser(input: &str) -> ParserResult {
    let input_b64 = STANDARD.encode(input);
    let output = Command::new(GO_APP_BINARY_PATH)
        .arg(input_b64)
        .output()
        .map_err(|_| ParserError::Crash)?;

    parse_raw_parser_json(&output.stdout)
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
            let decode = |value: String| {
                let bytes = STANDARD.decode(value).map_err(|err| {
                    ParserError::AppError(format!(
                        "error parsing json field value: {:?}",
                        err.to_string()
                    ))
                })?;
                String::from_utf8(bytes).map_err(|err| {
                    ParserError::AppError(format!(
                        "error json field value bytes to string: {:?}",
                        err.to_string()
                    ))
                })
            };

            Ok(ParserURL {
                scheme: decode(res.url.scheme)?,
                username: decode(res.url.username)?,
                password: decode(res.url.password)?,
                host: decode(res.url.host)?,
                port: decode(res.url.port)?,
                path: decode(res.url.path)?,
                query: decode(res.url.query)?,
                fragment: decode(res.url.fragment)?,
            })
        }
        ParserAppRawResult::Failure(err) => Err(ParserError::ParseError(err.error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_decodes_raw_parser_json() {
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
                scheme: "https".to_owned(),
                username: "user".to_owned(),
                password: "p@ss".to_owned(),
                host: "example.com".to_owned(),
                port: "8443".to_owned(),
                path: "/a%20b".to_owned(),
                query: "q=%26".to_owned(),
                fragment: "sec".to_owned(),
            })
        );
    }
}
