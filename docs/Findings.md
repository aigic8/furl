# Findings

## Go

- Go URL parser URL automatically url decodes parts of the url which **do not
  need to be a valid string**, but this can cause crashes in other programming
  languages like rust

## Rust

- In rust URL parsing (even in http(s) urls) will not shorten `[char]:` in path
  segments. For instance `https://example.com/g:/../hello` will not be shortened
  to `https://example.com/hello`. In other languages, (like Node) this is the
  default behavior and after parsing the path would become
  `https://example.com/hello`.
