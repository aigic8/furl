# Findings

## Go

- Go URL parser URL automatically url decodes parts of the url which **do not
  need to be a valid string**, but this can cause crashes in other programming
  languages like rust
- Go allows CR,LF, and CRLF injection in the fragment and does not strip the
  values like python does, which allows for CRLF injection Go
- Go puts everything that looks like `scheme:opaque` into the opaque while other
  languages like Python do not have a section named `Opaque` so they will put it
  in `Path` segment of the url. This also can be used with `https` urls for
  instance in `aHR0cHM64pOZLy9leGo6L2Ft776zcO++qmxlLmNvbe+8lzo0NDMvcGF0aA==`
  scheme between python and go matches, but Go, considers the text as opaque.
  Because there is an string injection before `//`. This is especially useful
  with file scheme. For instance, if we have `file:"//etc/passwd`, Go will parse
  the `/etc/passwd` as opaque, but for python it is a path.
- Go url decodes credentials but Go does not for instance `p%40ss` will be the
  same as password segment in url in python, but in Go it will be `p@ss`
- Go url decodes the **host** value ONCE but python leave it be

## Go VS Node

- Go url-decodes fragments by default, for instance %3F would become `?`
- Node parses numbers like `http://12` to IP addresses (`http://0.0.0.12`), but
  `Go` does not, and it will retain the value. This will helpful if Go is the
  middleware checking for IP urls and node is one making the request. This would
  be also be correct for the following values which would all be parsed to
  `127.0.0.1`:
  - 127.1
  - 127.0.1
  - 2130706433
  - 0x7f000001 (hexadecimal)
  - 0x7f.1 (hexadecimal)
  - 0177.0.0.1 (octal)
  - 017700000001 (octal)
- `Go` will put `evil.com` into Opaque value but Node will put it in `Host` in
  the url `http:evil.com`
- If you put an extra string between `:` and `/` in url (for instance
  `http:hello//etc/passwd`) Go will consider it as the opaque, but Node (like
  python) will consider it as path with protocol file. Interestingly, in Node,
  if the protocol is `http`, (`http:example//hello/world`) `example` would be
  considered the HOSTNAME. However, when the protocol is `file`, it wouldbe
  cosidered part of the path and the whole path would become
  `hello//etc/passwd`. Also because node normalizes `\` to `/`, another version
  can be used is `http:\\example.com\hello\world`.
- **RELATIVE AND ABSOLUTE URL** In Go `http:/example.com/hello/world` the
  `/example.com/hello/world/` would be ocnsidered the Path, but in Node,
  `example.com` would be considered the `Host` and `/hello/world` would be the
  path. It would also work with URLs with credentials, for instance,
  `http:/user:pass@example.com/`, In `Go` everything would be cosidered the
  path. This also the case for `http:///...`.
  - This is especially interesting because the proxy (if written in Go) would
    probably whitelist absolute URLs but these URLs would not be considered
    absolute in Node
- Node will convert latin (non-ASCII) characters in Host to punycode on parse,
  but Go will not. For instance, `https://bücher.com/` would have hostname as
  `xn--bcher-kva.com` but in Go it will be `bücher.com` (though they both
  resolve to the same domain on resolving)
- With `file` protocol, `Go` will NOT drop the hostname, but Node.js will. For
  instance, `file://localhost/C:/Windows/System32` will have hostname
  `localhost` on Go, but empty on Node.
- For http url parsing, node.js usually treat `\` character as `/` for instance
  `http:\example.com\hello/world` the `\` character before `example.com` would
  be dropped, and also `\` before `hello` would be normalized to `/` while
  parsing
- In Node.js you do not need the `/` to break into the path section, you can
  just use `?` and go straight to the query section, for instance
  `http:example.com?hello=world` `hello=world` would be the query with path to
  be `/`. This is also true for fragment, `http:example.com#hello` would have
  fragment `hello` with path to be `/`.
- For unrecognised schemes, node will consider the value after `:` to be the
  path. For instance in `http:hello/world/`, `hello` would be considered the
  host and `/world` would be considered the path. but in `s:hello/world`,
  `hello/world/` is the path.

## Rust

- In rust URL parsing (even in http(s) urls) will not shorten `[char]:` in path
  segments. For instance `https://example.com/g:/../hello` will not be shortened
  to `https://example.com/hello`. In other languages, (like Node) this is the
  default behavior and after parsing the path would become
  `https://example.com/hello`.
- Using `file://` protocol rust and a windows drive letter, rust will DROP the
  hostname when the url being parsed. For instance,
  `file://example.com/c:/hello/there` would become `file://c://hello/there`
