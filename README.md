# Furl

Furl is a multithreaded, differential-guided fuzzer that uses entropic power scheduling. The goal of this research was to find differences in how URL parsers in different programming languages handle the same input.

This matters because user input often passes through several services, while validation may only happen in the external-facing service. If the service validating the input uses a different language or URL parser than the service making the actual request, differences in how they interpret the URL can lead to security issues such as SSRF.

## Findings

For information about the findings, visit <https://furl.aigic8.com>.

## Fuzzer Design and References

### Power Scheduling

The power scheduling is *very heavily* inspired by Böhme et al. in
[_Boosting Fuzzer Efficiency: An Information Theoretic Perspective_](https://mboehme.github.io/paper/FSE20.Entropy.pdf).
Their implementation uses code coverage to guide the fuzzer, whereas Furl (as a differential fuzzer) uses
differences among URL parsers. In very simplified terms, A seed's energy value
is calculated primarily from the URL segments in which the parsers disagree and
the rarity of those disagreements. For example, suppose the corpus contains
10,000 differences in the `path` segment but only 10 in the `host` segment. A
seed (input) that produces a `host` difference is considered more valuable than
one that produces a `path` difference, so it has a greater chance of being
selected for next iterations.

### Mutations

Furl applies the following mutations at random character boundaries:

- Insert a URL-encoded special character.
- Insert a random Unicode character.
- Insert a special character, such as a URL delimiter, whitespace character,
  null byte, or line break.
- Insert an enclosed alphanumeric Unicode character.
- Insert a character from the halfwidth and fullwidth Unicode forms.
- Insert a character from the `NKFC` character set defined by the mutator.
- Insert a Windows drive segment, such as `c:/`.
- Insert a sequence of two or three special characters.
- Delete a range of up to 16 characters.
- Replace a character with a random Unicode character.
- Replace a character with a special character.
- URL-encode a randomly selected, nonempty range of characters.

### References

The following references were used in this project:

- [Boosting Fuzzer Efficiency: An Information Theoretic Perspective](https://mboehme.github.io/paper/FSE20.Entropy.pdf). (power scheduler)
- [The Fuzzing Book](https://www.fuzzingbook.org/) (structure of the code)
- [Source code of libFuzzer](https://llvm.org/docs/LibFuzzer.html) (power scheduler)
- [Lost in the Translation, a Black Hat talk](https://youtu.be/ETB2w-f3pM4?si=_mh6jm33h5UavsLl) (mutatation functions)
- [Shazzer](https://shazzer.co.uk/) (mutation functions)
