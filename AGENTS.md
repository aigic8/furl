# Furl Project

This project is a rust based differential fuzzer for finding differences in
different url implementations.

## Project Structure

- `src/fuzzer`: the main fuzzer application
- `src/fuzzer/mutator`: mutator of the fuzzer
- `src/fuzzer/parsers`: functions for running url parsers in different languages
- `src/fuzzer/scheduler`: the power scheduler in the fuzzer that assigns energy
  to seeds
- `subApps`: directory for applications built in different programming languages
- `subApps/bin`: binary files for compiled applications
- `justfile`: helper commands in just
