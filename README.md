# Furl

URL fuzzer

## Tasks

- [x] make it multithreaded by separately running the application and putting
      the result in number based files
- [x] add mutators
- [x] after some time get the important data from the first instance with
      important seeds and run the second instance
- [x] test with api endpoints instead of executing the app each time, it would
      be much faster in languages like Node.js and Python
- [x] only write on interesting things (to avoid file size growing very high)
- [x] add logging to fuzzers for finding potential bugs in the app
- [ ] implement other languages (python and node.js)
- [ ] find good seed values
- [ ] fuzz with and without url encoding
- [ ] add fuzzing url parsed with base string (url decode the path infinite
      times)
