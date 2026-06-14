# Furl

URL fuzzer

## Tasks

- [x] make it multithreaded by separately running the application and putting
      the result in number based files
- [x] add mutators
- [x] after some time get the important data from the first instance with
      important seeds and run the second instance
- [ ] add testing url parsed with base string (url decode the path infinite
      times)
- [x] test with api endpoints instead of executing the app each time, it would
      be much faster in languages like Node.js and Python
- [ ] only write on interesting things (to avoid file size growing very high)
- [ ] test with and without url encoding
- [ ] find good seed values
- [ ] implement other languages (python and node.js)
