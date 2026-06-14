# Furl

URL fuzzer

## Tasks

- [ ] make it multithreaded by separately running the application and putting
      the result in number based files
- [x] add mutators
- [ ] after some time get the important data from the first instance with
      important seeds and run the second instance
- [ ] add testing url parsed with base string (url decode the path infinite
      times)
- [x] test with api endpoints instead of executing the app each time, it would
      be much faster in languages like Node.js and Python
