package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

type parserURL struct {
	Scheme   string `json:"scheme"`
	Username string `json:"username"`
	Password string `json:"password"`
	Host     string `json:"host"`
	Port     string `json:"port"`
	Path     string `json:"path"`
	Query    string `json:"query"`
	Fragment string `json:"fragment"`
}

type SuccessRespond struct {
	URL parserURL `json:"url"`
}

type failureResult struct {
	Error string `json:"error"`
}

func encodeParserURL(parsed parserURL) parserURL {
	encode := func(value string) string {
		return base64.StdEncoding.EncodeToString([]byte(value))
	}

	return parserURL{
		Scheme:   encode(parsed.Scheme),
		Username: encode(parsed.Username),
		Password: encode(parsed.Password),
		Host:     encode(parsed.Host),
		Port:     encode(parsed.Port),
		Path:     encode(parsed.Path),
		Query:    encode(parsed.Query),
		Fragment: encode(parsed.Fragment),
	}
}

func parse(rawURL string) (SuccessRespond, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return SuccessRespond{}, err
	}

	password, _ := parsed.User.Password()
	return SuccessRespond{URL: encodeParserURL(parserURL{
		Scheme:   parsed.Scheme,
		Username: parsed.User.Username(),
		Password: password,
		Host:     parsed.Hostname(),
		Port:     parsed.Port(),
		Path:     parsed.EscapedPath(),
		Query:    parsed.RawQuery,
		Fragment: parsed.Fragment,
	})}, nil
}

func handler(w http.ResponseWriter, r *http.Request) {
	URLb64Bytes, err := io.ReadAll(r.Body)
	if err != nil {
		errRespond(w, fmt.Sprintf("could not read the body: %v", err), http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	URLb64Str := strings.TrimSpace(string(URLb64Bytes))
	if URLb64Str == "" {
		errRespond(w, "empty url in request body", http.StatusBadRequest)
		return
	}

	URLBytes, err := base64.StdEncoding.DecodeString(URLb64Str)
	if err != nil {
		errRespond(w, fmt.Sprintf("could not decode url string from base64: %v", err), http.StatusBadRequest)
		return
	}

	respond, err := parse(string(URLBytes))
	if err != nil {
		errRespond(w, fmt.Sprintf("parsing url: %v", err), http.StatusInternalServerError)
		return
	} else {
		successRespond(w, respond)
	}
}

func successRespond(w http.ResponseWriter, respond SuccessRespond) {
	// TODO: error handling
	successRespondBytes, _ := json.Marshal(respond)
	w.WriteHeader(http.StatusOK)
	w.Write(successRespondBytes)
}

func errRespond(w http.ResponseWriter, err string, status int) {
	// TODO: error handling
	errJsonBytes, _ := json.Marshal(failureResult{Error: err})
	w.WriteHeader(status)
	w.Write(errJsonBytes)
}

func main() {
	if len(os.Args) < 2 {
		panic("run url argument is required")
	}
	URLRunArg := os.Args[1]

	http.HandleFunc("/fuzz", handler)
	if err := http.ListenAndServe(URLRunArg, nil); err != nil {
		panic(fmt.Sprintf("error running the server: %v", err))
	}
}
