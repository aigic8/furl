package main

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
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

type successResult struct {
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

func parse(rawURL string) (successResult, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return successResult{}, err
	}

	password, _ := parsed.User.Password()
	return successResult{URL: encodeParserURL(parserURL{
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

func main() {
	var result any
	if len(os.Args) < 2 {
		result = failureResult{Error: "missing URL argument"}
	} else {
		URLStr, err := base64.StdEncoding.DecodeString(os.Args[1])
		if err != nil {
			result = failureResult{Error: "bad base64"}
		}
		{
			if parsed, err := parse(string(URLStr)); err != nil {
				result = failureResult{Error: err.Error()}
			} else {
				result = parsed
			}
		}
	}

	// Returning from main keeps parser failures distinct from application crashes.
	_ = json.NewEncoder(os.Stdout).Encode(result)
}
