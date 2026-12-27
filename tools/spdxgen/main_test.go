package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLatestTag(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/releases/latest", http.RedirectHandler("/releases/tag/v3.29.0", http.StatusFound))
	mux.HandleFunc("/releases/tag/v3.29.0", func(http.ResponseWriter, *http.Request) {})
	// GitHub sends a repository without releases to the list of them.
	mux.Handle("/none/latest", http.RedirectHandler("/releases", http.StatusFound))
	mux.HandleFunc("/releases", func(http.ResponseWriter, *http.Request) {})
	server := httptest.NewServer(mux)
	defer server.Close()

	tag, err := latestTag(server.Client(), server.URL+"/releases/latest")
	if err != nil || tag != "v3.29.0" {
		t.Errorf("latestTag = %q, %v; want v3.29.0", tag, err)
	}
	for _, path := range []string{"/none/latest", "/missing"} {
		if tag, err := latestTag(server.Client(), server.URL+path); err == nil {
			t.Errorf("latestTag(%s) = %q, want an error", path, tag)
		}
	}
}
