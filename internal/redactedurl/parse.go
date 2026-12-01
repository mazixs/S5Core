// Package redactedurl parses endpoints without including the input in diagnostics.
package redactedurl

import "net/url"

// Parse works like url.Parse and preserves its error for errors.As.
func Parse(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, parseError{err}
	}
	return u, nil
}

type parseError struct{ cause error }

func (e parseError) Error() string { return "invalid URL" }
func (e parseError) Unwrap() error { return e.cause }
