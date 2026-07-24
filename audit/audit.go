// Package audit checks a URL for common security headers and scores the result.
package audit

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Header names one response header and the weight it contributes.
type Header struct {
	Name   string
	Weight int
}

// DefaultHeaders is the ordered rule set used by the CLI.
var DefaultHeaders = []Header{
	{Name: "Strict-Transport-Security", Weight: 2},
	{Name: "Content-Security-Policy", Weight: 2},
	{Name: "X-Content-Type-Options", Weight: 1},
	{Name: "X-Frame-Options", Weight: 1},
	{Name: "Referrer-Policy", Weight: 1},
	{Name: "Permissions-Policy", Weight: 1},
}

// Finding records one rule outcome for a single response.
type Finding struct {
	Header  string `json:"header"`
	Present bool   `json:"present"`
	Weight  int    `json:"weight"`
	Value   string `json:"value,omitempty"`
}

// Result is the scored outcome for one URL.
type Result struct {
	URL      string    `json:"url"`
	Status   int       `json:"status"`
	Score    int       `json:"score"`
	MaxScore int       `json:"max_score"`
	Findings []Finding `json:"findings"`
}

// Pass reports whether the result meets the given minimum score.
func (r Result) Pass(minScore int) bool {
	return r.Score >= minScore
}

// MaxScore totals the weights of the supplied rules.
func MaxScore(rules []Header) int {
	total := 0
	for _, rule := range rules {
		total += rule.Weight
	}
	return total
}

// Audit fetches rawURL and scores the security headers it returns. The body is
// drained but not stored, so large pages do not inflate memory use.
func Audit(client *http.Client, rawURL string, rules []Header) (Result, error) {
	request, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return Result{}, fmt.Errorf("build request for %s: %w", rawURL, err)
	}
	response, err := client.Do(request)
	if err != nil {
		return Result{}, fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, io.LimitReader(response.Body, 8192)); err != nil {
		return Result{}, fmt.Errorf("drain %s: %w", rawURL, err)
	}
	result := Result{URL: rawURL, Status: response.StatusCode, MaxScore: MaxScore(rules)}
	for _, rule := range rules {
		value := strings.TrimSpace(response.Header.Get(rule.Name))
		present := value != ""
		if present {
			result.Score += rule.Weight
		}
		result.Findings = append(result.Findings, Finding{
			Header:  rule.Name,
			Present: present,
			Weight:  rule.Weight,
			Value:   value,
		})
	}
	return result, nil
}
