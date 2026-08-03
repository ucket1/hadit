// Command hadit audits the security headers of a list of URLs.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/ucket1/hadit/audit"
)

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "hadit:", err)
		os.Exit(1)
	}
	os.Exit(code)
}

func run(args []string) (int, error) {
	flags := flag.NewFlagSet("hadit", flag.ContinueOnError)
	minScore := flags.Int("min-score", 3, "minimum passing score")
	timeout := flags.Duration("timeout", 10*time.Second, "per-request timeout")
	if err := flags.Parse(args); err != nil {
		return 1, err
	}
	if flags.NArg() != 1 {
		return 1, fmt.Errorf("usage: hadit <urls.txt> [--min-score N] [--timeout D]")
	}

	urls, err := audit.LoadURLs(flags.Arg(0))
	if err != nil {
		return 1, err
	}
	if len(urls) == 0 {
		return 1, fmt.Errorf("no urls found in %s", flags.Arg(0))
	}

	client := &http.Client{Timeout: *timeout}
	report := audit.Report{MinScore: *minScore}
	for _, url := range urls {
		result, err := audit.Audit(client, url, audit.DefaultHeaders)
		if err != nil {
			return 1, err
		}
		if result.Pass(*minScore) {
			report.Passed++
		} else {
			report.Failed++
		}
		report.Results = append(report.Results, result)
	}

	if err := audit.Encode(os.Stdout, report); err != nil {
		return 1, err
	}
	if report.Failed > 0 {
		return 2, nil
	}
	return 0, nil
}
