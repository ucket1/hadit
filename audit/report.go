package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Report is the document written by the CLI after every URL is audited.
type Report struct {
	MinScore int      `json:"min_score"`
	Passed   int      `json:"passed"`
	Failed   int      `json:"failed"`
	Results  []Result `json:"results"`
}

// LoadURLs reads one URL per line, skipping blank lines and comment lines.
func LoadURLs(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()

	var urls []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return urls, nil
}

// Encode writes the report as indented JSON.
func Encode(w io.Writer, report Report) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("encode report: %w", err)
	}
	return nil
}

// Summarize returns a single-line verdict for one result.
func Summarize(result Result, minScore int) string {
	verdict := "fail"
	if result.Pass(minScore) {
		verdict = "pass"
	}
	return fmt.Sprintf("%s %d/%d %s", verdict, result.Score, result.MaxScore, result.URL)
}
