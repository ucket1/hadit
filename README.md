# hadit

hadit reads a file of URLs, requests each one, and scores the security headers on the response. Scores are weighted, so the number reflects coverage rather than a raw count of headers.

Six headers are checked: Strict-Transport-Security and Content-Security-Policy weigh two points each, while X-Content-Type-Options, X-Frame-Options, Referrer-Policy and Permissions-Policy weigh one. The default passing score is 3.

	go run . urls.txt --min-score 3

Output is a JSON report on stdout. The process exits 0 when every URL passes, 2 when any URL falls below the threshold, and 1 on a usage or transport error. Run `go test ./...` for the suite.
