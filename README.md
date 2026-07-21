# hadit

hadit reads a file of URLs, requests each one, and scores the security headers on the response. Scores are weighted, so the number reflects coverage rather than a raw count of headers.

	go run . urls.txt --min-score 3

Output is a JSON report on stdout.
