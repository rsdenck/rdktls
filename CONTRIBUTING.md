# Contributing to rdktls

## Development

Requirements:
- Go (see `go.mod` for minimum version)
- Git
- GitHub CLI (`gh`) for release operations

## Local checks

```bash
gofmt -l .
go vet ./...
go test ./...
go test -race ./...
go build ./...
./scripts/check-docs.sh
```

## Pull requests

- Keep changes focused and documented.
- Add or update tests for bug fixes and behavior changes.
- Do not disable tests, linters, or security checks to hide failures.
- Do not commit secrets, tokens, or personal credentials.
- Never use the Unicode em dash character (U+2014) in Markdown files.

## Security

Report vulnerabilities privately to maintainers through GitHub security channels when available. Do not publish exploit details before a fix is available.
