# Tests

Unit tests live next to packages under `internal/`.

This directory is reserved for integration/end-to-end fixtures and future black-box tests.

Recommended checks:

```bash
go test ./...
go vet ./...
gofmt -l .
```
