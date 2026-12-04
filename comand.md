# rdktls CLI: Fix Scan Argument Parsing

Repository: https://github.com/rsdenck/rdktls

Perform a targeted investigation and correction of the `rdktls scan` command argument parser.

Do not rewrite the CLI architecture without first understanding the existing implementation.

## 1. Current problems

The following commands currently fail:

```bash
rdktls scan
rdktls scan denck.pro
rdktls scan denck.pro --port 443
```

The error is:

```text
scan: --domain is required
```

The following commands currently work:

```bash
rdktls scan --domain denck.pro
rdktls scan --domain denck.pro --port 443
```

## 2. Required behavior

Implement support for both positional and named domain arguments.

All these commands must work:

```bash
rdktls scan denck.pro
rdktls scan denck.pro --port 443
rdktls scan denck.pro --servername denck.pro
rdktls scan --domain denck.pro
rdktls scan --domain denck.pro --port 443
rdktls scan --domain denck.pro --servername denck.pro
rdktls scan --domain denck.pro --engine native
rdktls scan --domain denck.pro --engine openssl
rdktls scan --domain denck.pro --engine wolfssl
```

Argument ordering must not matter.

## 3. Missing domain behavior

When the user executes:

```bash
rdktls scan
```

Display:

```text
Error: target domain is required.

Usage:
  rdktls scan <domain> [options]
  rdktls scan --domain <domain> [options]

Examples:
  rdktls scan denck.pro
  rdktls scan denck.pro --port 443
  rdktls scan --domain denck.pro --engine native
```

Return a non-zero exit code.

Do not silently exit without output.

## 4. Argument validation

Implement:

- Positional domain detection.
- Named `--domain` support.
- Default port 443.
- Explicit port validation.
- Default SNI based on the target domain.
- Explicit `--servername` support.
- Engine validation.
- Invalid domain handling.
- Missing flag value handling.
- Duplicate domain detection.
- Conflicting positional and named domain detection.

If both positional and named domains are provided with different values, return a clear error instead of silently choosing one.

Do not break existing global flags or commands.

## 5. Interactive CLI compatibility

Running:

```bash
rdktls
```

Must preserve the existing interactive menu behavior.

Do not confuse the root interactive menu with:

```bash
rdktls scan
```

The scan command must not unexpectedly launch the root menu.

## 6. Automated tests

Add regression tests for every supported syntax.

Test:

- No domain.
- Positional domain.
- Named domain.
- Positional domain with port.
- Named domain with port.
- Positional domain with SNI.
- Named domain with SNI.
- Different argument ordering.
- Invalid port.
- Invalid domain.
- Missing domain flag value.
- Conflicting domains.
- Invalid engine.
- Existing global options.

Use unit tests for argument parsing. Do not require external Internet access to validate the parser.

## 7. Final validation

Run:

```bash
gofmt -w .
go vet ./...
go test ./...
go test -race ./...
go build ./...
```

Run the actual CLI commands and demonstrate their expected behavior.

Do not modify TLS negotiation, certificate validation or PQC detection as part of this targeted correction unless a directly related bug is discovered.

Do not create a release or publish a new version.

## 8. Completion criteria

The task is complete only when:

- `rdktls scan denck.pro` works.
- `rdktls scan denck.pro --port 443` works.
- `rdktls scan --domain denck.pro` continues working.
- `rdktls scan` displays useful usage information.
- Invalid arguments return meaningful errors.
- All regression tests pass.
- Existing CLI commands remain functional.

Report the modified files, tests and actual execution results.
