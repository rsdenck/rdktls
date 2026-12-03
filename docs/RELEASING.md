# Releasing rdktls

## Identity and Tooling Policy

Per project policy:

- **Git identity**: use only `rsdenck | piptr@protonmail.com`
- **GitHub operations**: use `gh` CLI
- **Version format**: SemVer tags `vMAJOR.MINOR.PATCH`

## Configure Git Identity

```bash
git config user.name "rsdenck"
git config user.email "piptr@protonmail.com"
```

## Release Steps

1. Ensure CI is green on main.
2. Update version/changelog as needed.
3. Create a semver tag:
   ```bash
   git tag -a v0.1.0 -m "v0.1.0"
   git push origin v0.1.0
   ```
4. GitHub Actions `release.yml` builds cross-platform artifacts, generates `SHA256SUMS`, and publishes a GitHub Release via `gh`.
5. Verify artifacts and checksums:

   ```bash
   gh release view v0.1.0
   sha256sum -c SHA256SUMS
   ```

## Security Checks Before Release

- `go test ./...`
- `go vet ./...`
- `govulncheck ./...`
- `gofmt -l .` clean
- Review dependency and workflow changes
- Confirm no secrets in repo/logs
