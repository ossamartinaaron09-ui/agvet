# Contributing to agvet

## Development Requirements

- Go 1.27.5+ (see `go.mod`)
- Standard library only (external dependencies require security justification)

## Running Checks

Run unit tests, race detector, and vet sequentially:

```sh
go test -race ./...
go vet ./...
```

Run fuzz targets for state config and Markdown scanners:

```sh
go test ./internal/scanner/state -fuzz=FuzzStateConfigParser -fuzztime=15s
go test ./internal/scanner/supplychain -fuzz=FuzzMarkdownScanner -fuzztime=15s
```

Run the dogfood check against the repository:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/agvet ./cmd/agvet
./bin/agvet scan . --strict
```

## Pull Requests

- Keep changes scoped to one feature or fix.
- Add unit tests for every new rule or edge case.
- Never commit real tokens, `.env` files, or local filesystem paths in fixtures or golden files.
