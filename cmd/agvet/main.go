package main

import (
	"os"

	"github.com/ossamartinaaron09-ui/agvet/internal/cli"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	fi, err := os.Stdout.Stat()
	isTTY := err == nil && (fi.Mode()&os.ModeCharDevice) != 0

	code := cli.Execute(os.Args[1:], os.Stdout, os.Stderr, isTTY, cli.BuildInfo{
		Version: version,
		Commit:  commit,
		Date:    date,
	})
	os.Exit(code)
}
