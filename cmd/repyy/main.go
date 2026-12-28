package main

import (
	"fmt"
	"os"

	"github.com/Kevin-Umali/repyy/internal/app"
	"github.com/Kevin-Umali/repyy/internal/redact"
)

const developmentVersion = "0.10.2" // x-release-please-version

var version = developmentVersion + "-dev"

func main() {
	code, err := app.Run(os.Args[1:], os.Stdout, os.Stderr, version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "repyy: %s\n", redact.Lines(err.Error()))
	}
	os.Exit(code)
}
