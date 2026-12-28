package app

import (
	"github.com/Kevin-Umali/repyy/internal/output"
	"github.com/Kevin-Umali/repyy/internal/tui"
	"io"
	"os"
)

func presentationOptions(detail, minSeverity, minConfidence, groupBy, color, outputPath string, writer io.Writer) (output.Options, error) {
	severity, err := parseDisplaySeverity(minSeverity)
	if err != nil {
		return output.Options{}, err
	}
	confidence, err := parseConfidence(minConfidence)
	if err != nil {
		return output.Options{}, err
	}
	_, noColor := os.LookupEnv("NO_COLOR")
	colorEnabled := resolveColorMode(color, outputPath == "" && isTerminalWriter(writer), noColor)
	return output.Options{Detail: detail, MinSeverity: severity, MinConfidence: confidence, GroupBy: groupBy, Color: colorEnabled}, nil
}

func resolveColorMode(mode string, terminal, noColor bool) bool {
	return mode == "always" || mode == "auto" && terminal && !noColor
}

func isTerminalWriter(writer io.Writer) bool {
	file, _ := writer.(*os.File)
	return tui.IsTerminal(file)
}
