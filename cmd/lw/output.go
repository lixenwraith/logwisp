package main

import (
	"fmt"
	"os"
)

// quiet silences Error, set once before lw's goroutines start
var quiet bool

func InitOutputHandler(q bool) { quiet = q }

// Error writes a notice to stderr unless quiet
func Error(format string, args ...any) {
	if !quiet {
		fmt.Fprintf(os.Stderr, format, args...)
	}
}

// FatalError writes to stderr, quiet or not: why lw exits is neither its log
// nor a notice. It exits with the given code.
func FatalError(code int, format string, args ...any) {
	fmt.Fprintf(os.Stderr, format, args...)
	os.Exit(code)
}
