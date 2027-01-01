//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "opal-guest runs only as the Linux lab init process")
	os.Exit(2)
}
