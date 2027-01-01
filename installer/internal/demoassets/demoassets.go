package demoassets

import (
	"embed"
	"os"
	"path/filepath"
)

//go:embed fixture/*
var fixture embed.FS

// Write copies the harmless synthetic demo package into dir.
func Write(dir string) error {
	entries, err := fixture.ReadDir("fixture")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		data, err := fixture.ReadFile("fixture/" + e.Name())
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}
