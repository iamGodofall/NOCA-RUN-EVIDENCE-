//go:build linux || darwin

package main

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestBoundedFileReadRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Skipf("FIFO creation is unavailable: %v", err)
	}
	if _, err := readBoundedFile(path, maxInput); err == nil {
		t.Fatal("FIFO accepted as a regular evidence input file")
	}
}
