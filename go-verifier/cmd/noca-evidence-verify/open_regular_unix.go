//go:build linux || darwin

package main

import (
	"fmt"
	"os"
	"syscall"
)

// openRegularInput opens only the final path component, without following a
// symlink. O_NONBLOCK prevents a FIFO from hanging the verifier before its
// file type can be checked. Parent-directory trust remains an operator
// responsibility.
func openRegularInput(path string) (*os.File, error) {
	fd, err := syscall.Open(
		path,
		syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK,
		0,
	)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("could not wrap input file descriptor")
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("input path must refer to a regular file")
	}
	return file, nil
}
