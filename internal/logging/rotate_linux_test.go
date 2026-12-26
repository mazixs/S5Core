package logging

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRotationDoesNotBlockOnPipes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.log")
	f, err := OpenRotating(FileOptions{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	rejectPipe := func(pipe string, attempt func() error) {
		t.Helper()
		if err := unix.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- attempt() }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("named pipe accepted as a log file")
			}
		case <-time.After(2 * time.Second):
			// Release a blocked writer before cleanup if the regression returns.
			fd, err := unix.Open(pipe, unix.O_RDWR|unix.O_NONBLOCK, 0)
			if err == nil {
				<-done
				unix.Close(fd)
			}
			t.Fatal("blocked opening a named pipe")
		}
		if err := os.Remove(pipe); err != nil {
			t.Fatal(err)
		}
	}
	rejectPipe(path, f.Reopen)
	if _, err := f.Write([]byte("next\n")); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "next\n" {
		t.Fatalf("recovered file %q, %v", data, err)
	}
	rejectPipe(path+".gz.tmp", func() error { return gzipFile(path, 0o600) })
	if err := gzipFile(path, 0o600); err != nil {
		t.Fatal(err)
	}
}
