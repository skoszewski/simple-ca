// MIT License
//
// Copyright (c) 2026 Slawomir Koszewski
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package simpleca

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skoszewski/simple-storage/files"
	"github.com/skoszewski/simple-storage/files/localfs"
)

// lockHolderEnv names the file the test binary opens for writing and holds when TestLockHolder
// runs in it.
const lockHolderEnv = "SIMPLE_CA_TEST_LOCK_FILE"

// setLockWait gives FS a lock wait of wait for the test.
func setLockWait(t *testing.T, wait time.Duration) {
	t.Helper()
	saved := FS
	opts := FileOptions
	opts.LockTimeout = wait
	FS = localfs.NewOS(opts)
	t.Cleanup(func() { FS = saved })
}

// hold opens the file at path for writing, which holds its lock until the file is discarded.
func hold(path string) (files.File, error) {
	return FS.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o644)
}

func TestLockHeldAndDiscarded(t *testing.T) {
	file := filepath.Join(t.TempDir(), CertificatesDBFile)
	setLockWait(t, time.Minute)
	f, err := hold(file)
	if err != nil {
		t.Fatalf("a write: %v", err)
	}
	if b, err := os.ReadFile(file + ".lock"); err != nil || !strings.HasPrefix(string(b), fmt.Sprintf("%d ", os.Getpid())) {
		t.Errorf("lock file: %q, %v, want the PID of the writer first", b, err)
	}
	setLockWait(t, 200*time.Millisecond)
	if _, err := hold(file); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("held by process %d", os.Getpid())) ||
		!strings.Contains(err.Error(), file) {
		t.Errorf("a write while locked: %v, want a lock error naming this process and the file", err)
	}
	if err := f.Discard(); err != nil {
		t.Fatal(err)
	}
	for _, left := range []string{file + ".lock", file + ".tmp", file} {
		if FileExists(left) {
			t.Errorf("%s is left after the discard", left)
		}
	}
}

func TestLockExcludes(t *testing.T) {
	file := filepath.Join(t.TempDir(), CertificatesDBFile)
	setLockWait(t, time.Minute)
	var wg sync.WaitGroup
	var mu sync.Mutex
	held := 0
	for range 8 {
		wg.Go(func() {
			for range 10 {
				f, err := hold(file)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				held++
				if held != 1 {
					t.Errorf("%d holders of the lock", held)
				}
				mu.Unlock()
				time.Sleep(time.Millisecond)
				mu.Lock()
				held--
				mu.Unlock()
				if err := f.Discard(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
}

// TestLockHolder is the process TestLockOfKilledProcess kills; it does nothing on its own.
func TestLockHolder(t *testing.T) {
	file := os.Getenv(lockHolderEnv)
	if file == "" {
		t.Skip("run by TestLockOfKilledProcess")
	}
	if _, err := hold(file); err != nil {
		t.Fatal(err)
	}
	fmt.Println("locked")
	io.Copy(io.Discard, os.Stdin)
}

func TestLockOfKilledProcess(t *testing.T) {
	file := filepath.Join(t.TempDir(), CertificatesDBFile)
	holder := exec.Command(os.Args[0], "-test.run=^TestLockHolder$")
	holder.Env = append(os.Environ(), lockHolderEnv+"="+file)
	stdin, err := holder.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	defer holder.Process.Kill()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "locked\n" {
		t.Fatalf("the holder printed %q, %v", line, err)
	}
	setLockWait(t, 200*time.Millisecond)
	if _, err := hold(file); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("held by process %d", holder.Process.Pid)) {
		t.Fatalf("a write while another process holds the lock: %v", err)
	}
	if err := holder.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	holder.Wait()
	if !FileExists(file + ".lock") {
		t.Fatal("the killed process left no lock file")
	}
	f, err := hold(file)
	if err != nil {
		t.Fatalf("a write after the holder was killed: %v", err)
	}
	if err := f.Discard(); err != nil {
		t.Fatal(err)
	}
}

func TestLockInMissingDirectory(t *testing.T) {
	start := time.Now()
	if _, err := hold(filepath.Join(t.TempDir(), "missing", CertificatesDBFile)); err == nil {
		t.Fatal("a write in a missing directory succeeded")
	}
	if time.Since(start) >= FileOptions.LockTimeout {
		t.Error("a write in a missing directory waited for the lock")
	}
}
