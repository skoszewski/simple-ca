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

package main

import (
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunServeLogFile(t *testing.T) {
	srvLogState(t)
	for _, name := range []string{"SIMPLE_CA_TLS_CERT", "SIMPLE_CA_TLS_KEY", "SIMPLE_CA_DIR", "SIMPLE_CA_KEY_PASSWORD",
		"SIMPLE_CA_KEY_PASSWORD_FILE"} {
		t.Setenv(name, "")
	}
	caDir := srvMakeCA(t, "")

	// The records of serve, those of the log package too, are appended to --log-file, not written
	// to stderr, and a service stream is not used.
	oldService := serviceStream
	serviceStream = func(string, [][2]string, slog.Level) error {
		t.Error("the service stream was used with --log-file")
		return nil
	}
	t.Cleanup(func() { serviceStream = oldService })
	logFile := filepath.Join(t.TempDir(), "serve.log")
	if err := os.WriteFile(logFile, []byte("earlier line\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	stderr := srvCaptureStderr(t)
	srvServe(t, stderr, srvFreePort(t), "--ca-dir", caDir, "--address", "localhost", "--log-file", logFile)
	log.Print("a line of the log package")
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatal(err)
		}
		if text := string(b); strings.HasPrefix(text, "earlier line\n") && strings.Contains(text, "event=serve.start") &&
			strings.Contains(text, "a line of the log package") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s after serve started:\n%s\nwant the earlier line kept and the records appended", logFile, b)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if strings.Contains(stderr.String(), "event=serve.start") {
		t.Errorf("stderr:\n%s\nwant no record of serve with --log-file", stderr.String())
	}

	// A file that cannot be opened stops serve.
	if err := run([]string{"serve", "--port", "0", "--ca-dir", caDir, "--log-file", filepath.Dir(logFile)}); err == nil {
		t.Error("serve with a directory as --log-file succeeded, want an error")
	}
}
