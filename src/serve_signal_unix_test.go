//go:build unix

package main

import (
	"bytes"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestServeSignal checks that serve, run as its own process, stops on SIGINT and on SIGTERM,
// logs serve.stop and exits 0.
func TestServeSignal(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	caDir := srvMakeCA(t, "")
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		port := srvFreePort(t)
		cmd := exec.Command(exe, "serve", "--ca-dir", caDir, "--port", strconv.Itoa(port))
		cmd.Env = append(os.Environ(), "SIMPLE_CA_TEST_MAIN=1", "SIMPLE_CA_DIR=", "SIMPLE_CA_TLS_CERT=",
			"SIMPLE_CA_TLS_KEY=", "SIMPLE_CA_KEY_PASSWORD=", "SIMPLE_CA_KEY_PASSWORD_FILE=", "JOURNAL_STREAM=")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()

		// serve answers before it gets the signal.
		origin := "http://localhost:" + strconv.Itoa(port) + "/"
		deadline := time.Now().Add(10 * time.Second)
		for {
			if resp, err := http.Get(origin); err == nil {
				resp.Body.Close()
				break
			}
			if time.Now().After(deadline) {
				cmd.Process.Kill()
				t.Fatalf("%v: serve does not answer at %s", sig, origin)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := cmd.Process.Signal(sig); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-exited:
			if err != nil || !strings.Contains(stderr.String(), "serve.stop") {
				t.Errorf("%v: serve exited with %v and stderr\n%s\nwant exit 0 and serve.stop", sig, err, stderr.String())
			}
		case <-time.After(shutdownWait + 10*time.Second):
			cmd.Process.Kill()
			t.Errorf("%v: serve did not stop", sig)
		}
	}
}
