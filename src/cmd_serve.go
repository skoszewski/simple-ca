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
	"context"
	"fmt"
	"log"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/oidc"
)

// ---- serve ------------------------------------------------------------------

/*
runServe runs serve until it fails, or until SIGINT (Ctrl-C) or SIGTERM stops it; the first signal
stops it as runServeContext does, and a second one during that stop ends the process at once.
*/
func runServe(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, func() { stop() })
	return runServeContext(ctx, args)
}

/*
runServeContext runs serve with args until it fails or ctx is done; then it stops accepting
connections, waits for the requests in progress, the ACME validations and a purge of the expired
tokens, and returns nil.
*/
func runServeContext(ctx context.Context, args []string) error {
	fs := cli.NewFlagSet("serve", "",
		"Serves the certificates and CRLs of the root CA of the CA in --ca-dir and of its issuing CAs\n"+
			"over HTTP, with the signing API, ACME and, with --webui, the web pages. Encrypted CA keys need\n"+
			"their passphrase.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	address := fs.String("address", "127.0.0.1", "`address` of the interface to listen on; 0.0.0.0 for all interfaces")
	port := fs.Int("port", 8080, "TCP `port` to listen on")
	tlsCert := fs.String("tls-cert", "", "serve HTTPS with the certificate chain in this PEM `file` (default: $SIMPLE_CA_TLS_CERT)")
	tlsKey := fs.String("tls-key", "", "private key of --tls-cert, a PEM `file` (default: $SIMPLE_CA_TLS_KEY)")
	docs := fs.Bool("docs", false, "serve the guides of simple-ca at /docs/")
	downloads := fs.String("downloads", "", "serve the files of this `directory` with a matching NAME.sha256 at /downloads/")
	packages := fs.String("packages", "", "serve this apt repository `directory` at /apt/")
	logRequests := fs.Bool("request-log", false, "log each request (default: serve.request_log of simple-ca.json)")
	webui := fs.Bool("webui", false, "serve the token page at /tokens/, the certificate page at /certificates/, the\n"+
		"audit page at /audit/ and the secret page at /secrets/")
	var proxies []string
	fs.Func("trusted-proxy", "`address` or prefix of a proxy trusted to name the client in X-Forwarded-For; may be\n"+
		"specified multiple times (default: serve.trusted_proxies of simple-ca.json)", func(s string) error {
		proxies = append(proxies, s)
		return nil
	})
	_, given, err := cli.ParseArgs(fs, args, 0, 0)
	if err != nil {
		return err
	}
	if *address == "" {
		fmt.Fprintf(fs.Output(), "%s: --address must not be empty; 0.0.0.0 is all interfaces\n", fs.Name())
		fs.Usage()
		return cli.ErrUsage
	}
	if *tlsCert, *tlsKey, err = resolveTLS(*tlsCert, *tlsKey); err != nil {
		return err
	}
	for option, dir := range map[string]string{"--downloads": *downloads, "--packages": *packages} {
		if info, err := os.Stat(dir); dir != "" && (err != nil || !info.IsDir()) {
			return fmt.Errorf("%s: %q is not a directory", option, dir)
		}
	}
	downloadsDir, packagesDir = *downloads, *packages
	dir := cli.ResolveCADir(*caDir)
	if err := simpleca.CheckOperable(dir); err != nil {
		return err
	}
	rootDir, _, err := simpleca.LocateCA(dir)
	if err != nil {
		return err
	}
	cfg, err := simpleca.LoadConfig(rootDir)
	if err != nil {
		return err
	}
	var keys []string
	if *tlsKey != "" {
		keys = append(keys, *tlsKey)
	}
	for _, id := range simpleca.CAIDs(rootDir) {
		if _, err := loadTheme(filepath.Join(rootDir, id)); err != nil {
			return err
		}
		keys = append(keys, filepath.Join(rootDir, id, "ca_key.pem"))
	}
	if err := simpleca.ReadKeyPassphrase(keys...); err != nil {
		return err
	}
	if err := oidc.Check(rootDir, cfg); err != nil {
		return err
	}
	if *docs {
		if _, err := docsPages(docsSite); err != nil {
			return fmt.Errorf("--docs: %w", err)
		}
	}
	option := "--trusted-proxy"
	if !given["trusted-proxy"] {
		proxies, option = cfg.Serve.TrustedProxies, fmt.Sprintf("serve.trusted_proxies of %q", cfg.Path)
	}
	for _, s := range proxies {
		prefix, ok := simpleca.ParsePrefix(s)
		if !ok {
			return fmt.Errorf("%s: %q is not an IP address or a prefix such as 10.0.0.0/8", option, s)
		}
		trustedProxies = append(trustedProxies, prefix)
	}
	var kept time.Duration
	if cfg.Tokens.KeepExpired != "" {
		if kept, err = simpleca.ParseDuration(cfg.Tokens.KeepExpired); err != nil {
			return fmt.Errorf("tokens.keep_expired of %q: %w", cfg.Path, err)
		}
	}
	requestLog = cfg.Serve.RequestLog
	if given["request-log"] {
		requestLog = *logRequests
	}

	// Every record of serve, of its log and the audit, goes to the systemd journal it runs under,
	// else to stderr, as the lines of TextHandler; so do the lines of the log package.
	simpleca.LogStream = streamStderr
	if journalConnected() {
		simpleca.LogStream = streamJournal
	}
	slog.SetDefault(slog.New(streamHandler{}))
	log.SetFlags(0)
	log.SetOutput(logWriter{})

	mux := newServeMux(rootDir, *docs, *webui)
	var purging sync.WaitGroup
	purge, endPurge := context.WithCancel(ctx)
	defer endPurge()
	err = runHTTPServer(ctx, mux, *address, *port, *tlsCert, *tlsKey, func(origin string) {
		slog.Info("serve.start", "version", version(), "root", rootDir, "origin", origin, "request_log", requestLog)
		pages := [][2]string{{"index", "/"}}
		if *webui {
			pages = append(pages, [2]string{"tokens", tokensPath}, [2]string{"certificates", certsPath},
				[2]string{"secrets", secretsPath}, [2]string{"audit", auditPagePath})
		}
		pages = append(pages, [2]string{"help", helpPath})
		if *docs {
			pages = append(pages, [2]string{"docs", docsPath})
		}
		if downloadsDir != "" {
			pages = append(pages, [2]string{"downloads", downloadsPath})
		}
		if packagesDir != "" {
			pages = append(pages, [2]string{"apt", aptPath})
		}
		for _, p := range pages {
			slog.Info("serve.page", "page", p[0], "url", origin+p[1])
		}
		if *webui {
			if ip, err := netip.ParseAddr(*address); *tlsCert == "" && (err != nil || !ip.IsLoopback()) {
				slog.Warn("serve.warning", "message", "the pages are served over plain HTTP beyond this machine; "+
					"their tokens can be read on the network")
			}
		}

		// With tokens.keep_expired, the tokens of the root CA and its issuing CAs expired for
		// longer are removed on start and every tokensPurgeInterval.
		if cfg.Tokens.KeepExpired == "" {
			return
		}
		purging.Go(func() {
			for {
				for _, id := range simpleca.CAIDs(rootDir) {
					d := filepath.Join(rootDir, id)
					n, err := purgeTokens(d, kept)
					if err != nil {
						slog.Error("serve.error", "message", "could not remove the expired tokens", "dir", d, "error", err.Error())
					} else if n > 0 {
						simpleca.Audit(d, "token.purge", "count", n, "via", "serve")
					}
				}
				select {
				case <-purge.Done():
					return
				case <-time.After(tokensPurgeInterval):
				}
			}
		})
	})

	// The work started by the requests and the purge of the tokens finish before serve returns.
	endPurge()
	purging.Wait()
	mux.acme.Wait()
	if err != nil {
		return err
	}
	slog.Info("serve.stop", "root", rootDir, "cause", context.Cause(ctx).Error())
	return nil
}
