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
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/simpleca"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/cli"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/oidc"
	"github.com/skoszewski/simple-ca/src/pkg/simpleca/verify"
)

// ---- serve ------------------------------------------------------------------

// serviceStream is the stream of the records of serve when the Windows service control manager
// runs it, the Event Log; nil otherwise.
var serviceStream func(line string, pairs [][2]string, level slog.Level) error

/*
runServe runs serve until it fails, or until SIGINT (Ctrl-C) or SIGTERM stops it; the first signal
stops it as runServeContext does, and a second one during that stop ends the process at once. As
a Windows service it runs until the service control manager stops it.
*/
func runServe(args []string) error {
	if started, err := runAsService(args, runServeContext); started {
		return err
	}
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
func runServeContext(ctx context.Context, args []string) (err error) {
	fs := cli.NewFlagSet("serve", "",
		"Serves the certificates and CRLs of the root CA of the CA in --ca-dir and of its issuing CAs\n"+
			"over HTTP, with the signing API, ACME and, with --webui, the web pages. Encrypted CA keys need\n"+
			"their password, and an encrypted --tls-key its own.")
	caDir := fs.String("ca-dir", "", "CA `directory`, root or issuing CA")
	address := fs.String("address", "127.0.0.1", "`address` of the interface to listen on; 0.0.0.0 for all interfaces")
	port := fs.Int("port", 8080, "TCP `port` to listen on")
	tlsCert := fs.String("tls-cert", "", "serve HTTPS with the certificate chain in this PEM `file` (default: $SIMPLE_CA_TLS_CERT)")
	tlsKey := fs.String("tls-key", "", "private key of --tls-cert, a PEM `file` (default: $SIMPLE_CA_TLS_KEY)")
	tlsKeyPassFile := fs.String("tls-key-password-file", "", "`file` with the password of an encrypted --tls-key, which is not that of the CA keys\n"+
		"(default: $SIMPLE_CA_TLS_KEY_PASSWORD_FILE; $SIMPLE_CA_TLS_KEY_PASSWORD holds the password itself,\n"+
		"and is not given with a file)")
	cli.KeyPasswordFileFlag(fs)
	site := fs.String("site", "", "the `site` of the guides, the downloads and the apt repository: the directory ./build.py\n"+
		"site --serve wrote, served at /docs/, /downloads/ and /apt/, or the http:// or https://\n"+
		"address of the site on another web server, which the pages link (default: serve.site of\n"+
		"simple-ca.json)")
	logRequests := fs.Bool("request-log", false, "log each request (default: serve.request_log of simple-ca.json)")
	logFile := fs.String("log-file", "", "append the records of serve to this `file` in place of the standard error, the systemd\n"+
		"journal or the Windows Event Log")
	webui := fs.Bool("webui", false, "serve the token page at /tokens/, the certificate page at /certificates/, the\n"+
		"audit page at /audit/ and the secret page at /secrets/")
	var proxies []string
	fs.Func("trusted-proxy", "`address` or prefix of a proxy trusted to name the client in X-Forwarded-For; may be\n"+
		"specified multiple times (default: serve.trusted_proxies of simple-ca.json)", func(s string) error {
		proxies = append(proxies, s)
		return nil
	})
	// An error of the context of the CA is one of serve, which its log takes once it is set up.
	_, given, parseErr := cli.ParseArgs(fs, args, 0, 0)
	if errors.Is(parseErr, flag.ErrHelp) || errors.Is(parseErr, cli.ErrUsage) || errors.Is(parseErr, cli.ErrDescribed) {
		return parseErr
	}
	if *address == "" {
		fmt.Fprintf(fs.Output(), "%s: --address must not be empty; 0.0.0.0 is all interfaces\n", fs.Name())
		fs.Usage()
		return cli.ErrUsage
	}
	// Every record of serve, of its log and the audit, goes to --log-file, else to the Windows
	// Event Log it runs under as a service, else to the systemd journal it runs under, else to
	// stderr, as the lines of TextHandler; so do the lines of the log package.
	simpleca.LogStream = streamStderr
	switch {
	case *logFile != "":
		f, err := os.OpenFile(*logFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
		if err != nil {
			slog.Error("serve.error", "error", err.Error())
			return reportedError{err}
		}
		defer f.Close()
		simpleca.LogStream = func(line string, _ [][2]string, _ slog.Level) error {
			_, err := f.WriteString(line)
			return err
		}
	case serviceStream != nil:
		simpleca.LogStream = serviceStream
	case journalConnected():
		simpleca.LogStream = streamJournal
	}
	slog.SetDefault(slog.New(streamHandler{}))
	log.SetFlags(0)
	log.SetOutput(logWriter{})
	// A failure of serve is a record too, with its time.
	defer func() {
		if err != nil {
			slog.Error("serve.error", "error", err.Error())
			err = reportedError{err}
		}
	}()

	if parseErr != nil {
		return parseErr
	}
	if *tlsCert, *tlsKey, err = resolveTLS(*tlsCert, *tlsKey); err != nil {
		return err
	}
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
	if err := verify.Compatibility(rootDir); err != nil {
		return err
	}
	var keys []string
	for _, id := range simpleca.CAIDs(rootDir) {
		keys = append(keys, filepath.Join(rootDir, id, "ca_key.pem"))
	}
	if err := simpleca.ReadKeyPassword(keys...); err != nil {
		return err
	}
	var tlsPass string
	if *tlsKey != "" {
		if tlsPass, err = simpleca.ReadTLSKeyPassword(*tlsKey, *tlsKeyPassFile); err != nil {
			return err
		}
	}
	if err := oidc.Check(rootDir, cfg); err != nil {
		return err
	}
	// The site is an address with a scheme, else a directory, one of serve.site relative to rootDir.
	siteValue, option := *site, "--site"
	if !given["site"] {
		siteValue, option = cfg.Serve.Site, fmt.Sprintf("serve.site of %q", cfg.Path)
	}
	siteDir, siteURL, siteURLBinaries = "", "", false
	switch {
	case siteValue == "":
	case strings.HasPrefix(siteValue, "http://") || strings.HasPrefix(siteValue, "https://"):
		if u, err := url.Parse(siteValue); err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%s: %q is not an address such as https://simple-ca.example.org/", option, siteValue)
		}
		siteURL = strings.TrimSuffix(siteValue, "/") + "/"
	default:
		if !given["site"] && !filepath.IsAbs(siteValue) {
			siteValue = filepath.Join(rootDir, siteValue)
		}
		if info, err := os.Stat(siteValue); err != nil || !info.IsDir() {
			return fmt.Errorf("%s: %q is not a directory", option, siteValue)
		}
		if _, err := os.Stat(filepath.Join(siteValue, "docs", "index.html")); err != nil {
			return fmt.Errorf("%s: %q is not a site of ./build.py site --serve", option, siteValue)
		}
		siteDir = siteValue
	}
	option = "--trusted-proxy"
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

	mux := newServeMux(rootDir, *webui)
	var purging sync.WaitGroup
	purge, endPurge := context.WithCancel(ctx)
	defer endPurge()
	err = runHTTPServer(ctx, mux, *address, *port, *tlsCert, *tlsKey, tlsPass, func(origin string) {
		slog.Info("serve.start", "version", version(), "root", rootDir, "origin", origin, "request_log", requestLog)
		pages := [][2]string{{"index", "/"}}
		if *webui {
			pages = append(pages, [2]string{"tokens", tokensPath}, [2]string{"certificates", certsPath},
				[2]string{"secrets", secretsPath}, [2]string{"audit", auditPagePath})
		}
		pages = append(pages, [2]string{"help", helpPath})
		for _, p := range pages {
			slog.Info("serve.page", "page", p[0], "url", origin+p[1])
		}
		// The pages of the site, those of the downloads and the apt repository when it has them.
		if siteURL != "" {
			var err error
			if siteURLBinaries, err = checkSiteURL(); err != nil {
				slog.Warn("serve.warning", "message", "could not learn whether the site has the downloads", "error", err.Error())
			}
		}
		binaries := siteHasBinaries() || siteURLBinaries
		for _, p := range [][2]string{{"docs", docsPath}, {"downloads", downloadsPath}, {"apt", aptPath}} {
			switch {
			case p[1] != docsPath && !binaries:
			case siteDir != "":
				slog.Info("serve.page", "page", p[0], "url", origin+p[1])
			case siteURL != "":
				slog.Info("serve.page", "page", p[0], "url", siteLink(p[1]))
			}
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
