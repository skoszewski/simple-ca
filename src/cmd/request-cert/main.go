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

// Command request-cert requests a server certificate from the signing API of simple-ca serve, or
// the user certificate of an OIDC user signed in at the OIDC provider of serve.
package main

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/client"
	"github.com/skoszewski/simple-ca/src/pkg/keytype"
	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

// buildVersion is the version a release build is given at link time with
// -ldflags "-X main.buildVersion=...", empty otherwise.
var buildVersion string

// errUsage reports wrong arguments, after the usage has been printed.
var errUsage = errors.New("usage")

// reasonKeyCompromise is the reason keyCompromise of a revocation (RFC 5280, 5.3.1).
const reasonKeyCompromise = 1

// readKey returns the private key in the file path, PKCS#8, PKCS#1 or SEC 1 in PEM, or an error of
// os.ErrNotExist when there is no such file.
func readKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		var key any
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%q: %w", path, err)
		}
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
	}
	return nil, fmt.Errorf("%q holds no unencrypted private key", path)
}

// currentCert returns the certificate of the files prefix_cert.pem, prefix_chain.pem and
// prefix_key.pem, or nil when a new one is needed: when a file is missing or unreadable, the key or
// the chain is not that of the certificate, a third of its validity or less is left, or its key is
// not of keyType, unless that is empty. With a request, which a sign-in has not, a new one is also
// needed when the certificate has another CN, other DNS names or another validity than days, and
// when the CA at caURL has not signed it or has revoked it.
//
// A certificate revoked for key compromise is an error without force, which a new key needs.
func currentCert(prefix, keyType, caURL string, request *x509.CertificateRequest, days int, force bool) (*x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(prefix+"_cert.pem", prefix+"_key.pem")
	if err != nil {
		return nil, nil
	}
	crt := pair.Leaf
	chainPEM, err := os.ReadFile(prefix + "_chain.pem")
	chain, _ := pem.Decode(chainPEM)
	needed := err != nil || chain == nil || !bytes.Equal(chain.Bytes, crt.Raw) ||
		time.Until(crt.NotAfter) <= crt.NotAfter.Sub(crt.NotBefore)/3 ||
		keyType != "" && keytype.Of(crt.PublicKey) != keyType
	if request != nil {
		needed = needed || crt.Subject.CommonName != request.Subject.CommonName ||
			!slices.Equal(slices.Sorted(slices.Values(crt.DNSNames)), slices.Sorted(slices.Values(request.DNSNames))) ||
			!crt.NotAfter.Equal(crt.NotBefore.AddDate(0, 0, days))
	}
	switch {
	case needed && (force || request == nil):
		return nil, nil
	case request == nil:
		return crt, nil
	}
	// The CRL is read also for a certificate to replace, as its key is used again without force.
	caCert, err := client.CACert(caURL)
	if err != nil {
		return nil, err
	}
	if crt.CheckSignatureFrom(caCert) != nil {
		return nil, nil
	}
	crl, err := client.CRL(caURL, caCert)
	if err != nil {
		return nil, err
	}
	for _, revoked := range crl.RevokedCertificateEntries {
		if revoked.SerialNumber.Cmp(crt.SerialNumber) != 0 {
			continue
		}
		if revoked.ReasonCode == reasonKeyCompromise && !force {
			return nil, fmt.Errorf("the certificate of %q is revoked for key compromise; use --force to overwrite the key",
				prefix+"_key.pem")
		}
		return nil, nil
	}
	if needed {
		return nil, nil
	}
	return crt, nil
}

func run() error {
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), `Usage: SIMPLE_CA_TOKEN=TOKEN request-cert [options] CA_URL CN [DNS_NAME ...]
       request-cert --token-file FILE [options] CA_URL CN [DNS_NAME ...]
       request-cert --setup-code CODE [--token-file FILE] [options] CA_URL CN [DNS_NAME ...]
       request-cert --oidc [--oidc-provider ID] [--no-browser] [--type TYPE] [--key-type TYPE] [--name NAME] [--out-dir DIR] [--if-needed] [--force] SERVE_URL
       request-cert --oidc-device [--oidc-provider ID] [--type TYPE] [--key-type TYPE] [--name NAME] [--out-dir DIR] [--if-needed] [--force] SERVE_URL

Requests a certificate for CN and the DNS names from the signing API of simple-ca serve at CA_URL,
with the token, or with the token the one-time setup code is exchanged for. The certificate is
requested for the existing key, or for a new one when there is none or with --force, which
overwrites the key, and the token file of --setup-code. A new key is of the type of the key of the
CA that signs the certificate, unless --key-type gives one.

With --if-needed, the certificate is requested only when a third of the validity of the current one
or less is left, or when the current one is missing, revoked, of another CA, or not for this key,
these names or these days.

With --oidc or --oidc-device, signs in at the OIDC provider of serve at SERVE_URL and requests a
user certificate of the signed-in person, named by the ID token, of a type of the profile of the
user; --type chooses one when the profile offers several. Server certificates are requested with
a token or a setup code.

Options:
`)
		flag.PrintDefaults()
	}
	tokenFile := flag.String("token-file", os.Getenv("SIMPLE_CA_TOKEN_FILE"),
		"`file` holding the token, instead of SIMPLE_CA_TOKEN, or the token of --setup-code is\n"+
			"written to (default: SIMPLE_CA_TOKEN_FILE)")
	setupCode := flag.String("setup-code", "", "one-time setup `code` exchanged for the token")
	force := flag.Bool("force", false, "overwrite the key file with a new key, and with --setup-code the token\n"+
		"file, when they exist")
	ifNeeded := flag.Bool("if-needed", false, "request a certificate only when the current one has to be replaced;\n"+
		"with --oidc or --oidc-device, --name names its files")
	certType := flag.String("type", cmp.Or(os.Getenv("SIMPLE_CA_TYPE"), "server"),
		"certificate `type` (default: SIMPLE_CA_TYPE, else server)")
	envDays := 365
	if v := os.Getenv("SIMPLE_CA_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("SIMPLE_CA_DAYS: %q is not a number of days", v)
		}
		envDays = n
	}
	days := flag.Int("days", envDays, "validity period in `days` (default: SIMPLE_CA_DAYS, else 365)")
	name := flag.String("name", "", "`name` of the certificate file of the CA directory, NAME_cert.pem\n"+
		"(default: the CN, as the files written here); with --oidc or --oidc-device, the name of\n"+
		"the files written here (default: the local part of the email address)")
	keyType := flag.String("key-type", "", "`type` of the key: rsa (RSA 4096), ec (ECDSA P-256) or mldsa65 (ML-DSA-65)\n"+
		"(default: the type of the key of the CA that signs the certificate)")
	outDir := flag.String("out-dir", ".", "`directory` the key, the certificate and the chain are written to")
	loopback := flag.Bool("oidc", false, "sign in at the OIDC provider of serve in the browser, which comes back\n"+
		"to a port of 127.0.0.1")
	device := flag.Bool("oidc-device", false, "sign in at the OIDC provider of serve with a code entered on\n"+
		"any device")
	provider := flag.String("oidc-provider", "", "`id` of the SSO provider of serve to sign in at (default: the only provider\n"+
		"with a client for request-cert)")
	noBrowser := flag.Bool("no-browser", false, "with --oidc, print the sign-in URL without opening the browser")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		version := buildVersion
		if info, ok := debug.ReadBuildInfo(); version == "" && ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			version = info.Main.Version
		}
		if version == "" {
			version = "dev"
		}
		fmt.Println("request-cert", version)
		return nil
	}
	signIn := *loopback || *device
	var given []string
	typeGiven := false
	flag.Visit(func(f *flag.Flag) {
		if slices.Contains([]string{"token-file", "setup-code", "days"}, f.Name) {
			given = append(given, "--"+f.Name)
		}
		typeGiven = typeGiven || f.Name == "type"
	})
	switch {
	case *loopback && *device:
		return errors.New("give --oidc or --oidc-device, not both")
	case *noBrowser && !*loopback:
		return errors.New("--no-browser goes with --oidc")
	case *provider != "" && !signIn:
		return errors.New("--oidc-provider goes with --oidc or --oidc-device")
	case *keyType != "" && !slices.Contains(keytype.Types, *keyType):
		return keytype.Error("--key-type", *keyType)
	case signIn && len(given) > 0:
		return fmt.Errorf("%s does not go with --oidc or --oidc-device", strings.Join(given, " and "))
	case signIn && *ifNeeded && *name == "":
		return errors.New("--if-needed needs --name with --oidc or --oidc-device")
	case signIn && flag.NArg() != 1:
		fmt.Fprintln(flag.CommandLine.Output(), "request-cert: SERVE_URL is the one argument of --oidc and --oidc-device")
		flag.Usage()
		return errUsage
	case !signIn && flag.NArg() < 2:
		fmt.Fprintln(flag.CommandLine.Output(), "request-cert: CA_URL and CN are required")
		flag.Usage()
		return errUsage
	}
	srv, _, err := weburl.CA(flag.Arg(0))
	if err != nil {
		return fmt.Errorf("CA_URL: %w", err)
	}

	// The credential, the name of the files written here, the URL of the CA that signs and the
	// request: an ID token for a request of the public key alone, or a token for the CN and the DNS
	// names.
	var token, idToken, prefix, fileName string
	caURL := flag.Arg(0)
	request := &x509.CertificateRequest{}
	code := strings.TrimSpace(*setupCode)
	// keep reports whether --if-needed keeps the certificate of the files of prefix.
	keep := func(prefix string, request *x509.CertificateRequest) (bool, error) {
		if !*ifNeeded {
			return false, nil
		}
		prefix = filepath.Join(*outDir, prefix)
		crt, err := currentCert(prefix, *keyType, caURL, request, *days, *force)
		if crt == nil || err != nil {
			return false, err
		}
		fmt.Printf("Certificate %q is valid until %s and is kept\n", prefix+"_cert.pem", crt.NotAfter.Format(time.RFC3339))
		return true, nil
	}
	if signIn {
		if kept, err := keep(*name, nil); kept || err != nil {
			return err
		}
		settings, err := signInSettings(srv, *provider)
		if err != nil {
			return err
		}
		if *loopback {
			idToken, err = loopbackSignIn(settings, *noBrowser)
		} else {
			idToken, err = deviceSignIn(settings)
		}
		if err != nil {
			return err
		}
		claims, err := idTokenClaims(idToken)
		if err != nil {
			return err
		}
		prefix = cmp.Or(*name, filePrefix(claims, settings.EmailClaim))
		// The ID token gives the token of the scope self-cert of request-cert, which the certificate
		// is requested with.
		exchange := map[string]string{"id_token": idToken}
		if settings.ID != "" {
			exchange["provider"] = settings.ID
		}
		body, err := json.Marshal(exchange)
		if err != nil {
			return err
		}
		var exchanged struct {
			Token         string
			CertificateCA *string `json:"certificate_ca"`
		}
		if err := client.Post(srv+"/api/oidc-token", "application/json", "", body, &exchanged); err != nil {
			return err
		}
		if token = exchanged.Token; token == "" {
			return fmt.Errorf("%q gave no token for the sign-in", srv+"/api/oidc-token")
		}
		switch {
		case *keyType != "":
		case exchanged.CertificateCA == nil:
			return fmt.Errorf("%q does not name the CA of the certificate; give --key-type", srv+"/api/oidc-token")
		case *exchanged.CertificateCA != "":
			caURL = srv + "/" + *exchanged.CertificateCA
		}
	} else {
		token = os.Getenv("SIMPLE_CA_TOKEN")
		switch {
		case token != "" && code != "":
			return errors.New("give the token in SIMPLE_CA_TOKEN or a setup code with --setup-code, not both")
		case token != "" && *tokenFile != "":
			return errors.New("give the token in SIMPLE_CA_TOKEN or in --token-file, not both")
		case code != "":
			// The setup code is exchanged once the files can be written.
		case *tokenFile != "":
			b, err := os.ReadFile(*tokenFile)
			if err != nil {
				return fmt.Errorf("--token-file: %w", err)
			}
			if token = strings.TrimSpace(string(b)); token == "" {
				return fmt.Errorf("--token-file: %q is empty", *tokenFile)
			}
		case token == "":
			return errors.New("no token: set SIMPLE_CA_TOKEN, or give --token-file, SIMPLE_CA_TOKEN_FILE or --setup-code")
		}
		cn := flag.Arg(1)
		prefix = cn
		if rest, ok := strings.CutPrefix(cn, "*."); ok {
			prefix = "wildcard." + rest
		}
		fileName = cmp.Or(*name, prefix)
		request.Subject = pkix.Name{CommonName: cn}
		request.DNSNames = []string{cn}
		for _, n := range flag.Args()[2:] {
			if !slices.Contains(request.DNSNames, n) {
				request.DNSNames = append(request.DNSNames, n)
			}
		}
		if kept, err := keep(prefix, request); kept || err != nil {
			return err
		}
	}

	prefix = filepath.Join(*outDir, prefix)
	keyPath, certPath, chainPath := prefix+"_key.pem", prefix+"_cert.pem", prefix+"_chain.pem"
	// The key file is checked before the setup code is used and the request sent.
	if err := client.CheckFile(keyPath, true); err != nil {
		return err
	}
	var key crypto.Signer
	if !*force {
		key, err = readKey(keyPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			key = nil
		case err != nil:
			return fmt.Errorf("the existing key cannot be used: %w; use --force to overwrite it", err)
		case *keyType != "" && keytype.Of(key.Public()) != *keyType:
			return fmt.Errorf("the existing key %q is not of the type %s; use --force to overwrite it", keyPath, *keyType)
		}
	}

	// The type of a new key is that of the CA key without --key-type.
	if key == nil && *keyType == "" {
		caCert, err := client.CACert(caURL)
		if err != nil {
			return err
		}
		if *keyType = keytype.Of(caCert.PublicKey); *keyType == "" {
			return fmt.Errorf("the key of the CA at %q is of none of the types %s; give --key-type",
				caURL, strings.Join(keytype.Types, ", "))
		}
	}

	if code != "" {
		// The token of the setup code is written to --token-file, checked before the code is used.
		if *tokenFile != "" {
			if err := client.CheckFile(*tokenFile, *force); err != nil {
				return err
			}
		}
		var err error
		if token, err = client.Exchange(flag.Arg(0), code); err != nil {
			return err
		}
		if *tokenFile != "" {
			if err := os.WriteFile(*tokenFile, []byte(token+"\n"), 0o600); err != nil {
				return err
			}
			fmt.Printf("Token written to %q\n", *tokenFile)
		}
	}

	var newKey []byte
	if key == nil {
		if key, err = keytype.New(*keyType); err != nil {
			return err
		}
		if newKey, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
			return err
		}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, request, key)
	if err != nil {
		return err
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
	var result struct{ Serial, Certificate, Chain string }
	if signIn {
		fields := map[string]any{"csr": csrPEM}
		if typeGiven {
			fields["type"] = *certType
		}
		body, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		err = client.Post(srv+"/api/self-cert", "application/json", token, body, &result)
		if e, ok := errors.AsType[*client.StatusError](err); ok && e.Code == http.StatusConflict {
			return fmt.Errorf("%s with --type", e.Message)
		}
		if err != nil {
			return err
		}
	} else {
		body, err := json.Marshal(map[string]any{"csr": csrPEM, "type": *certType, "days": *days, "name": fileName})
		if err != nil {
			return err
		}
		if err := client.PostCA(flag.Arg(0), "/api/sign", token, body, &result); err != nil {
			return err
		}
	}

	if err := os.WriteFile(certPath, []byte(result.Certificate), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(chainPath, []byte(result.Chain), 0o644); err != nil {
		return err
	}
	if newKey == nil {
		fmt.Printf("Certificate %q for the key in %q written to %q and its chain to %q\n", result.Serial, keyPath, certPath, chainPath)
		return nil
	}
	// The key file is readable by its owner alone.
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: newKey}), 0o600); err != nil {
		return err
	}
	fmt.Printf("Certificate %q written to %q, its chain to %q and its key to %q\n", result.Serial, certPath, chainPath, keyPath)
	return nil
}

func main() {
	if err := run(); errors.Is(err, errUsage) {
		os.Exit(2)
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "request-cert:", err)
		os.Exit(1)
	}
}
