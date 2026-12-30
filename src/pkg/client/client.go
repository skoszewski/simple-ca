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

// Package client holds the client code of the commands of simple-ca: the requests to
// simple-ca serve, to Google's Security Token Service and IAM Service Account Credentials
// API and to Microsoft Entra ID, and the settings file request-token.env.
package client

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/skoszewski/simple-ca/src/pkg/weburl"
)

// Client sends the requests of the package.
var Client = &http.Client{Timeout: 30 * time.Second}

// MaxAnswer is the most that is read of an answer.
const MaxAnswer = 1 << 20

// DefaultConfig is the settings file ReadConfig reads from the working directory without a
// path.
const DefaultConfig = "request-token.env"

// DefaultEntraScope is the scope of an Entra ID access token, and DefaultGoogleScope of a
// Google one, without one given.
const (
	DefaultEntraScope  = "https://graph.microsoft.com/.default"
	DefaultGoogleScope = "https://www.googleapis.com/auth/cloud-platform"
)

// STSURL is Google's Security Token Service, and JWTTokenType the token type of the JWT
// there.
const (
	STSURL       = "https://sts.googleapis.com/v1/token"
	JWTTokenType = "urn:ietf:params:oauth:token-type:jwt"
)

// Settings are the settings of request-token: the URL of the CA, the api token or the file
// holding it, the provider of Google, the service account and the scope of its access token, and
// the tenant, the application and the scope of Entra ID.
type Settings struct {
	CAURL          string
	Token          string
	TokenFile      string
	Provider       string
	ServiceAccount string
	GoogleScope    string
	TenantID       string
	ClientID       string
	Scope          string
}

// SettingVars are the names of the settings, as keys of request-token.env and as environment
// variables, in the order EnvFile writes them, each with its field of Settings.
var SettingVars = []struct {
	Name  string
	Field func(*Settings) *string
}{
	{"SIMPLE_CA_URL", func(s *Settings) *string { return &s.CAURL }},
	{"SIMPLE_CA_TOKEN", func(s *Settings) *string { return &s.Token }},
	{"SIMPLE_CA_TOKEN_FILE", func(s *Settings) *string { return &s.TokenFile }},
	{"SIMPLE_CA_PROVIDER", func(s *Settings) *string { return &s.Provider }},
	{"SIMPLE_CA_SERVICE_ACCOUNT", func(s *Settings) *string { return &s.ServiceAccount }},
	{"SIMPLE_CA_GOOGLE_SCOPE", func(s *Settings) *string { return &s.GoogleScope }},
	{"SIMPLE_CA_TENANT_ID", func(s *Settings) *string { return &s.TenantID }},
	{"SIMPLE_CA_CLIENT_ID", func(s *Settings) *string { return &s.ClientID }},
	{"SIMPLE_CA_SCOPE", func(s *Settings) *string { return &s.Scope }},
}

// Field returns the field of s of the setting name, a name of SettingVars, or nil for another
// name.
func (s *Settings) Field(name string) *string {
	for _, v := range SettingVars {
		if v.Name == name {
			return v.Field(s)
		}
	}
	return nil
}

// EnvFile returns s as the lines NAME=VALUE of request-token.env, in the order of SettingVars,
// leaving out the empty settings; a value holding a line break is an error.
func (s Settings) EnvFile() ([]byte, error) {
	var b bytes.Buffer
	for _, v := range SettingVars {
		value := *v.Field(&s)
		switch {
		case value == "":
			continue
		case strings.ContainsAny(value, "\r\n"):
			return nil, fmt.Errorf("%s holds a line break", v.Name)
		}
		fmt.Fprintf(&b, "%s=%s\n", v.Name, value)
	}
	return b.Bytes(), nil
}

// envKeyRE matches a key of an environment file, a name of an environment variable.
var envKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ReadEnvFile returns the keys and values of the environment file path, the lines KEY=VALUE
// without quotes, a form systemd's EnvironmentFile= reads too: blank lines and lines starting with
// # are skipped, and the value is the rest of the line after the first =, as it stands. A line
// without =, a key that is not the name of an environment variable, or a key given twice is an
// error naming the file and the line; a missing file is the error of os.Open.
func ReadEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	values := map[string]string{}
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		switch {
		case !ok:
			return nil, fmt.Errorf("%s:%d: the line is not KEY=VALUE", path, n)
		case !envKeyRE.MatchString(key):
			return nil, fmt.Errorf("%s:%d: %q is not the name of an environment variable", path, n, key)
		}
		if _, dup := values[key]; dup {
			return nil, fmt.Errorf("%s:%d: %s is given twice", path, n, key)
		}
		values[key] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("could not read %q: %w", path, err)
	}
	return values, nil
}

// ReadConfig returns the settings of the environment file path, or of request-token.env of the
// working directory, when it exists, without path, and the path of the file read. A key that is
// not one of SettingVars, or both SIMPLE_CA_TOKEN and SIMPLE_CA_TOKEN_FILE, are refused; a
// relative SIMPLE_CA_TOKEN_FILE is read relative to the file.
func ReadConfig(path string) (Settings, string, error) {
	var s Settings
	file := path
	if file == "" {
		file = DefaultConfig
	}
	values, err := ReadEnvFile(file)
	switch {
	case path == "" && errors.Is(err, os.ErrNotExist):
		return s, "", nil
	case err != nil:
		return s, "", err
	}
	for key, value := range values {
		field := s.Field(key)
		if field == nil {
			return Settings{}, "", fmt.Errorf("%q: unknown setting %s", file, key)
		}
		*field = value
	}
	if s.Token != "" && s.TokenFile != "" {
		return Settings{}, "", fmt.Errorf("%q: give SIMPLE_CA_TOKEN or SIMPLE_CA_TOKEN_FILE, not both", file)
	}
	if s.TokenFile != "" && !filepath.IsAbs(s.TokenFile) {
		s.TokenFile = filepath.Join(filepath.Dir(file), s.TokenFile)
	}
	return s, file, nil
}

// CheckFile returns an error when path cannot be written as a file: it is a directory, its
// directory is missing, or it exists and force is not set. It is called before a step that
// cannot be repeated, such as the use of a setup code.
func CheckFile(path string, force bool) error {
	info, err := os.Stat(path)
	switch {
	case err == nil && info.IsDir():
		return fmt.Errorf("%q is a directory, not a file", path)
	case err == nil && !force:
		return fmt.Errorf("%q already exists; use --force to overwrite it", path)
	}
	if _, err := os.Stat(filepath.Dir(path)); err != nil {
		return fmt.Errorf("cannot write %q: %w", path, err)
	}
	return nil
}

// StatusError is an answer that is not 200 OK: its target, its status, its message and, of an
// OAuth answer, its error code.
type StatusError struct {
	Target    string
	Code      int
	Message   string
	ErrorCode string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%q: %d %q", e.Target, e.Code, e.Message)
}

// Post sends body of contentType to target, with the bearer token when it is not empty, and
// decodes the JSON answer into result; an answer that is not 200 OK is a *StatusError with its
// message, of the field error_description or error, or the text of the answer.
func Post(target, contentType, bearer string, body []byte, result any) error {
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		message := strings.TrimSpace(string(answer))
		var e struct {
			Error            any    `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		var code string
		if json.Unmarshal(answer, &e) == nil {
			if s, ok := e.Error.(string); ok && s != "" {
				message, code = s, s
			}
			if e.ErrorDescription != "" {
				message = e.ErrorDescription
			}
		}
		return &StatusError{Target: target, Code: resp.StatusCode, Message: message, ErrorCode: code}
	}
	if err := json.Unmarshal(answer, result); err != nil {
		return fmt.Errorf("%q: %w", target, err)
	}
	return nil
}

// Get decodes the JSON answer of target into result; an answer that is not 200 OK is a
// *StatusError with the text of the answer.
func Get(target string, result any) error {
	resp, err := Client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		message := strings.TrimSpace(string(answer))
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(answer, &e) == nil && e.Error != "" {
			message = e.Error
		}
		return &StatusError{Target: target, Code: resp.StatusCode, Message: message}
	}
	if err := json.Unmarshal(answer, result); err != nil {
		return fmt.Errorf("%q: %w", target, err)
	}
	return nil
}

// PostCA posts as Post does to path of the CA at the CA URL caURL, such as /api/sign; an answer
// 404 of an issuing CA is the error that the server has no such issuing CA.
func PostCA(caURL, path, bearer string, body []byte, result any) error {
	srv, ca, err := weburl.CA(caURL)
	if err != nil {
		return err
	}
	target := srv + path
	if ca != "" {
		target = srv + "/" + ca + path
	}
	err = Post(target, "application/json", bearer, body, result)
	if e, ok := errors.AsType[*StatusError](err); ok && e.Code == http.StatusNotFound && ca != "" {
		return fmt.Errorf("%q has no issuing CA %s", srv, ca)
	}
	return err
}

// getPEM returns the bytes of the PEM block of the type blockType in the answer of target; an
// answer of another status than 200 is a *StatusError.
func getPEM(target, blockType string) ([]byte, error) {
	resp, err := Client.Get(target)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{Target: target, Code: resp.StatusCode, Message: strings.TrimSpace(string(answer))}
	}
	block, _ := pem.Decode(answer)
	if block == nil || block.Type != blockType {
		return nil, fmt.Errorf("%q: the answer holds no PEM block %s", target, blockType)
	}
	return block.Bytes, nil
}

// CACert returns the certificate of the CA at the CA URL caURL, from its ca_cert.pem; an answer
// 404 of an issuing CA is the error that the server has no such issuing CA.
func CACert(caURL string) (*x509.Certificate, error) {
	srv, ca, err := weburl.CA(caURL)
	if err != nil {
		return nil, err
	}
	target := srv + "/ca_cert.pem"
	if ca != "" {
		target = srv + "/" + ca + "/ca_cert.pem"
	}
	der, err := getPEM(target, "CERTIFICATE")
	if e, ok := errors.AsType[*StatusError](err); ok && e.Code == http.StatusNotFound && ca != "" {
		return nil, fmt.Errorf("%q has no issuing CA %s", srv, ca)
	}
	if err != nil {
		return nil, err
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", target, err)
	}
	return crt, nil
}

// CRL returns the CRL of the CA at the CA URL caURL, from its crl.pem, signed by the CA of the
// certificate caCert.
func CRL(caURL string, caCert *x509.Certificate) (*x509.RevocationList, error) {
	srv, ca, err := weburl.CA(caURL)
	if err != nil {
		return nil, err
	}
	target := srv + "/crl.pem"
	if ca != "" {
		target = srv + "/" + ca + "/crl.pem"
	}
	der, err := getPEM(target, "X509 CRL")
	if err != nil {
		return nil, err
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", target, err)
	}
	if err := crl.CheckSignatureFrom(caCert); err != nil {
		return nil, fmt.Errorf("%q: %w", target, err)
	}
	return crl, nil
}

// Exchange exchanges the setup code at /api/token-setup of the server of the CA at caURL, and
// returns the token.
func Exchange(caURL, code string) (string, error) {
	srv, _, err := weburl.CA(caURL)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(map[string]string{"code": code})
	if err != nil {
		return "", err
	}
	var result struct{ Token string }
	target := srv + "/api/token-setup"
	if err := Post(target, "application/json", "", body, &result); err != nil {
		return "", err
	}
	if result.Token == "" {
		return "", fmt.Errorf("%q: the answer holds no token", target)
	}
	return result.Token, nil
}

// FederationToken returns a new JWT of the token type of the api token, from
// /api/federation-token of the CA at the CA URL caURL, and when it expires.
func FederationToken(caURL, token string) (string, time.Time, error) {
	var result struct {
		Token   string
		Expires time.Time
	}
	if err := PostCA(caURL, "/api/federation-token", token, []byte("{}"), &result); err != nil {
		return "", time.Time{}, err
	}
	if result.Token == "" {
		return "", time.Time{}, fmt.Errorf("%q: the answer holds no token", caURL)
	}
	return result.Token, result.Expires, nil
}

// GoogleToken exchanges jwt at Google's Security Token Service for a federated access token of
// the workload identity pool provider, of the scope cloud-platform.
func GoogleToken(provider, jwt string) (string, error) {
	body, err := json.Marshal(map[string]string{
		"grantType":          "urn:ietf:params:oauth:grant-type:token-exchange",
		"audience":           provider,
		"scope":              DefaultGoogleScope,
		"requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
		"subjectTokenType":   JWTTokenType,
		"subjectToken":       jwt,
	})
	if err != nil {
		return "", err
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := Post(STSURL, "application/json", "", body, &result); err != nil {
		return "", err
	}
	if result.AccessToken == "" {
		return "", fmt.Errorf("%s: the answer holds no access_token", STSURL)
	}
	return result.AccessToken, nil
}

// ServiceAccountToken exchanges the federated access token of Google for an access token of the
// service account email, of scope, at generateAccessToken of the IAM Service Account Credentials
// API.
func ServiceAccountToken(email, scope, federated string) (string, error) {
	target := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/" + url.PathEscape(email) +
		":generateAccessToken"
	body, err := json.Marshal(map[string][]string{"scope": {scope}})
	if err != nil {
		return "", err
	}
	var result struct {
		AccessToken string `json:"accessToken"`
	}
	if err := Post(target, "application/json", federated, body, &result); err != nil {
		return "", err
	}
	if result.AccessToken == "" {
		return "", fmt.Errorf("%q: the answer holds no accessToken", target)
	}
	return result.AccessToken, nil
}

// EntraToken gets an access token of the application clientID of the Entra ID tenant, of scope,
// by the client credentials flow, with jwt as the client assertion of a federated credential.
func EntraToken(tenant, clientID, scope, jwt string) (string, error) {
	target := "https://login.microsoftonline.com/" + url.PathEscape(tenant) + "/oauth2/v2.0/token"
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {clientID},
		"scope":                 {scope},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {jwt},
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := Post(target, "application/x-www-form-urlencoded", "", []byte(form.Encode()), &result); err != nil {
		return "", err
	}
	if result.AccessToken == "" {
		return "", fmt.Errorf("%q: the answer holds no access_token", target)
	}
	return result.AccessToken, nil
}
