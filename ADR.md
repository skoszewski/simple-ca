# Architectural decisions

## simple-ca-trust is written with each platform's own toolset

Changing the trust store of a machine is done through the platform's own interface: the
certificate stores of Windows, the keychains and trust settings of macOS, and the anchors
directory and refresh command of Linux. Go's standard library reads the system roots but cannot
change them, and running the platforms' command-line tools would depend on their output and
options. So `simple-ca-trust` is three programs, each using only its platform's standard
library: C# with the .NET base class library on Windows, Swift with the system frameworks on
macOS, and Go on Linux. They share one command line and one rule for the file they take, so that
the guide and the habits of their users are the same on every platform.

## The macOS version uses the deprecated SecKeychain for the System keychain

Adding a certificate to the System keychain, which `--machine` needs so that all users and
services find the CA, takes a `SecKeychain` opened with `SecKeychainOpen` as the value of
`kSecUseKeychain`. Apple deprecated `SecKeychain` in macOS 10.10 but documents no other way to
address the System keychain, so it is used; the login keychain of `--user` is addressed the
same way, so that both scopes are handled alike. The deprecation warnings are ignored for the one
function that opens the keychain, with `@diagnose(DeprecatedDeclaration, as: ignored)` of
SE-0522, which Swift 6.4 implements behind the experimental feature `SourceWarningControl`,
enabled in `Package.swift`; other deprecations still warn.

## The issuing CAs are trust anchors on Linux

The issuing CAs are added with the root CA on every platform. Windows and macOS keep them as
intermediate CAs, which are trusted only through the root CA; Linux has no store for
intermediate CAs, so there they are trust anchors of their own, like the root CA.

## simple-ca-trust confirms the fingerprint of every root CA it adds

`simple-ca-trust` finds its CAs as every `simple-ca` command does, from `--ca-dir`,
`$SIMPLE_CA_DIR` or the working directory, and reads `ca_bundle.pem` of the root CA; it takes
the root CA certificate or a bundle named with `--file`, as a machine without the CA has it, or
downloads `ca_bundle.pem` from `serve` with `--ca-url`. A root CA copied or downloaded can be
replaced on the way, and adding a replaced root CA to the trust store is the compromise the
store exists to prevent. So `add` asks the user to confirm the fingerprint of the root CA, which
`simple-ca ca show` prints on the CA's machine, and a script gives the fingerprint with
`--fingerprint` instead of the answer. The fingerprint is what makes the download safe, so
`--insecure` may skip the verification of the server's TLS certificate, which is usually issued
by the CA the machine does not trust yet.

## simple-ca-trust verifies the issuing CAs against the root CA

A root CA signs its own certificate, so verifying it with itself proves nothing, and the
platforms' validation of such a chain refused valid root CAs, as Windows did. The root CA is
therefore identified by its key identifiers, a subject key identifier and an authority key
identifier that is absent or the same, and verified by its fingerprint alone; a root CA alone,
as in a lab, is added so. Every other certificate must be an issuing CA of that root CA: its
authority key identifier is the root CA's subject key identifier, and the platform's own chain
building verifies it with the root CA as the only trust anchor, its signature, validity and
constraints, so a bundle that mixes CAs or holds a broken issuing CA changes nothing.

## One kind of token, with scopes, opens the signing API and the web pages

A token of `token create` carries scopes, `sign`, `tokens` and `certs`, and the token and
certificate pages take it as their bearer token. The pages need access that survives restarts,
stays out of the logs, names who made a change and can be withdrawn from one person; the signing
tokens already do all of that, signed with the CA key and recorded, revocable, in
`tokens-db.json`, with the Go standard library alone. An OIDC login was too heavy for simple-ca, and a second kind of
credential would duplicate the commands that create, renew, revoke and purge tokens.

The CA whose key signs a token bounds what it opens: a root CA token every CA, an issuing CA
token that CA alone, so the root CA key can stay offline while the operators of an issuing CA
use the pages.

The token page grants `sign` and the scopes of its own token, and manages only the tokens whose
scopes it grants, so a user of the page cannot widen their own access, as a token with `tokens`
alone could otherwise make itself one with `certs`.

## The scopes are a table, a certificate record names its token, and an ACME account is an internal token

The scopes are one table of `tokens`, each a name with two attributes: `Wildcard`, whether `*`
stands for it, and `Grantable`, whether `token create`, the token page and a profile of the OIDC
sign-in may give it. The checks read the attributes instead of lists of names spread over the
code, and the order of the table is the order the scopes of a token are stored in. A token has
the scopes it was given and no other: the default `sign` is a default of `token create`, not of
the store, so a token made by the code without scopes has none.

The record of a certificate in `certificates-db.json` holds `token`, the JWT ID of the token it
was issued with. The name of a token is not unique over time, as a purged name is given again,
and a renewal gives a token a new JWT ID, so the ID names the one JWT that signed. The link is
kept with the certificate rather than as a list of serials in the token, which no decision read
and which grew with every certificate. Every
token gets its JWT ID when it is made, a pending one too, so a certificate signed with a setup
code names its token; revocation clears the ID, so a revoked token matches no record and no JWT.

An ACME account is a token named `acme:` and the account ID, with no scopes, no expiry and the
member `acme`, which holds the account key, its thumbprint, the contacts and the status. It is a
credential of the CA like a token, so it lives in the same store, under the same lock, and the
certificates of an account name its token as any other. A name with `:`, of the form
`TYPE:ID`, is internal: a name of a user never has one, the store leaves internal tokens out of
what it gives the commands, the pages and the signing API, so no path shows, renews, revokes or
purges them, and no JWT is signed for one. A token without `expires` has expired, so a missing
member never means a token that does not end; an internal token is never checked for its expiry,
as it has no JWT. The revocation of a certificate by its account compares the token of its record
with the token of the account under the lock of `certificates-db.json`, in the write that revokes
it, so the check and the change are one step.

## JWTs of token types are issued to api tokens with the scope federate, never stored

`tokens-db.json` holds the tokens of simple-ca alone, the api tokens. A JWT for Google or
Microsoft Entra workload identity federation is a short-lived credential of another verifier: it
is signed when it is asked for, recorded in the audit log, and not stored, so the file does not
grow with every JWT and simple-ca never has to accept one. simple-ca refuses a JWT with an issuer
or an audience, which its own tokens never have, as the same CA key signs both.

A workload gets its JWTs unattended with an api token with the scope `federate`, made for one
token type with its audience and claims. The identity of the requester decides what the JWT
holds; the request sets nothing, so a stolen token gets no other subject, audience or claims than
its operator gave it, and revoking the token stops new JWTs at once. This is the model of the
scope `sign`, whose token carries the certificate types and names it may sign. `federate` is a
scope like the others: a token with it and no token type gets no JWTs, and grants the scope on the
token page, as a token of an OIDC profile with `federate` does for the person who creates the
tokens of the machines. `token issue` prints one JWT on the CA host, for the cases without a
token.

A CA with an ML-DSA key issues no JWTs of token types: Google STS verifies RS256 and ES256 alone,
and Entra ID documents RS256, so an ML-DSA JWT would be refused by the verifier it is made for.
`CheckFederationKey` refuses it where a JWT is issued, where a token with a token type is made,
before anything is stored, and in `simple-ca-wif google setup`, before any call to Google. A
second key of the CA for these JWTs would keep federation, but it would break the rule that the
key decides every signature, and add a key to store, encrypt and rotate. `serve` answers the
discovery document and the JWKS of an ML-DSA CA with `404 Not Found`, so no verifier is set up for
an issuer that signs nothing it accepts; `token describe --local` cannot check the api tokens of
such a CA, and `token describe --ca-dir` or the signing API checks them instead. `token jwks`
refuses it too, so no key set of such a CA is published as static files either.

Built-in token types, `google` and `azure`, carry what each verifier requires, and the types of
`federation-config.json` redefine them or add types from them, as `types` does for certificates,
so an operator names a target once. The issuer and the token types are in a file of their own in
each CA directory, not in `simple-ca.json`, which holds the settings of the core operations of
simple-ca alone. The file is per CA, root or issuing, since each CA signs with its own key and is
set up as a provider of its own, and the federation of one CA is changed without the others. The type is read when a JWT is issued, so a
change of the file applies to the next JWT. The longest validity of a type is at most that of its
base, such as the 24 hours of Google, and its validity bounds a JWT that outlives the revocation
of its token.

The issuer is an `https` URL without a query or a fragment, as OpenID Connect Discovery defines it
and as Google requires of the `issuerUri` of a provider, even one given its keys, and Entra ID of
the issuer it fetches. It is checked where `federation-config.json` is read, so a JWT never carries
an issuer its verifier refuses. The verifier compares it with `iss` and need not reach it, so it
may be made up, and several clusters may share one. Its default is the URL of the CA,
`ca_publish_base_url` and `/NAME` of an issuing CA, and `issuer` of the file replaces it as it is,
without `/NAME`, for the CA of that file alone; a default from an `http` `ca_publish_base_url` is
refused as an issuer, since that URL serves the files of the CA, which need no TLS.

The CA key signs these JWTs, as it signs every token, and its public key is published as a JWK;
the key is public already in the CA certificate. The `kid` is the RFC 7638 thumbprint of the key,
so it is computed, never stored, and changes only with the key. Tokens issued before the `kid`
verify still, as simple-ca reads only `alg` of the header.

`token create --cert-type` names the certificate types a token allows, so it reads apart from
`--federate-type` and from `cert create --type`, the type of one certificate. A renamed option
keeps no alias of its former name.

## simple-ca-wif sets up the cloud and makes no token

`simple-ca-wif` does the Google side of the federation of a CA, through the Google REST APIs, and
nothing of simple-ca's own: the tokens of the machines are made by `simple-ca token create`, on the
CA host or by `serve`, which audit them, and the JWTs without `serve` by `simple-ca token issue`. So
it needs no CA key and writes no audit record, and the audit log keeps the events of `serve` and
the CLIs of simple-ca alone.

`google setup` runs on the CA host, since it reads the issuer and the key set of the CA and writes
the token type of the provider into `federation-config.json` of the CA, through `simpleca.FS`
under the lock of the file, the one file of the CA it changes; it never sets the issuer, which the
operator owns. `google machine` grants the access of a machine and writes its `request-token.env`,
reading no CA directory, so it runs wherever the Google credentials are; the project number it
reads names the provider and the principal, and it prints the `token create` command to run on the
CA host.

## request-token has one subcommand for each token it gets

The machine of a workload needs one kind of token at a time: the api token of its setup code, the
JWT, or the access token of one cloud. Each is a subcommand of `request-token`, so a command line
names its result, and a subcommand takes its own options alone, without checks of which options
exclude each other. One `request-token.env` serves them all: each subcommand reads the settings it
uses, so a credential file and the commands of an operator share one file. The file holds lines
`NAME=VALUE` with the names of the environment variables of the settings, so one name is used in
the file, the environment and the docs, and a systemd unit loads the same file with
`EnvironmentFile=`. Values are taken as they stand, without quotes, a subset systemd reads alike;
the settings are flat strings, so a structured format adds nothing. `client.ReadEnvFile` reads such
a file for any program, and `client.ReadConfig` maps its names to the settings, refusing an
unknown one.

Google's client libraries and `gcloud` refresh their access tokens themselves from a credential
file, so `request-token` writes that file instead of being a wrapper around each tool. Its JWT
comes from an executable source, `request-token jwt --google-executable`, which gets a new JWT
whenever Google needs one, or from a file that `request-token jwt --output` renews, for a host
that does not allow executable sources; the user chooses with `--credential-source`. The
executable source runs the absolute paths of the program and of the configuration file, since
the libraries run it from any directory.

## The session of simple-ca builds on x/term, and its contexts hold option values per CA

`simple-ca console` runs a session, so a sequence of commands shares one process and
asks for the password of encrypted keys once. Its line editing, history and completion are the
`Terminal` of `golang.org/x/term`, a dependency already, instead of a readline library; reverse
search and multi-line input are left out with it. The terminal is raw only while a line is
edited, so the commands that read stdin, such as the question of `cert sign` and the password
prompt, work as on the command line.

Each CA of the hierarchy is a context, and the session starts on the CA of the directory it is
started in, so its commands name no `--ca-dir`. A context also holds option values, which
`parseArgs` gives a command for the options it is not given, so no command has code of its own
for them, and they count as given, for the checks that look at which options were given. The
values are kept in the root CA's `simple-ca.json`, since an issuing CA has no file of its own,
and they apply wherever the command runs, also on the command line, so a session and a shell
script of the same CA behave the same. A value is checked by the option that takes it, as the
group cannot know which command will take it.

`serve` is not run in a session: it blocks, and it sets process globals, the log stream, the
default `slog` handler and the trusted proxies, which the next commands would inherit. A script
stops at its first failing command, as a later line usually depends on an earlier one, and its
commands read no stdin, which holds the script.

## The session has a syntax of its own and controls its working directory

The command line keeps the syntax of the `flag` package, which a shell splits. The session knows
its context and controls it, so it does not copy that syntax:

- **The context replaces `ca-dir`.** No command of a session takes it, and `context use` switches
  the CA, also to another hierarchy, so a line cannot work on a CA other than the one the prompt
  names.
- **The working directory is the active CA's.** A relative path given to a command, such as the
  certificate of `cert pfx` or `cert revoke`, is then a path in the CA the command works on, as
  after a `cd` in a shell. The session does not run `serve`, so changing the directory of the
  process changes it for no other work.
- **Options are `NAME=VALUE`.** A line is parsed by `pkg/replline`, then given to the commands as
  `--NAME=VALUE`, `--` and the arguments, which `ParseArgs` reads in a session with `fs.Set`, so
  the commands keep one flag set for the command line and the session, and an unknown option or a
  bad value is reported by its name.
- **White space around `=` is an error,** so an element is a word or an assignment by itself, and
  a group or command name can never be read as the name of an option.
- **No escapes.** `"..."` holds `'` and `'...'` holds `"`, and quoted parts join, which is enough
  for every value; a backslash stays literal, as in the Windows paths a value may hold.

## Help and completion of a session read the options from the flag sets of the commands

`help GROUP COMMAND` and the completion of `NAME=` need the options of a command without running
it. The options are defined in the function that runs the command, where its flag set is built,
and no table lists them a second time, so the two cannot drift apart. Every such function defines
its flags and calls `ParseArgs` before doing anything else, so `cli.OptionNames` runs the command
with a hook that makes `ParseArgs` hand over the flag set and return before parsing. A test runs
every command so in an empty directory and checks that each reaches `ParseArgs` and leaves
nothing behind. The names offered are those of the usage of a session, without `ca-dir`, from one
function both use. `help GROUP COMMAND` is the `-h` of the
command, so it prints the same usage as `GROUP COMMAND help`. `context set` and `context add`
offer the options of every command, as a context value applies to any command of its CA that
takes it. Values are not completed, since most are free text checked by the command. `use` is
`context use`, the context command of most lines, rewritten before the line is parsed further.

## The key of a CA is RSA, EC P-256 or ML-DSA-65, and its algorithms follow the key

`ca create --key-type` gives a CA an RSA 4096, an ECDSA P-256 or an ML-DSA-65 key, chosen for each CA, so an
issuing CA may differ from its root. The key decides every signature of the CA: certificates and
CRLs are signed as Go's `crypto/x509` signs with that key, and the tokens and the JWTs of token
types are RS256 or ES256, with no setting of their own that could disagree with the key. P-256
alone is offered because ES256 is the one EC algorithm Google STS accepts, and Microsoft Entra
documents RS256 alone, so both kinds of CA serve a verifier.

ML-DSA-65 (`mldsa65`) is the post-quantum key, for a private PKI whose verifiers support it, such
as OpenSSL 3.5 and Go 1.27: web browsers do not trust ML-DSA certificates, and macOS does not
build their chains. It is the one parameter set offered, NIST category 3, between ML-DSA-44, which
Go suggests for most uses, and ML-DSA-87 of CNSA 2.0; the name carries the set, so another set can
be added without changing what a name means. Its tokens are ML-DSA-65 JWTs of RFC 9964, pure
ML-DSA with an empty context, and its JWK is of the type AKP, its thumbprint of `alg`, `kty` and
`pub`; the JOSE code is own code on `crypto/mldsa`, as for the other keys. The ACME server keeps a
list of its JWS algorithms, without ML-DSA, so that the verifier of the tokens does not widen the
account keys it accepts. `LoadKey` reads ML-DSA-65 keys alone, as it reads
P-256 alone for EC. Certificates and CRLs are pure ML-DSA, which RFC 9881 requires, as Go signs
them. The private key is the 32-byte seed in PKCS#8 (RFC 9881), which the own PBES2 encryption and
go-pkcs12 take like any other PKCS#8 key, so encrypted keys and PKCS#12 bundles need no code of
their own.

Every key made for a certificate a CA signs has the type of the key of that CA unless a type is
given, so an EC or ML-DSA PKI stays of its type without a flag: `ca create --issuing-ca` follows
its root CA, and `cert create`, the dialog of the certificate page, the self-service page and
`request-cert` follow the signing CA, each with `--key-type`, a picker or a `key_type` field to
choose another. A root CA without a type is RSA 4096, the key every verifier accepts.
`request-cert` reads the type from `ca_cert.pem` of the CA, which `serve` publishes, before it uses
a setup code; with `--oidc`, the answer of `/api/oidc-token` names the CA of the certificate,
`certificate_ca`, since the CA of the profile's certificate need not be the CA of its token. The
names, the generation and the detection of the key types are the package `pkg/keytype`, which
imports nothing of the CA, so the client programs share it with the CA instead of keeping a copy.

`request-cert` keeps two questions apart. `--force` allows overwriting the key and the token file,
so without it an existing key is used for the request, and with it a new one is made. When to request
is the question of `--if-needed` alone, so `--force` never makes a valid certificate be replaced on a
timer, nor kept when a person asks for a new one. A certificate is due with a third of its validity
left, as for lego, which renews the ACME certificates of the same CA. The check reads the certificate
and not a state file, so it also notices files changed by hand or by an interrupted run, a new CA key
and, from the CRL, a revocation. A certificate revoked for key compromise stops it without `--force`:
a new certificate for that key would undo the revocation. The check comes before the sign-in and the
setup code, so a kept certificate costs neither.

An ECDSA key cannot encipher keys (RFC 5480), so the
certificate of any EC key leaves out `keyEncipherment`, whatever its type or `--ku` names,
also for requests signed by the API, the form and ACME.

A request may carry any key Go's `crypto/x509` parses, Ed25519 and ML-DSA among them, and Go does
not check the key usages of a certificate against its key. Ed25519 (RFC 8410) and ML-DSA
(RFC 9881) keys may only have `digitalSignature`, `contentCommitment`, `keyCertSign` and
`cRLSign`, so `leafKeyUsage` keeps only those for them, in one place for every path that issues.
The types are shared by all keys, so a type is not split per key type; a type and `--ku` that
leave a key none of its usages are refused rather than issued without a keyUsage extension,
which a verifier would read as any usage.

## The TLS key exchange is the default of Go

`serve` sets only the certificate of its `tls.Config`, and the Go client programs use the default
transport, so the key exchanges are those Go offers by default: the hybrid post-quantum
X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024, and the classic curves. They protect the
traffic against a later quantum attack on a recording without a post-quantum certificate, and a
client without them falls back to a classic curve. Not setting `CurvePreferences` keeps the
key exchanges a new Go release adds, and leaves `GODEBUG=tlsmlkem=0` and `tlssecpmlkem=0` to turn
them off where a middlebox fails on the larger key share. A test of `runHTTPServer` checks that the
default client gets X25519MLKEM768.

## Private keys are encrypted as PKCS#8 PBES2 by own code on the standard library

An encrypted key is the `ENCRYPTED PRIVATE KEY` of RFC 5958 with PBES2 (RFC 8018). This is the
form OpenSSL writes and reads, so `openssl pkey` and the servers a leaf key is
copied to read it with the password. The legacy `Proc-Type` PEM encryption of
`x509.EncryptPEMBlock` is deprecated and weak, so it is not used. Go's standard library has
PBKDF2, AES-CBC and ASN.1, but no encoder of the format, and go-pkcs12 does not export its own,
so the structures and the padding are own code in `helpers.go` instead of a new dependency.

One password serves every CA, so `serve` and the CRL timer need one secret. It comes from
`SIMPLE_CA_KEY_PASSWORD` or a file, which fits systemd credentials and container secrets. The
terminal prompt needs `golang.org/x/term`, since the standard library cannot turn echo off.

Only the start of a command may ask, through `KeyPassword(true)`. Every other call passes
`false` and fails without a password, so `serve` never blocks a request on a prompt, and a
command without a terminal never waits.

A key is written encrypted whenever the command knows the password. A CA that has one is then
encrypted throughout without a flag on each command.

PBKDF2 with 600000 iterations takes a noticeable part of a second, so `loadKey` keeps each key it
read with the bytes of its file. `serve`, which loads the CA key for every request, derives the
key again only after the file changes.

## The token and certificate pages are part of serve

`serve --webui` serves the token page at `/tokens/` and the certificate page at `/certificates/`,
next to the index page, the signing form and the help, instead of commands of their own. One
server, one port and one certificate cover every page, the tokens that open the pages make a
per-process key unnecessary, and the pages share its trusted proxies and its logging. The pages
are off by default, as they change the CA directories, and their paths are names an issuing CA
cannot take, as `help` and `docs` are.

## The guides, downloads and package repositories are a site built apart from serve, and the help is a page of serve

The guides of `docs/`, and the pages of the release archives and the apt and dnf repositories when the
site has them, are a directory of finished pages and files, which `tools/site` writes from the Markdown with goldmark.
The executable and the image carry none of it, so they do not grow with the archives and the
repository of every release, and need no rebuild when a guide changes; one site serves every
instance of a version. The tool is a Go module of its own, so the module of `src/` and its
executables gain no Markdown library. A guide is written once, in Markdown, which GitHub renders
as well. The menu of the pages is the documentation list of the README, so the order of the guides
is kept in one place that GitHub shows as well, and the build fails on a guide missing from it.
The tool checks every relative link and heading of the guides before it writes one, so
a page with a broken link is never built. The guides need nothing but the checkout, while the
archives and the repository need a release and a signing key, so a site of the guides alone is
built and published without them.

`serve` follows what the site holds rather than a setting of its own: in a directory it looks for
`downloads/`, `apt/` and `dnf/` on each request, and of an address it asks for the page of each once at
start, so a site with or without one of them needs no change to `serve`.

The site has two forms, chosen at build time rather than by a script of the pages: for a web
server of its own, every link is relative and `index.html` describes simple-ca, so it works at any
path of any server; for `serve --site DIR`, the links start at `/`, the pages link back to the
index page of `serve`, and the index page of the root CA takes the description, so `serve` adds no
page of its own. The pages take the theme and the footer of `src/templates/theme.html`, the
template of the pages of `serve`, so the two look alike. `serve` serves the directory as it is
through `os.OpenRoot` and `http.FileServerFS`, so a link out of it is refused and a site copied
over it is served at once. With `--site URL`, `serve` links the guides, and the downloads and the
repositories when the other server has them, below every page, as it cannot know which of its pages a reader
starts on.

The one page clients of an instance need, `/help/`, is an `html/template` page of `serve`, drawn
with the theme of the other pages, whose commands hold the origin of the request, so every
`serve` has it, also one without a site. `docs`, `downloads`, `apt` and `dnf` stay names an issuing CA
cannot take.

## A setup code is exchanged for a token made at the exchange

`token create --otc` hands out a one-time setup code instead of the token, so the JWT never
travels in a message or a clipboard: it is signed at the exchange, for the client that exchanges
the code, and its validity starts then. `tokens-db.json` keeps only the SHA-256 of the code, so a
copy of the file gives no code, and the code holds 80 random bits, typed by a person in four
groups of base32. The code works once and expires, by default after 15 minutes, and
`--otc-network` keeps it to the network of its user. `/api/token-setup` needs no token, as its
caller has none yet, and looks through every CA for the code, as its user may not know its CA.

The token of a code has its JWT ID from its creation, which the exchange keeps, so a certificate
signed with the code names its token in its record like any other.

A code that signs a certificate is used up before the certificate is stored: the tokens are saved
first, as a secret is removed before its value is shown. A failed save stores nothing and leaves
the code. A certificate that cannot be stored afterwards leaves the code used and no record of
the certificate, which costs a new code, where the other order lets one code sign again while the
first certificate stays recorded.

## The APIs answer with data, not text

The JSON APIs of `serve` answer with structured data: names, lists, numbers, booleans and times
in RFC 3339, never text laid out for reading, such as the lines of `cert show` or the labels of
`token describe`. The pages and the commands lay the data out each for itself, so a client reads
a field without parsing, and a change of the wording or the layout of one changes no API.

A page of `serve` gets what it shows from its API, as the token, certificate, audit and secret
pages do, so a command can ask the same API: the page "Describe a token" and
`token describe --ca-url` both call `/api/token-describe`, which answers with the status and the
token as the token pages get it. `describeToken` lays the token out for the commands and the setup
code page, and `tokenAttributes` of `picker.js` the same way for the pages; `--json` prints the
data itself.

## Refused credentials hold their client back

A setup code holds 80 bits and a token is signed, but a client that sends credentials at a high
rate should still not get to try them freely. Every route that checks a token, a setup code or
an ID token shares one guard of `serve`, which counts the refusals of each client. Past the free
ones, it holds the client back for a time that doubles with each further refusal. A held client
gets `429 Too Many Requests` without its credential being checked, so a guess made while held
back tells nothing. The count is by address, after the trusted proxies, and by /64 for IPv6,
which a single host can fill with addresses. It lives in memory: `serve` is one process, and a
restart forgetting it costs an attacker the restart. A valid credential is held back too, since
telling a held client which credential is valid would undo the hold, and the hold of a lab
user mistyping a code is seconds, while a guessing client reaches the 15 minute cap at its 16th
refusal. An attempt is counted before its credential is checked, and once the free refusals are
used a client has one attempt checked at a time, so requests sent together get no more guesses
than requests sent in turn. A request without a credential counts as a refusal, since it is
audited as one and would otherwise fill the audit log unhindered; the pages ask for the token
before they call their API, so opening one counts nothing.

A browser sends a form to another origin without asking, so a page of any site could make refusals
count against the address of the person who visits it. `serve` therefore refuses a request of
another origin that is not a `GET`, `HEAD` or `OPTIONS` before any route or the guard, with
`http.CrossOriginProtection`. A client that is not a browser sends neither `Origin` nor
`Sec-Fetch-Site`, and `serve` has no route that a page of another origin should call.

The routes that take a JSON body check the content type, which reads nothing, then the guard and
the token, and read the body for an accepted token alone, inside the guarded attempt. A body that
is too large or malformed is not a refused credential, so it takes the attempt back and counts
nothing, and a client with a refused token or none gets 401 and is counted whatever it sends, so
a request cannot spend the work of reading and decoding a body before the guard has looked at
the client. The signing routes read the body outside `cert.IssueMu` and the lock of
`tokens-db.json`, which the signing takes after the first check of the token; the token is
checked again under them, since it may have changed meanwhile.

## The work of a request starts with what can exist

A request that cannot succeed should cost the least. `serve` therefore asks first whether the
file that could make the request succeed exists: a CA without `tokens-db.json` holds no token and
no setup code, and a CA with ACME accounts has the file, as its accounts are tokens, so the routes of tokens, setup codes and token describe skip it, and a CA without
`secrets-db.json` holds no secret, so `secrets.Take` does not take its lock, which would create
a lock file for it. The scripts of the pages of `--webui` and of the guides of `--site DIR` are
`404 Not Found` while those pages are not served; a test lists the embedded scripts and fails for
one that no list classifies. The differences from the earlier answers are for states no command
makes, such as a JWT that verifies against a CA with no `tokens-db.json`.

## The packages serve this machine only, and without the pages

The systemd unit, the Windows installer and the launchd agent start `serve` on `127.0.0.1`
without `--webui`: a package that is installed and not yet configured should expose neither the
CA nor the pages of tokens, certificates, audit and secrets, which take a token over plain HTTP,
to the network. The administrator sets `--address` and `--webui` for the hosts and pages that are
meant to be reached, and `--tls-cert` for HTTPS. The compose file and the Kubernetes manifest drop
`--webui` and keep `0.0.0.0`, since a container that listens on its own loopback is reached by
neither a published port nor a Service; the image listens on all interfaces without `--webui`.

## The CA of a route is a kebab-case name

The `{ca}` part of a route names an issuing CA only when it is a kebab-case name, the form
`ca create` gives them, with a `ca_cert.pem` in its directory. A path value is unescaped by the
mux, so it can hold `/` and `..`; checking its form, and not what it must not start with, keeps
every route inside the root CA directory. `simpleca.IssuingCAExists` is that test, for the
routes and for the CA URLs of the commands.

## Every URL is checked where it is read, in one of four shapes

The programs append paths to the URLs they are given, so each URL has the shape its use needs,
checked by `pkg/weburl`, which imports nothing of the module, so the client programs use it too:

- a server URL, scheme and host with an optional port only: `ca_publish_base_url` and
  `token-setup --url`. The programs add `/NAME` of an issuing CA and the
  paths of `serve`, so a path of its own would be doubled or point elsewhere;
- a CA URL, a server URL or a server URL and `/NAME`: `SIMPLE_CA_URL` of `request-token`, the
  `CA_URL` of `request-cert` and `google machine --ca-url`. A program that has the CA directory
  checks that `NAME` exists; a client learns it from the 404 of `serve`, which it reports as
  the missing issuing CA;
- an endpoint of another service, whose path is kept: `oidc.issuer`, the endpoints of its
  discovery document and the `token_uri` of a service account file;
- the issuer of the JWTs of token types, an `https` URL whose path is kept, without a query:
  `issuer` of `federation-config.json` and the issuer made from `ca_publish_base_url`.

A port is 1 to 65535, since `net/url` takes any digits. `simple-ca.json` is checked when it is
loaded, so a wrong URL is an error of every command and of `serve`, not a wrong certificate
extension or issuer.

## Untrusted strings are quoted with %q in messages, and escaped in listings

A value from outside the code, such as an argument, a path, a file, a certificate, a request or
the answer of another service, can hold a line end, a quote or a terminal sequence. In a message,
an error, a status line, an HTTP or ACME error, it is formatted with `%q`, so it cannot end the
message, forge another line or change the terminal, and a list of values is quoted item by
item. Listings show data and keep their columns, so their values are not quoted but escaped by
`simpleca.Printable`, which writes a rune that is not printable as `%q` does and keeps the rest,
a backslash too, so paths and the quoted values of the audit log read as they are.
`simple-ca-trust` has its own copy, since it imports nothing of the CA. Values whose characters
a check limits already, such as kebab-case names, hex serials and addresses, are printed as
they are, and the files the programs write keep their own formats.

## The programs read the current files alone, and MIGRATIONS.md has the steps from earlier versions

simple-ca, simple-ca-lite, the client programs and simple-storage read only the files, settings
and lock files of the current version: no setting is read under a former name, no format of an
earlier version is accepted beside the current one, and a setting that moved is refused as any
unknown setting is. The steps that bring a CA tree, a client machine or a script to the current
version are in `MIGRATIONS.md`, by the version before which they apply, so the code carries no
branch for a state it no longer makes, and the documents of the current version describe it
alone. A change of the files too large to make by hand has a script of the release,
`migrations/VERSION/main.go`, whose guide is in the same file. A file whose format
changes without a member that tells it apart, such as `tokens-db.json`, gets a `version` member,
so an earlier file is refused with the pointer to `MIGRATIONS.md`.

## A migration is an offline program of its release, apart from simple-ca

A migration is written once, for the files of one release, and run once on each tree, so it is a
program of its own, `migrations/VERSION/main.go` on the Go standard library and on
`migrations/lib`, what the migrations share, in the Go module of `migrations/`, built with
`make migrations` and not shipped with the packages or release archives. A migration within
simple-ca would carry each earlier format, and the code that reads it, for good, and grow with
every migration. A program that imports nothing of `src/` stays as it was when the formats of
simple-ca move on, and its binary runs on a CA host without a Go toolchain or Python.

A migration uses no code that changes with development: nothing of `src/` and no other module,
only the standard library and `migrations/lib`, which therefore only gains functions. It defines
the formats it converts itself, so what it writes does not change after its release.

A migration is offline maintenance, run with `serve` and the CRL timer stopped, by an
administrator who backs up the tree first and restores it if the migration fails, so it uses
plain writes in place, which keep the mode and owner of a file, with no lock, no temporary file
and no recovery of an interrupted run. It reads and checks every CA of the tree before it writes
anything, since a file of one CA may name the certificates of another, and it refuses a member it
does not know rather than drop it. A tree already migrated is left as it is.

## Every store has a compatibility and a consistency check

A store is read when a request or a command needs it, so a store this version does not read, such
as one of a tree that was not migrated, would let `serve` start and fail each request that reads
it. Each store therefore has a compatibility check, that this version reads it, run on every store
of every CA when `serve` and a session start, so they refuse the tree before they work on it. The
commands that read a store refuse it as they read it, so they run no check of their own.

`oidc-users.json` alone is optional at a start: it gives access to the OIDC users and nothing else
reads it, so `serve` reports an invalid one in its log, gives no user a profile and serves the rest
of the CA, where a mistake in a profile would otherwise stop the CRLs, ACME and the signing API.

A store also holds data that must agree with other data: a record with the copy of its
certificate, the newest CRL with `crl.pem`, an ACME order with the account token it names. These
consistency checks read every store of the tree and every certificate copy, which is too slow and
too broad for a start, so the command `verify` runs them with the compatibility checks, on demand
and after a migration. `verify` reads the stores without their locks, as a check of a tree that
does not change while it reads, so it runs with `serve` and the CRL timer stopped, as a migration
does.

The checks are in the package `verify`, a file per store, apart from the packages that own the
stores, since a consistency check reads several of them. A store is named by what it holds, not
by its file, and each error names its place, so a store kept other than in a file fits the same
checks. The checks call the readers of the packages that own the stores, so every format is
defined once; a reader that drops members it does not know, as the records of simple-storage do,
gets a strict check beside it in its package, such as `cert.CheckDatabase`.

A problem is an error unless the CA works on without what is missing, which makes it a warning,
`verify.Warning`, that does not fail `verify`. A record without the copy of its certificate is one:
the copy serves only the certificate page, `cert reissue` and the lookup by serial, which each go
on without it, while the record keeps the certificate in the CRL. A copy that does not read or
disagrees with its record is an error, as it gives wrong data where a missing copy gives none.

## The colour of the output is decided as Python decides it

A line of `verify` starts with its category, `OK`, `WARNING` or `ERROR`, coloured on a terminal
as Python's unittest colours passed, warned and failed, so a problem
stands out among the lines of the stores. Whether a stream gets colour follows the rules of
Python's `_colorize`, which the users of the CA hosts know from Python 3.13 and later: the
program's own variable, `SIMPLE_CA_COLORS` as `PYTHON_COLORS` is Python's, then `NO_COLOR`,
`FORCE_COLOR` and `TERM=dumb`, then whether the stream is a terminal. On Windows the console is
switched to virtual terminal processing, as the escape codes need, and gets no colour when it
cannot be. `--no-color` turns the colour off for one run without the environment. The rules and
the codes are the package `pkg/colorize`, which imports nothing of the module, so every program
that colours its output decides the same way.

## The certificate and CRL databases are JSON

A CA keeps its certificates in `certificates-db.json` and its CRLs in `crl-db.json`, each one
object with one array of records. The times are RFC 3339 in UTC, in one
form for every year. The arrays keep the order of issue, which a map keyed by serial would lose;
the serial is a field of its record and is checked to be unique when the file is read.

A certificate record holds the subject key identifier and the SHA-256 of the public key, so a
certificate can be found by its key without its file, as a key that is used again or a request of
a known key. The status is `valid` or `revoked`, and expired is derived from the expiry, so the
file never changes with time alone. The CRLs are recorded, each with its number, times and
entries, instead of a counter of the next number: the next number follows from them, and the
history of the CRLs is kept. The CRL number stays a number, a `*big.Int` that JSON writes as a
number, since RFC 5280 allows up to 20 octets.

simple-ca and simple-ca-lite do not look for the `index.txt` of `openssl ca`: a CA directory
without `certificates-db.json` is a CA without certificates, as the programs read the current
files alone.

## simple-ca keeps its files through simple-storage

Every file simple-ca reads and writes in a CA tree goes through simple-storage, a library of the
same author, in place of `os`: `simpleca.FS` is a `localfs.OS`, which takes paths as `os` does and
has its methods (`ReadFile`, `WriteFile`, `OpenFile`, `Stat`, `MkdirAll`, `Rename`, ...). One
library then holds the copy-on-write, the lock, the modes and the owners that simple-ca kept in
functions of its own, and a write handle is the lock: it is held from `OpenFile` until `Close`
commits or `Discard` drops the write. Its errors name the path given. The options are
`simpleca.FileOptions`, and the database store opened by `localfs.Open` uses them too.

The client programs (request-cert, token-setup, request-token and `request-token.env`, which
`simple-ca-wif google machine` writes) and the history of the interactive session write outside any CA directory, with no other writer to
keep apart, so they use plain `os` calls with no lock and no temporary file: before a step that
cannot be repeated, such as the use of a setup code, `client.CheckFile` refuses a directory, a
missing directory and an existing file without `--force`, except for the key of `request-cert`, which
is then used and not written, and the file is then written with
`os.WriteFile`; the history is appended to.

`certificates-db.json` and `crl-db.json` are `records` collections of one document each, keyed by
serial and number, with HTML escaped as `encoding/json` does, so their bytes are those
`json.MarshalIndent` wrote. The other JSON files are whole documents changed by `files.UpdateJSON`, which
reads, changes and writes under one lock and writes nothing when the change is `files.SkipWrite`.

Files that stay on `os`: the inputs a user names (requests, `--tls-cert`, `--tls-key`, the key
password file, `secret --file`, token files), which may be `/dev/stdin` or a pipe; the Google ADC
file, which belongs to gcloud; the anchor directories of simple-ca-trust, where p11-kit would load
a `NAME.tmp` left behind as a second anchor; `request-token.env` of the client programs, read only;
and the site directory of `--site`, which `serve` reads through `os.OpenRoot`, since
`http.FileServerFS` needs an `fs.FS` and nothing there is written.

## The files of a CA are locked by simple-storage's lock files and the operating system

A lock that is the existence of a file outlives a process that is killed, and then blocks every
issuance and revocation until someone removes it, ACME renewals unattended among them. The lock is
the file `FILE.lock`, made exclusively and naming the process, its host and the kind of write, and
on it the process holds `flock(2)`, on Windows `LockFileEx` on a byte past the content, which the
system releases with the process. A lock file whose process lock can be taken is stale and taken
over at once; a lock file holding the `PID` alone, as earlier versions wrote it, is read the same
way, so one left by a killed process of such a version blocks nothing. The CLI is the tool of a
lab and `serve` comes in for a long-lived lab or production, and the administrator keeps writing
the CA directory with the CLI while `serve` runs, without its API; the locks serialize those
writes and those of the requests `serve` answers at once. A lock per file, held only while its
file changes, keeps the many clients of `serve` from waiting on each other more than they must,
and is simpler to reason about than a lock of the whole directory with checks again at commit.
The directory is for the processes of one host, not for a file share. A lock that names the
process that asks for it
counts as held, so a process never nests two locks on one file. Where a file system refuses these
locks, a lock counts as held while its process runs on the same host.

The locks are nested in
one order only: `acme.json`, `crl.pem`, `ca_cert.pem` or `NAME_key.pem` and then `NAME_cert.pem`
first, `certificates-db.json` and `crl-db.json` last, and `tokens-db.json` is held with no other
lock: it is released before the certificate signed is stored, and an ACME request that changes an
account takes it alone. A key password and the key of a CA are read before any lock is taken,
so no lock waits on a person.

## The files that change are replaced, synced and keep their mode and owner

`serve` reads `crl.pem` on every request, so every file is written to `NAME.tmp`, which replaces
it. The new file is synced before the rename and the directory after it, since a rename that is
not on the disk is lost with the power, and with it a revocation or a used code. Windows syncs no
directory.

`MakeCRL` takes the lock of `crl.pem` first, which makes one CRL of a CA at a time, reads
`certificates-db.json` as last written, adds the record of the CRL to `crl-db.json`, writes the DER
files and commits `crl.pem` last. The record is saved before the CRL: an interrupted run then skips
a number, which RFC 5280 allows, rather than giving two CRLs the same one. `MakeCert` takes the
lock of the key file first and checks under it that the certificate does not exist, so two
issuances of one name make one certificate; `MarkRevoked` writes nothing for a certificate revoked
already.

A replaced file keeps its mode, owner and group, so `NAME.tmp` is given them before the rename: a
command run by root leaves the files of `serve` readable to it. Only root can give a file to
another account, and a group only to a member of it, so another account cannot replace the file:
the write is refused with a permission error. Writing it in place would give up the copy-on-write
that `serve` relies on, so an administrator runs the commands that change the files of `serve` as
its account or as root. A new file or directory gets exactly the mode given, whatever the umask,
and the owner and group of its directory when the account may give them. Windows has no owner or
mode to copy by these calls, so there the new file has those of its writer. The client programs
keep the owner of their writer, since they write in the directories of their users.

## The certificates name the DER files of the CA

RFC 5280 requires an HTTP URL of a CRL distribution point to give a DER CRL, and one of the CA
issuers a DER certificate. The certificates therefore name `crl.crl` and `ca_cert.crt`. The CA
directory holds both files, written with each CRL, so that any web server can publish them,
`simple-ca-lite`, which has no `serve`, among them. `serve` converts from the PEM files, `crl.pem`
and `ca_cert.pem`, so that it publishes the CRL a CA directory holds whatever wrote its DER file.

A new DER file takes the mode of its PEM file, and the owner and group of the CA directory, so that
an account that can write the one can write the other: a file made by root for the CA of `serve`
would otherwise stop the CRL runs of `serve`'s account.

## The CA directory is resolved, and a symbolic link beneath it stops a command

The CA directory may be a symbolic link: `cli.ResolveCADir` and simple-ca-wif resolve `--ca-dir`,
`SIMPLE_CA_DIR` or the working directory with `simpleca.RealDir` before anything else, and so are
the directories a user names for output, `--cert-dir` and that of a certificate given to `cert
pfx`. Beneath it no link is followed: simple-storage refuses a path with a link in any element with
`storage.ErrSymlink`, so a file or an issuing CA that is a link stops the command, which names it
and changes nothing; `crl create` checks `crl.crl` and `ca_cert.crt` before the databases change.
simple-storage follows no link of its own accord and has no handling of links; the one directory a
program trusts is resolved by the program. A link that another program makes in a directory of
the path during a call is not seen, since `os.Root` follows links and has no option not to; a
write checks its file under the lock, and a read checks that the file it opened is the file at the
path.

## Every issued certificate is kept by its serial in newcerts

The certificate files are named after the subject, which people and servers use, so a later
certificate of a name replaces the file of an earlier one that may still be valid. Every
certificate recorded in `certificates-db.json` is also written to `newcerts/SERIAL.pem` of its CA.
The copy is written before the record, so every record made has its certificate, and no key is
copied.

The directory gets the owner and group of the CA directory when the account may give them, so
that a command of root does not leave `serve`, which owns the CA, unable to issue. `newcerts` is a
kebab-case name, so it is refused as the name of an issuing CA.

## The group access to the private files is an environment variable, set on creation

`SIMPLE_CA_PRIVATE_GROUP_WRITE` makes the private files `0660` and the directories `0770`, so
`serve` and an administrator of the same group can both work on a CA directory. It is an
environment variable, so every program picks it up, the commands, `serve` and `simple-ca-wif`,
and a systemd unit sets it with `Environment=`. The mode is set with a chmod when a file or a
directory is created, so the umask does not change it, and an existing file is opened as it is,
since a group member cannot change the mode of a file of another account.

## A token adds no usages, and no certificate outlives its CA

The types of a token say what its certificates are for, so the signing API refuses a key usage
or extended key usage the type does not have; `cert sign` and the certificate page, used by the
operator of the CA, add usages. A validity that ends after the certificate of the signing CA is
refused on every path, not shortened, so the caller learns the limit; an issuing CA made without
`--days` and `days.ca` ends with its root CA, since the default of a root CA would always end
after it.

## The ACME server limits what its clients make it keep

Anyone who reaches the server may register an account, so the accounts of a CA, the orders of the
last 7 days and the contacts of an account, the names of an order and the unused nonces have limits, settings of
`acme` with defaults. An account stores only the members of its key that are read. The http-01
check follows a redirect only to the same name on the ports of HTTP and HTTPS, and tells the
client that a fetch failed, not why, so it cannot be used to probe the network of the server.

`acme.json` and the account tokens of `tokens-db.json` are not cached: each request locks the file
it changes, reads it and writes it back, so that two `serve`
on one CA directory do not overwrite each other. A lock held for the life of the process would
refuse the second one, and the files are small, as the limits bound them: `max_orders` counts every
order of an account that has not expired, whatever its status, since an order that is valid, or
invalid by a deactivated authorization, would otherwise free its slot and let the file grow with
the request rate for 7 days. The status of an order follows its authorizations when it is read,
so it is not kept in memory between requests.

A request is verified before anything is locked. The account of a `kid` is read from
`tokens-db.json` as it was last committed, without its lock and without `cert.IssueMu`, which is safe because a
writer replaces the file whole, and the signature is checked before the handler locks and reads
its files again for its own work. Each of finalize and revoke-cert also decides what it can before
the lock: finalize looks at the order, and parses the CSR for an order of the account that is
ready, and revoke-cert compares the key of a request signed with a bare key with the key of the
certificate. The outcome of a validation is written only to a challenge that is still being
processed and an authorization that is still pending, so the final states of RFC 8555, section
7.1.6, hold, and a write that failed is tried once more, since a challenge left being processed is
never started again.

## A duration is a whole number with at most one unit

Tokens live for minutes to years, and Go's durations stop at hours, so a year had to be written
as `8760h`. A duration is a whole number of minutes, or a whole number with one unit, `h`, `d`,
`m` or `y`; a month is 30 days and a year 365 days, fixed lengths, so a duration does not depend
on the date it starts. One unit and no fractions keep each value readable at a glance, and the
same form is read everywhere: the options, the pages and the configuration files.

## The packages are packed by the tools of their distribution from programs compiled on the host

`make deb` and `make rpm` compile the programs with the Go of the host and give them to
`dpkg-buildpackage` and `rpmbuild`, so the builder images need no Go. These run on the host, or with
`DEB_IMAGE` and `RPM_IMAGE` in a container of a builder image made once from `ubuntu:26.04` and `fedora:45`,
so that no package build installs tools and a Mac packs them too, with Apple `container`. One container
packs both architectures, as neither tool runs the programs. A builder image is one image of both
platforms under one tag, the version of its base image, so that a name serves every architecture. The registry of the builder images,
`REGISTRY`, is apart from that of the image `simple-ca` of a release, `SIMPLE_CA_REGISTRY`, which is
built for both architectures, so that what is pushed runs on either, whichever engine built it. A
release build, of packages or archives, takes the module versions of `go.mod` alone, so
that it does not depend on the checkouts a `go.work` of the machine names.
The `debian/changelog` is written from the newest `CHANGELOG.md` entry, which stays the one
history, and the units of the package are those of `src/systemd/` with `/usr/bin` in place of `/usr/local/bin`, so
the units are kept in one place. The units are neither enabled nor started on install, since
they need a CA that `ca create` makes first. Purge removes the user `simple-ca` but leaves
`/etc/simple-ca`, since it holds the keys of the CA.

The programs of the image are compiled on the host too, where the caches of Go are warm and
cross-compiling needs no emulation, and `src/Dockerfile` only packs them. They go to `.build/`, since
`bin/` is for the programs of the host.

## One local workflow builds the files for the type of the machine

`gitea-workflows/build-local.yml` is one job for the local runner, so that a development build needs no
server. No single machine builds everything: the macOS files need Xcode and the Windows installers need
Windows. The type of the machine alone therefore chooses the files, so that two machines of a type give the
same files. The workflow neither looks for tools nor installs them: the `Makefile` and the scripts of
`packaging/windows/` fail without the tools they need, `make dist` also when it cannot build
`simple-ca-trust`, so that no archive lacks a program.

## The workflow of the Gitea server starts by hand alone

`.gitea/workflows/` holds the workflows of a Gitea server, and `gitea-workflows/` those of the local runner,
so that the server lists only what it can run. Releases are frequent, the packages of each take about 100 MB,
and the space of the server is limited, so neither a tag nor a branch starts a build: whoever starts it chooses
the release that is worth storing.

Only the packages of a tag are published. Every release candidate of a version has the same package version,
and Gitea refuses a package it has already. A package is stored once, in the registry or as a download. The
packages go to the registries of Gitea itself, which sign them and serve both `apt` and `dnf`, so the workflow
holds no signing key.

One job builds the container image for both architectures. Go compiles the programs of each on any machine, and
`src/Dockerfile` only copies them, so a native machine of each architecture would save no emulation.

## A tag on GitHub adds to the release of its version only what the release lacks

An entry `x.y.z-N` holds the programs of `vx.y.z` with changes to the documentation or the packaging alone, so
its tag adds its packages to the release `vx.y.z` instead of making a release of its own: there is one release
for each version of the programs. Every tag builds all files, and the workflow uploads those that the release does
not have, replacing none, so a first release, a run repeated after a failure and a tag `vx.y.z-N` take one path.

The jobs are those of the Gitea workflows, with the same `make` commands and the same builder images. GitHub takes the
images from `SIMPLE_CA_REGISTRY`, the public registry of the image `simple-ca`, since it cannot reach `REGISTRY`. The
tag is checked before the builds, since `make` takes the version from `CHANGELOG.md` and not from the tag.

## The RPM packages are built with rpmbuild on Fedora, apart from the Debian ones

`rpmbuild` packs the compiled programs, with a spec file for each package, as the
upstream tool of the format, so no third-party packager is needed. The packages are built and
tested on Fedora alone, follow its packaging guidelines for scriptlets and users, and are release
files without a signature or a dnf repository. The programs are built from the module, not as
Fedora builds its Go packages, which vendors dependencies for the distribution.

The user comes from a `sysusers.d` file, which rpm reads itself. `/etc/simple-ca` is made by
`%post` only when it is missing, and is not a file of the package, so an existing directory keeps
its owner and mode and a removal leaves it, with the user that owns it. A running server restarts
on upgrade and the units stop on removal, as Fedora requires of a package with units; the Debian
package does the same.

## The audit log is slog lines in one file, copied to the journal or stderr by serve

The audit records are written by the standard library's `log/slog` with its `TextHandler`, which
formats and quotes the `key=value` pairs, so the format is one Go programs and logfmt tools
already read. The time comes first, keyed, as `TextHandler` writes it; `level` is left out, as
every record is of one level, and the message is the event.

One file in the root CA directory holds the records of the root CA and its issuing CAs, with the
CA in each record, so one file tells all that happened to a PKI. The records are written where
the actor is known, by the commands and the handlers of `serve`, not by the functions that
write `certificates-db.json` and `tokens-db.json`, which do not know who called them. Each record is one
appended write to a file opened for it, which needs no lock between the commands and `serve`,
and lets `logrotate` move the file. A record that cannot be written stops no change, as a full
disk should not stop a lab CA from issuing.

`serve` also copies each record to a stream, so its records reach the log of a container, which
reads stderr, and the systemd journal. Under systemd, `serve` sends them by the journal's native
protocol, in place of stderr, so each key becomes a journal field to search by. The standard
library has no journal client; the protocol is one datagram of `KEY=value` lines to a Unix
socket, which a few lines of `net` send. The stream is detected from `$JOURNAL_STREAM` rather
than configured, as systemd sets it exactly when the stderr of a service is the journal. Linux
alone has the journal, so macOS and Windows write stderr. The commands write the file alone,
so their records do not mix with what they print.

## serve logs every record in the format of the audit records

Everything `serve` logs, its start, its pages, warnings, errors and the requests, is a `slog`
record of the same handler as the audit records, so one stream has one format that one parser
reads, and the journal gets the fields of every record. The default logger of `slog` is that
handler, and the `log` package writes through it, so a message of the standard library, such as
one of `net/http`, is a record too. The level of a record gives its journal priority and is left
out of the line, as in the audit log. The request log is off unless asked for.

## serve stops on SIGINT and SIGTERM by finishing what it started

Without a handler, Go ends a program on `SIGINT` and `SIGTERM` at once, which cuts off a signing
request after its token was used, an ACME validation before its result is recorded, and a purge of
tokens. `serve` takes both signals with `signal.NotifyContext` and stops with
`http.Server.Shutdown`, which closes the port and lets the requests in progress finish; then it
waits for the ACME validations it started and for the purge loop. Copy-on-write already keeps the
files whole when a process is killed, so the wait is for the work, not for the files.

The wait for requests is bounded by 60 seconds, the `WriteTimeout` of the server, since no request
may run longer anyway; the requests still running then are cut off and `serve` exits with an error,
so the stop does not hang. systemd waits 90 seconds by default before it kills a unit, which covers
the 60 seconds and the 10-second timeouts of an ACME validation. The handler is removed once the
first signal arrives, so a second Ctrl-C ends `serve` at once, as a person at a terminal expects.
`serve` exits 0 after a stop, so `Restart=on-failure` of its unit does not start it again.

`runServeContext` is `serve` with a context in place of the signals, so the tests stop each server
they start by cancelling its context, and wait for it, before they reset the settings of `serve`,
which are package variables.

## serve makes CRLs on a call to /api/crl, and the CRL timer writes them locally

A process with access to the CA directory makes the CRLs itself, under the locks, whether `serve`
runs or not, so `simple-ca-crl.service` runs `crl create --all` on `/etc/simple-ca` and works on
a host without `serve`. `/api/crl` is for a machine without the CA directory: `crl create
--ca-url` asks `serve` to make the CRLs there.

The call has a scope of its own, `crl`, since a job that renews CRLs needs neither signing nor
the certificate page, whose scope `certs` also issues and revokes certificates; a stolen token of
the job can only make CRLs early. The endpoint is part of the API of `serve`, not of `--webui`,
so it does not depend on the pages being served. `all` makes the CRLs of every CA in one call
with one root CA token, as `crl create --all` does. The client mode lives in the main package,
since `simple-ca-lite` has no `serve` to call and does not link `net/http`.

## The commands and serve share core functions that print nothing

The functions that issue a certificate, make a CRL or revoke a token return their results and
print nothing; the commands print and ask, and `serve` answers and logs. A function written for
a command, which prints to stdout or asks on a terminal, is not called by `serve`, whose stdout
is not a terminal and whose output is its log.

## The lists of the pages are searched in the browser

The token and certificate pages search and filter their lists in the browser, over the list the
API answers with for a CA, and the API takes no search. A CA holds hundreds or a few thousand
tokens and certificates, which one answer carries, and the data is already structured. So the
search answers each keystroke without a request, and matches the fields as the page shows them,
such as the addresses of prefixes. The search and the filters are kept in the address of the
page, as the CA is, so a reload or a link shows the same list.

## The pages refresh by asking the API again on a timer the browser keeps

The token, certificate, audit and secret pages refresh by loading the CAs and their list from the
API again, as a sign-in does, on Refresh and on a timer in the browser; `serve` pushes nothing.
The lists change seldom and one answer carries a whole list, so a request a minute costs little,
and `serve` keeps no connection or state per page. Loading the CAs too shows CAs added or removed
and their themes. The search, the filters and the columns live in the address, so a refresh keeps
them. The setting is one for all the pages, kept in the browser as the theme is, and the
intervals are a few fixed choices, the shortest 30 seconds, since the audit page answers with up
to 1000 records. A refresh draws the list anew, so the timer skips while a dialog or a chooser is
open, which keeps what is typed or chosen there; the login dialog open after a refused token stops
it too, so a refused token is not sent again and again. A hidden tab waits, and the next timer
starts when a refresh ends, so refreshes never overlap.

## The OIDC sign-in is a public client in the browser that gets a stored token

The pages run the authorization code flow with PKCE themselves and redeem the code from the
browser. `serve` holds no client secret and no sign-in state, and needs no route to the token
endpoint of the provider, only to its discovery document and JWKS. Entra ID allows this for a
single-page application redirect URI only, and Keycloak for a public client with the origin of
`serve` in its Web origins. One redirect URI, `/oidc-callback`, serves every page, which keeps the
registration of the client of the pages to one entry; `request-cert` has a client of its own.

The ID token is exchanged once for a token of `tokens-db.json`, and is not accepted as a bearer
token. The pages, the signing API and the scripts then see one kind of token, with its scopes, CA
and clients. A token is listed, renewed and revoked as any other, and lives as long as its
profile says, not as long as the ID token. The sign-in is another way to hand out a token, next
to a setup code, and `/token-setup` shows the token for scripts. Since a sign-in makes the token
again, access is taken away in `oidc-users.json` or at the provider, not by revoking the token.
The nonce of an ID token gives one token, so an ID token read on its way makes no second token.
The name of a token made by the sign-in belongs to its OIDC user, and a token of that name that
is not the user's is never replaced.

A user has one token per CA, so the sign-ins of a user do not pile up tokens in
`tokens-db.json`. A new sign-in replaces that token, which a user may not know is used elsewhere,
in a script or another browser. So a sign-in with an active token stops and asks, and the ID
token is used up only once a token is given, so the answer goes back with the same ID token.
Giving the active token again, unchanged, lets browsers share it, but hands one JWT to every
sign-in of the user while it is valid; it is therefore offered only with `oidc.reuse_token`.

A user gets the profile of the first rule matching the user or a group, in the order of the
file, so the file reads top down. A role whose value names a profile gives it without a rule.
Entra ID app roles and Keycloak roles are given to users and groups at the provider, and they
carry their value in the ID token, unlike Entra ID groups, which are object IDs and drop out of a
token past 200. The rules come first, so a named user or a group can be given a profile other
than that of the user's roles.

## A user signed in with OIDC gets their own certificate with a token of the scope self-cert

A `sign` token with the type `user` signs any email address of its domains, so it cannot tie a
certificate to the person who holds it. The certificate of a person is therefore issued to the
person signed in: the OIDC sign-in records in the token it makes the profile, the email address
and the name from the ID token that `serve` verified, and `/api/self-cert` issues, for that token
alone, a certificate whose CN is that name and whose email address is that address. A CSR gives
its public key alone, and its subject, SANs and extensions are not read, so no part of the
request can name another person. An `email_verified` of `false` records no address, since some
providers let a user set an email address they do not own, and `email_domains` of the profile
limits the addresses a provider may vouch for. Each request issues a certificate and none is
revoked, as with the signing API: a user may hold one per device, and the validity of the profile
bounds them.

The right to the certificate is the scope `self-cert`, which the OIDC sign-in alone grants, to the
tokens of a profile that gives a certificate. `token create`, the token page and `token.scopes` of
a profile cannot grant it, and the scope `*` does not stand for it, so an administrator's token
that opens every page gets no certificate in another person's name, and the right of a person to
their certificate is never handed on with a token. The profile is read again at each request, so
a profile that stops giving a certificate stops the tokens made with it, and revoking the token
stops it too.

The OIDC sign-in issues certificates of people, never of servers, which get theirs, and renew
them, with tokens. A profile lists its types, and a type is admitted by its extended key usages,
not by its name: the administrator defines user certificate types of their own in
`simple-ca.json`, and a name says nothing of the usages a type carries. `user_ekus` is a rule of
`require`, `allow`, `and`, `or` and `not`. `allow` closes the set, so a usage that no rule names,
a server usage or one of a private OID, keeps a type out; a prohibition is `not` of `require`, so
the rule has no key that only repeats another. A type also needs the user name rules, since the
subject is made from the claims.

The profile that gives a token also gives the certificate, chosen by the same rules and roles, so
`oidc-users.json` has one way to give access. `token` and `certificate` are sections of the
profile, and a profile with neither keeps its earlier meaning, a token of the defaults. The
certificate names its own CA, `certificate.ca`, apart from the `ca` of the token: the CA that
hands out the tokens of servers is not the one that signs the certificates of people, and a
profile gives a certificate only when a CA is named for it. A profile of a certificate alone gives
a token of `self-cert` alone, so its user signs in like any other and opens no page.

`request-cert --oidc` and `--oidc-device` take the same way, for a machine where the certificate
is used, such as a server, or where `serve` runs without its pages: they sign the user in,
exchange the ID token at `/api/oidc-token` for a token, and request the certificate at
`/api/self-cert` with it. They sign in as a public client of their own, `cli_client_id`, not as
the client of the pages. The two need different registrations: the pages a single-page
application redirect URI with CORS, `request-cert` a loopback redirect URI of any port (RFC 8252)
and the device authorization grant, which Entra ID allows only for a public client of the desktop
platform. A client of its own keeps those grants off the client of the pages, and lets the
provider give its roles and assignments apart: a role on one client gives nothing through the
other, since the segment `CLIENT_ID` of a claim path is the client the ID token was issued for.
Its token is one of its own, `NAME-cli`, of the scope `self-cert` alone and valid for 10 minutes,
replaced at its next sign-in: a user has one token per CA, so taking the token of the profile
would replace the token of the user's browser, and `request-cert` needs no scope but the
certificate.

The device authorization grant sends no nonce, and its ID token may hold none, so an ID token of
`cli_client_id` is known by its nonce, or by its SHA-256 without one, for the time it is valid;
either way it gives one token. An ID token of the pages still needs its nonce, which the pages
always send.

A key the page has `serve` make goes into the PKCS#12 file of the answer and nowhere else; `serve`
keeps no copy, unlike `cert create`, whose keys are kept to make PKCS#12 files later. A person
who wants the key never to leave their machine sends a CSR instead, or uses `request-cert`, which
makes the key locally.

The claim settings of the `oidc` section, `user_claim`, `groups_claim`, `roles_claim`,
`email_claim` and `name_claim`, are lists only, also for a single claim. One shape needs no
decoder of its own for the settings, and reads the same in every file that holds them.

## The SSO providers are a list next to the oidc section, and the client keeps its caches by issuer

A CA can have users at several identity providers, so `simple-ca.json` takes `sso_providers`, a
list of the settings of `oidc`, each with an `id`. The `oidc` section stays as the one provider
with the id `oidc`, so an existing file works unchanged, and the two exclude each other: a file
with both has no order that is right for everyone, so it is an error. The `id` is the name the
page, `request-cert` and the audit log know a provider by; a label would change when it is
reworded, and the issuer may be shared by two clients.

The pages list the providers from `GET /api/sso` and the user chooses one in a dialog opened by
Login with SSO, a second control of the header beside Login, so the login dialog keeps to tokens.
`GET /api/oidc` stays for older `request-cert` clients and answers with the default provider, the
first one with a client for `request-cert`, else the first one; the exchange of an ID token names
its provider, and without a name takes the default one, for the same clients.

`oidc.Client` keeps the discovery document and the JWKS keys by issuer, not for the one issuer
of the settings, so the providers share nothing but the single-use nonces, which are unique in
every provider. A provider that fails discovery is left out of the list, and the others still
sign in. `oidc-users.json` is one file for all providers, since a rule names a user or a group,
which a provider's claims give, and a second file would add a setting nobody asked for. A token
records its `provider`, which `/api/self-cert` reads to take the email claim of the provider that
made it; a token of an older version has none, and is matched by its issuer.

## The OIDC sign-in is tested against Vault by a suite outside the Go tests

The Go tests sign in against `httptest` providers that the tests write, which check simple-ca
against its own reading of OpenID Connect. `tests/oidc-vault/` checks it against a provider of
its own: the identity OIDC provider of HashiCorp Vault Community Edition, which runs on any
machine without an account, in memory with `-dev`, and is configured entirely through its API, so
a run needs no browser and starts from nothing. The suite signs in as the Vault UI does, with the
Vault token of a userpass user at the authorize API, which answers with the code instead of a
redirect.

The suite is Python with the standard library alone, as the control scripts are, so it runs
wherever simple-ca is built, without a Go test binary that would need Vault beside it. It tests
the programs `make` builds, and never compiles them itself; a remote Docker engine gets them
in the build context of the image of the suite. It runs on this machine, in
an LXD container, or in three containers, Vault, serve and the checks, so that serve and the
checks reach Vault by a host name that is not a loopback address. It is apart from the Go
tests, since it needs Vault, LXD or Docker, which the build of the programs does not.

## The CA core is pkg/simpleca with a subpackage per domain, and the client code pkg/client

`simple-ca`, `simple-ca-lite` and `simple-ca-wif` share the code of a CA, so it is the public
package `pkg/simpleca`, under `pkg/`, split into a subpackage per domain. A program imports the
domains it runs and no others, so `simple-ca-lite` links no ACME, OIDC or token code, and each
package is read and tested alone. Each package imports only the packages of the rows before it,
so there are no import cycles:

| Package | Holds |
|---|---|
| `pkg/simpleca`, the base | the settings of `simple-ca.json` and their types, keys and the password, the helpers, the audit log and the storage functions over simple-storage |
| `jose`, `cert` | JWS, JWK and the signing of JWTs; the certificate types, CAs, certificates, requests, revocation, CRLs, the certificate and CRL databases and PKCS#12 |
| `tokens` | the token store, the table of the scopes, setup codes, token types and the JWTs of federation |
| `acme` | the ACME server with its handlers, whose accounts are tokens of the token store |
| `secrets` | the store of the one-time secrets, encrypted with keys derived from their codes |
| `oidc` | the OIDC client, the profiles of `oidc-users.json` and the sign-in handlers |
| `verify` | the compatibility and consistency checks of every store, a file per store |
| `cli` | the commands of the groups `ca`, `cert`, `crl` and `key` |

`Config` holds the sections of every domain by value, so their types stay in the base package,
which imports no subpackage. The logic over a section is a function of the package that owns
it, not a method on `Config`: `cert.Types`, `tokens.Types`, `tokens.Issuer`, `acme.Limits` and
`oidc.Resolved`. Only `cert` imports go-pkcs12.

`acme` and `oidc` take what belongs to `serve` through hooks, package globals that `main` sets
at its start, in an `init`: for both, the client address, which reads the trusted proxies of
`serve`, and for `oidc` also the JSON replies and errors of `serve`, the guard of refused
credentials and the sign-in page, which `main` renders with its templates and theme. `serve` is
one per process, so a global holds what a parameter would pass on every call, and the packages
need nothing of `main`.

Package `main` of `simple-ca` keeps what only it runs: the token and audit commands, the REPL,
`serve`, the signing API and the web UIs. The tests of a package's own functions are in the
package; those that run commands through the command table are in `cli`, and those of what
`main` keeps stay in `main`. The parser of the lines of the REPL is `pkg/replline`, which imports
nothing of the module, so it is tested alone.

The tests open no terminal: the line editing of the REPL, the password prompt and the
following of the terminal size need one, which the standard library cannot make, and are not
tested. The `main` functions, and the commands that cache a key password, run in a child
process of the test binary, so their exit codes are checked and the cache of one test does not
reach the others.

The client code that `request-cert`, `token-setup`, `request-token` and `simple-ca-wif` share,
the requests to `serve` and to the clouds and the settings of `request-token.env`, is the package
`pkg/client`, so each program reads and writes `request-token.env` with the same code.

## The theme colours win by the specificity of their selectors

The Tailwind browser build appends the stylesheet with the built-in colours after the style of the
theme, so with equal selectors the built-in colours win. The theme sets its light colours on
`:root:not([data-theme="dark"])` and its dark ones on `:root:root[data-theme="dark"]`, which
outrank the built-in selectors in any order, and a role set for the light theme alone keeps its
built-in dark colour. Built-in colours in a cascade layer would lose to the light colours of the
theme in the dark theme as well.

## simple-ca-lite is a program of its own over cert and cli

A host that only makes and signs certificates, such as one keeping a root CA offline, needs no
server, tokens, pages or session. `simple-ca-lite` is a program of its own, `cmd/simple-ca-lite`,
rather than a build tag or a mode of `simple-ca`, so its archive and its Debian package hold one
small executable with nothing of `serve` or its embedded files, and a release builds
it as it builds the other programs. Its commands are the groups of `cli.CertGroups()`, the same
functions `simple-ca` runs, so the two have the same options, help, files and audit records, and
either works on the same CA.

`simple-ca-lite` may leave features out, but what it does it does as `simple-ca` does, writing
`audit.log` and every other file, since both work on the same CA directory. A side effect of a
certificate command therefore belongs to the shared packages and never to package `main` of
`simple-ca` alone. `TestLiteParity` (`src/lite_test.go`) runs the commands of `cli.CertGroups()`
with both programs and compares their status, output and CA directory after each one, with the
values that differ between two runs, such as serial numbers and dates, masked.

The issuing CA names that the pages of `serve` take are refused by `cert`, so a CA made by
`simple-ca-lite` can be served by `simple-ca` later.

## The limit of a request body is set by its handler

Each handler that reads a request body sets its own limit, `http.MaxBytesReader` with a constant
beside it: the signing API, the setup code exchange, the forms, the pages, ACME and the OIDC
sign-in. A handler knows the largest body it accepts, as a setup code is short and a request with
a CSR is not, and a package has no limit of another package to depend on, so `acme` and `oidc`
need nothing of `main` or of each other for it.

## simple-ca-wif calls the Google REST APIs with Application Default Credentials or a given token

`simple-ca-wif` sets up the pool, the provider, the service account and the role bindings with
plain HTTPS requests to the Google REST APIs, on the Go standard library, so it adds no
dependency, as the Google SDK would. Its access token is the one given with `--access-token` or
`GOOGLE_OAUTH_ACCESS_TOKEN`, or else one of the Application Default Credentials file that
`gcloud auth application-default login` writes or `GOOGLE_APPLICATION_CREDENTIALS` names: the
refresh token of an `authorized_user`, or a JWT signed with the key of a `service_account`. The
metadata server is not used.

Each step reads what exists first and leaves it alone, so `google setup` can be run again. It
refuses what it would have to replace, such as a provider with another issuer, but the keys of an
existing provider are replaced when they differ from those of the CA, so running it again after
a key change uploads the new keys.

## Downloads carry SHA-256 sum files, and the package repositories are built in containers

The downloads page of the site lists each archive with the SHA-256 of `NAME.sha256` beside it, as
GitHub shows a SHA-256 digest beside each release asset, rather than an OpenPGP signature. The sum
shows that a file is the one that was published there; who published it rests on the server the
client trusts.

The apt repository is a prepared directory: the control files of the `.deb` files are compressed
with xz or zstd, which the Go standard library cannot read, and apt needs a `Release` signed with
OpenPGP. The repository is built and signed in a
container of the Ubuntu builder image with `apt-ftparchive` and gpg instead. The repository is flat, one directory
and one channel, with the sources line `deb URL/apt ./`. The container mounts the
packages and the signing key, as that of `make deb` mounts the package, so one local engine builds both. The
key stays out of the image layers, and its copy is removed at the end, also when a command fails.

The dnf repository is built the same way on Fedora, with `createrepo_c`. dnf has two separate checks, of
the metadata of a repository and of each package, and Fedora signs its packages, so both the metadata and the
packages are signed, and the `.repo` file of the page turns both checks on. Only the copies in the repository
are signed: the packages of `dist/` are built without the key.

There is one builder image for each distribution, which holds the tools of its packages and of its
repository, so each has one Dockerfile and one tag to keep up to date.

## The Go module is src/, the build context of the tests and the packages

The image of the tests builds from `src/`, and the packages from a copy of it, which holds the Go
module with what it embeds, the systemd units and the package sources, and nothing else, so no ignore file
picks their files. A module in a subdirectory has the
path `github.com/skoszewski/simple-ca/src`.

## The CAs of another PKI are signed by an issuing CA of path length 1 with the scope sign-ca

Another PKI, such as that of a VPN appliance, keeps its own issuing CAs, which sign its leaves,
and has them signed by simple-ca so they chain to its root. The hierarchy has three levels: a
root CA of path length 2, an issuing CA of path length 1 that holds the tokens of the other PKI,
and the CAs it signs, of path length 0. `ca create --path-length` chooses the path length per CA
and refuses one its root CA cannot hold, so the default of two levels stays as it was.

The CAs are signed at `/NAME/api/sign-ca` of that issuing CA, not by a certificate type of
`/api/sign`: a type gives key usages and name rules of leaves, and a CA certificate needs basic
constraints, its subject CN alone and no SANs, none of which a type or a request should set. The
certificate is always of path length 0, so the other PKI cannot add levels below it. The scope
`sign-ca` is only for an issuing CA of path length 1, checked when the token is made and when it
signs, and `*` does not stand for it, as for `self-cert`: a token of every scope made for the
pages must not sign CAs. A token with `*` may still grant it on the token page, so the operator
of the pages can make one. The answer holds the root CA in `chain`, unlike `/api/sign`, so the
other PKI can check the whole path against the root it was given; storing, recording, the errors
and the counting of refused tokens are shared with `/api/sign`.

## ca create replaces files only when told which

`ca create` stops when any file it would create exists, so that no run changes a CA by accident,
also one that was left incomplete. Each way of writing over files is an option that says what
happens to the key: `--recreate` keeps it and never writes it, `--force` replaces it with the
files that belong to it, and `--csr` has none. `--recreate` keeps the subject and the subject key
identifier byte for byte, as the certificates signed before name their issuer by them. Every
replaced file is kept under the serial number of the certificate it belonged to, so that a set of
files can be told apart and restored.

## A CA of another authority is an external CA in a directory under the root CA

`ca create --csr` puts the certificate in a directory directly under the root CA, also when an
issuing CA signs it, so that every CA keeps one level of directories, one name and one URL; the
signer is read from the certificate. The directory holds the certificate alone. A directory with
neither a key nor a `certificates-db.json` is taken as such a CA, so an issuing CA whose key is moved away
keeps its database and its tokens as before. Only showing and publishing its certificate apply to
an external CA, and every other use is an error: its authority holds the key and knows what it
issued and revoked, so a listing, a CRL, a token or a page here would claim what simple-ca cannot
know or do. What changes the certificate is an act of its signer, `ca create --csr --force` and
`cert revoke`. `ca create --force` does not turn an external CA into a CA of a new key, as that
would take its name and URL away from the authority.

## A one-time secret is encrypted with a key derived from its code, and removed when it is shown

A secret is handed out as a setup code is: the creator gets a one-time code, and its holder sees
the value once, at `/api/get-secret` or on `/get-secret`, which need no token and look through
every CA, as `/api/token-setup` does. Unlike a token, which the server signs anew at the exchange,
a secret has to be stored until then, so its value is encrypted with AES-256-GCM under a key that
HKDF-SHA-256 derives from the code and a random salt of the secret, with its CA and name as
additional data. The store keeps the SHA-256 of the code to find the secret, and the ciphertext,
so a copy of `secrets-db.json` discloses no value without its code, which the
server never stores. The 80 random bits of the code make an offline search of the store as
infeasible as one of the token setup codes.

The value is removed when it is shown, and an expired secret when its CA's secrets are next
saved, so no value outlives its code. A secret is kept per CA, in its directory, with the same lock
and storage as its tokens, so a token of an issuing CA
manages the secrets of its own CA alone. The scope `secrets` opens the secret page, and `*` stands
for it, as it does for the other pages: the holder of every scope of the pages is the operator who
may hand out secrets.

## The Apple trust profile is not signed

`serve` offers the certificates of `ca_bundle.pem` as an Apple configuration profile at
`/trust.mobileconfig`, a plain XML property list. A signed profile is a CMS SignedData whose
signer the device shows as verified only when it already trusts its certificate, which is the
trust the profile is there to add; signing it with a CA key would also need the key and its
password in the server, and an ML-DSA key cannot sign for Apple devices. Without a signature the
profile is written with the standard library alone. The device shows it as unverified, and the
user confirms the installation, and on an iPhone or iPad turns on full trust of the root CA, as
for any root CA installed by hand.

## The Apple trust profile takes its identifiers and UUIDs from the keys of the CAs

Apple devices take a profile whose top-level `PayloadIdentifier` is that of an installed one as
its update, and match its payloads by `PayloadUUID` on macOS and by `PayloadIdentifier` on iOS
and iPadOS. The profile is therefore the same for every download and for every certificate of the
same keys: the identifier is `simple-ca.` and the first 8 bytes, in hex, of the SHA-256 of the
root CA's `SubjectPublicKeyInfo`, each payload adds `.root` or the directory name of its CA, and
each UUID is an RFC 9562 version 8 UUID of the first 16 bytes of the SHA-256 of the key of its
certificate, the top-level one of that hash with the prefix `simple-ca trust profile` and a line
feed, so it differs from that of the root payload. A root CA reissued with the same key updates
the installed profile, and one of a new key installs beside it, as a new trust anchor should. Two
CAs of one key share a UUID, but not an identifier.

## Times are shown in local time and kept in UTC

The files of a CA, the audit log, the API answers, ACME and the `--json` outputs hold times in
UTC, so they compare and sort the same on every host. What a person reads shows local time: the
commands format with the time zone of the process (`TZ` or the system), and the pages of `serve`
with that of the browser, since the reader of a page may be in another zone than the server.
serve therefore puts the times of its own pages into `time` elements in UTC, which
`/assets/webui/time.js` rewrites, and the tables of the pages format the UTC times of the API with
the same script. Both use the layout `2006-01-02 15:04:05` followed by the short name of the zone.
Token attributes carry their time apart from their text, so token describe and the setup code page
share one list of attributes and still format the time each for its reader.

## The CA runs in production on servers that only its administrators log in to

Installations on macOS and Windows desktops are not meant for production use, and as such are out
of the scope of security analysis. A Windows Server does not let regular users log in, so a CA on
it assumes that only the Windows administrators and the PKI administrators log in. Anyone else who
gains administrative rights can access any secret of the machine anyway. Of the Windows programs
only the installer sets an access list on the CA directory; `ca create` and
`service windows install` set none.

## The services of macOS and Windows are commands of simple-ca

`simple-ca service macos` and `simple-ca service windows` install `serve` and the daily CRLs, so a
user of an archive needs no other program: no Python next to the executable on macOS, and no
script or third-party service wrapper on Windows. The command that installs is the program that
runs, so the executable of the agents and of the service is the one that ran the command, and the
programs of one archive are of one version. `cli.Run` walks the groups to any depth for this
(`service macos install` is a group in a group).

The commands of the other system compile everywhere and refuse at run time. The parsing of their
options is common code, tested everywhere, and what touches the system is behind a build tag on
Windows (`service_windows.go`, with a stub for the other systems) or a replaceable `launchctl`
runner on macOS.

macOS: each plist is a template of the program, filled with the full paths of the executable, the
CA directory and the logs, and with the environment variables of the options naming files. A test
compares them with golden files, which are the output of the earlier Python installer.

Windows: the service is registered with the command line `simple-ca.exe serve --ca-dir DIR ARGS`,
the same a console runs, and `svc.IsWindowsService()` decides in `serve` whether the service
control manager started it. The service control manager has no environment per service that the
docs describe, so everything the service needs is on its command line: `--ca-dir`, and
`--key-password-file` and `--log-file`, which `serve` and `crl create` take for it. The account is
LocalService, since `serve` needs no rights beyond its CA directory; a password-less account of
the system keeps a secret out of the registration. The service logs to the Event Log, whose
source is registered with the message file of EventCreate.exe, since a service has no standard
error, or with `--log file` to a file. The daily CRLs are a scheduled task run as SYSTEM, the one
account the task scheduler documents for `schtasks /create` without a password, from an XML
definition, since the documentation does not say how to quote a program with arguments in `/tr`.
`serve` reports a wait of 70 seconds when it stops, more than the 60 seconds it waits for its
requests.

## The Windows installer is an MSI of WiX 7, next to the zip

The release has `simple-ca-X.Y.Z-windows-<arch>.msi` beside the zip, since an MSI is the format an
administrator deploys, upgrades and removes with the tools of Windows, and the zip needs a script
to do the same. The MSI registers the service itself with `ServiceInstall`, so it needs no
`simple-ca.exe` run at installation; the Go installer stays for the options the MSI does not have
(account, log file, password file). WiX is pinned to 7.0.1. Its EULA is accepted by each builder
and by the workflow on GitHub, and not by `build-msi.ps1`, so that running the build of a clone does not accept
a license agreement for the person who runs it. The WiX schema has no attribute for the
delayed start and no element for a task of the Task Scheduler, so deferred custom actions run
`sc.exe config` and `schtasks.exe`; the task of the MSI is a plain daily task without the run
after a missed start, since a `/tr` string is the only way to give `schtasks` a program with
arguments without an XML file whose paths the installer would have to write. The CA directory
`C:\ProgramData\simple-ca` is created by the installer and written to the service as
`[CADIR].`, since a directory property ends with a backslash that would escape the closing quote.
The service, the task and the other settings belong to the administrator after the first
installation, so an upgrade replaces the programs alone. The actions that write settings are
conditioned on a first or a clean installation. The previous version is removed after the new one is
installed (`Schedule="afterInstallExecute"`), since removed first it would delete the service, while
removed last it shares the component of the service with the new one. With that order the file
version rules of Windows Installer apply to the installed programs: a program is replaced by one with
a higher file version, so every build gives the programs the version of `CHANGELOG.md`. Go has no
build option for it, so `goversioninfo`, at a pinned version and outside `go.mod`, writes it to a
resource file that `go build` links. The CA directory is a permanent component, as Windows Installer
otherwise removes it when it is empty.

A first or clean installation runs `icacls` on the CA directory, since the folder may exist and hold
files, and Windows Installer does not document what `PermissionEx` does then. Windows Installer has
no search that tells whether a folder is empty, so the warning comes from a JScript custom action,
which needs no compiler, unlike a DLL; VBScript is deprecated. The rights of the files are reset by
a second function of the script, folder by folder, since `icacls /t` follows a junction, also with
`/l`, and would rewrite the rights outside the CA directory.

The installer is built on Windows alone, by `build-msi.ps1` from the zip of `dist/`, so that the
installer holds the programs of the archive. `validate-msi.ps1` validates it with Windows
Installer, apart from the build, since the validation depends on the rights of the account that runs it.

The dialogs of the installer are those of `WixUI_InstallDir`, copied into `simple-ca.wxs` with the
dialog of the CA data folder inserted before `VerifyReadyDlg`: the dialogs of the WiX set cannot be
rerouted from outside, since a row of the set that sends `InstallDirDlg` to `VerifyReadyDlg` stays
when another is added. The events of the OK button of `BrowseDlg` belong to the set and are part of
the copy. The license page shows `LICENSE`, converted to
RTF by `build-msi.ps1`, so the license text exists once in the repository.

## simple-ca-lite has installers of its own

`simple-ca-lite` is a product of its own in its archives and packages, and so in its installers: the
MSI has its own upgrade code and folder and the pkg its own identifier, so it is installed, upgraded
and removed without touching `simple-ca`. It has no service, so `simple-ca-lite.wxs` uses
`WixUI_InstallDir` as it is, and its upgrade removes the previous version first. The files of the
macOS installer differ from those of `simple-ca` by the name alone, so `make pkg` writes them from
the same sources.

## The macOS installer is an unsigned pkg of pkgbuild and productbuild

The release has `simple-ca-X.Y.Z-darwin-arm64.pkg` beside the archive, built by `make pkg` from
that archive, so that it holds the same programs. It is not signed with a Developer ID, which needs
a membership of the Apple Developer Program; Gatekeeper asks once, as SmartScreen does for the
unsigned MSI. The minimum is macOS 15, which `simple-ca-trust` needs.

The launch agents belong to a user and Installer runs as root, so the package installs programs
alone and `simple-ca service macos install` stays a step of the user. An upgrade restarts `serve`
with `launchctl kickstart -k`, which stops it with SIGTERM, waits for it and starts it again, also
though `serve` exits with 0 on SIGTERM and `KeepAlive` would not restart it; `bootout` and
`bootstrap` would leave the agent unloaded when the second fails. The postinstall script tries
every local user, since a `gui` domain exists for each logged-in one, also with fast user
switching and with `installer` run over SSH.

macOS has no uninstaller of packages, so the package installs `simple-ca-uninstall`, which removes
the files its receipt lists and keeps no list of its own.
