"""The checks of the OIDC sign-in of simple-ca serve against Vault, and the CA trees and Vault
fixtures they run on."""

import json
import os
import re
import subprocess
import time
import traceback
import urllib.parse
from pathlib import Path

import vault as v

# Users of Vault, with the metadata of their entities: alice is given a profile by her user name,
# bob by his group, carol by her role, dave by nothing, erin a certificate by her group, and
# mallory is not assigned to the clients.
USERS = {
    "alice": {"email": "alice@example.com", "name": "Alice Admin"},
    "bob": {"email": "bob@example.com", "name": "Bob Builder"},
    "carol": {"email": "carol@example.com", "name": "Carol Roles", "role": "ca-admin"},
    "dave": {"email": "dave@example.com", "name": "Dave Nobody"},
    "erin": {"email": "erin@example.com", "name": "Erin Staff"},
    "mallory": {"email": "mallory@example.com", "name": "Mallory Outside"},
    "frank": {"email": "frank@example.com", "name": "Frank Keys"},
}
GROUPS = {"web-team": ["bob"], "staff": ["erin"]}
ASSIGNED = [u for u in USERS if u != "mallory"]
SCOPES = ["openid", "user", "groups"]
CLAIMS = {"user_claim": ["username"], "groups_claim": ["groups"], "roles_claim": ["roles"],
          "email_claim": ["email"], "name_claim": ["name"]}
ACCEPTED = ["RS256", "ES256", "ES384", "ES512", "EdDSA"]
# The user signing in at the provider of each algorithm in sso: a user owns the token of the name
# for one issuer, so each provider has a user of its own.
ALGORITHM_USERS = {"RS256": "bob", "RS384": "bob", "RS512": "bob", "ES256": "carol", "ES384": "dave",
                   "ES512": "erin", "EdDSA": "frank"}
DOMAIN = "lab.example.org"


def program_env():
    """The environment of the simple-ca programs: without the SIMPLE_CA_ variables of the caller."""
    return {k: val for k, val in os.environ.items() if not k.startswith("SIMPLE_CA_")}


def run_program(args, **kwargs):
    """Run a program to its end and return the completed process, its output as text."""
    return subprocess.run(args, env=program_env(), capture_output=True, text=True, timeout=120, **kwargs)


def make_trees(simple_ca, work, vault, ids):
    """Create the CA trees single and sso under work with simple-ca and write their simple-ca.json
    and oidc-users.json."""
    single, sso = work / "single", work / "sso"
    single.mkdir()
    sso.mkdir()
    for args in (["ca", "create", "--ca-dir", single, "--path-length", "1", "Suite Single Root CA"],
                 ["ca", "create", "--ca-dir", single, "--issuing-ca", "servers", "Suite Servers CA"],
                 ["ca", "create", "--ca-dir", single, "--issuing-ca", "people", "Suite People CA"],
                 ["ca", "create", "--ca-dir", sso, "Suite SSO Root CA"]):
        done = run_program([simple_ca] + [str(a) for a in args])
        if done.returncode != 0:
            raise RuntimeError(f"simple-ca {' '.join(map(str, args))}: {done.stdout}{done.stderr}")

    oidc = {"issuer": vault.issuer("simple-ca"), "client_id": ids["web"], "cli_client_id": ids["cli"],
            "scopes": SCOPES, "label": "Vault", "reuse_token": True}
    oidc.update(CLAIMS)
    write_json(single / "simple-ca.json", {"oidc": oidc})
    write_json(single / "oidc-users.json", {
        "profiles": [
            {"name": "ca-admin", "token": {"valid": "1h", "scopes": ["sign", "tokens", "certs"], "domains": [DOMAIN]}},
            {"name": "web-signer", "ca": "servers", "token": {"valid": "1h", "scopes": ["sign"], "domains": [DOMAIN]}},
            {"name": "staff", "certificate": {"ca": "people", "types": ["user"], "days": 30,
                                              "email_domains": ["example.com"]}},
        ],
        "rules": [
            {"users": ["alice"], "profile": "ca-admin"},
            {"groups": ["web-team"], "profile": "web-signer"},
            {"groups": ["staff"], "profile": "staff"},
        ],
    })

    providers = [dict({"id": "alt", "label": "Vault alt", "issuer": vault.issuer("alt"),
                       "client_id": ids["alt-web"], "scopes": SCOPES}, **CLAIMS)]
    for alg in v.ALGORITHMS:
        name = "alg-" + alg.lower()
        providers.append(dict({"id": name, "label": "Vault " + alg, "issuer": vault.issuer(name),
                               "client_id": ids[name], "scopes": SCOPES}, **CLAIMS))
    write_json(sso / "simple-ca.json", {"sso_providers": providers})
    write_json(sso / "oidc-users.json", {
        "profiles": [{"name": "lab", "token": {"valid": "1h", "scopes": ["sign"], "domains": [DOMAIN]}}],
        "rules": [{"users": ASSIGNED, "profile": "lab"}],
    })


def write_json(path, value):
    """Write value as indented JSON to path."""
    Path(path).write_text(json.dumps(value, indent=2) + "\n")


def wait_serve(url, path, seconds=60):
    """Wait until serve at url answers path with 200."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            status, _, _ = v.http("GET", url + path)
            if status == 200:
                return
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise RuntimeError(f"serve at {url} did not answer {path} in {seconds}s")
        time.sleep(0.5)


def audit_records(tree):
    """Return the records of the audit.log of a CA tree as dicts."""
    records = []
    path = Path(tree) / "audit.log"
    if not path.exists():
        return records
    for line in path.read_text().splitlines():
        record = {}
        for key, value in re.findall(r'([\w.]+)=("(?:[^"\\]|\\.)*"|\S*)', line):
            record[key] = json.loads(value) if value.startswith('"') else value
        records.append(record)
    return records


class CheckFailed(Exception):
    """A check that did not hold."""


def expect(condition, message):
    """Fail the check with message unless condition holds."""
    if not condition:
        raise CheckFailed(message)


class Suite:
    """The checks against a Vault and the serve of the CA trees single and sso."""

    def __init__(self, vault, ids, single_url, sso_url, work, bin_dir):
        self.vault, self.ids = vault, ids
        self.single, self.sso = single_url.rstrip("/"), sso_url.rstrip("/")
        self.work, self.bin = Path(work), Path(bin_dir)
        self.results = []

    def check(self, name, function):
        """Run one check and record whether it passed, with the reason it failed."""
        try:
            function()
            self.results.append((name, True, ""))
            print(f"PASS {name}", flush=True)
        except CheckFailed as e:
            self.results.append((name, False, str(e)))
            print(f"FAIL {name}: {e}", flush=True)
        except Exception as e:
            reason = f"{type(e).__name__}: {e}"
            self.results.append((name, False, reason))
            print(f"FAIL {name}: {reason}", flush=True)
            traceback.print_exc()

    def settings(self):
        """Return the settings of /api/oidc of single."""
        status, _, answer = v.http("GET", self.single + "/api/oidc")
        expect(status == 200, f"/api/oidc: {status} {answer}")
        return answer

    def sso_settings(self, provider):
        """Return the entry of /api/sso of sso for provider."""
        status, _, answer = v.http("GET", self.sso + "/api/sso")
        expect(status == 200, f"/api/sso: {status} {answer}")
        for entry in answer:
            if entry["id"] == provider:
                return entry
        raise CheckFailed(f"/api/sso has no provider {provider}")

    def exchange(self, url, id_token, **fields):
        """POST the ID token to /api/oidc-token of serve at url and return the status and answer."""
        status, _, answer = v.http("POST", url + "/api/oidc-token", dict(fields, id_token=id_token))
        return status, answer

    def sign_in_single(self, user, **kwargs):
        """Return an ID token of user for the pages of single."""
        return v.sign_in(self.vault, user, self.settings(), self.single, **kwargs)

    def sign_in_sso(self, user, provider):
        """Return an ID token of user for the pages of sso at provider."""
        return v.sign_in(self.vault, user, self.sso_settings(provider), self.sso)

    def last_audit(self, tree, event, **fields):
        """Return the last record of event of the CA tree with the fields, or fail."""
        for record in reversed(audit_records(self.work / tree)):
            if record.get("event") == event and all(record.get(k) == val for k, val in fields.items()):
                return record
        raise CheckFailed(f"{tree}/audit.log has no {event} record with {fields}")

    def openssl_verify(self, cert, *untrusted):
        """Verify the certificate file against the root CA of single, with the untrusted chain."""
        args = ["openssl", "verify", "-CAfile", str(self.work / "single" / "ca_cert.pem")]
        for u in untrusted:
            args += ["-untrusted", str(u)]
        done = run_program(args + [str(cert)])
        expect(done.returncode == 0, f"openssl verify {cert}: {done.stdout}{done.stderr}")

    def openssl_text(self, cert):
        """Return the text of the certificate file."""
        done = run_program(["openssl", "x509", "-noout", "-text", "-in", str(cert)])
        expect(done.returncode == 0, f"openssl x509 {cert}: {done.stderr}")
        return done.stdout

    def run(self):
        """Run every check in its order; the order keeps refused ID tokens fewer than 5 in a row."""
        state = {}
        out = self.work / "out"
        out.mkdir(exist_ok=True)
        vault_url = self.vault.url

        def discovery_single():
            s = self.settings()
            expect(s["authorization_endpoint"] == vault_url + "/ui/vault/identity/oidc/provider/simple-ca/authorize",
                   f"authorization_endpoint {s['authorization_endpoint']}")
            expect(s["token_endpoint"] == self.vault.issuer("simple-ca") + "/token", f"token_endpoint {s['token_endpoint']}")
            expect(s["client_id"] == self.ids["web"] and s.get("cli_client_id") == self.ids["cli"],
                   f"client ids {s['client_id']} {s.get('cli_client_id')}")
            expect("device_authorization_endpoint" not in s, "Vault has no device authorization endpoint")
        self.check("discovery: /api/oidc of the oidc section", discovery_single)

        def discovery_sso():
            status, _, answer = v.http("GET", self.sso + "/api/sso")
            expect(status == 200, f"/api/sso: {status} {answer}")
            got = sorted(e["id"] for e in answer)
            want = sorted(["alt"] + ["alg-" + a.lower() for a in v.ALGORITHMS])
            expect(got == want, f"/api/sso lists {got}, not {want}")
        self.check("discovery: /api/sso of sso_providers", discovery_sso)

        def sign_in_alice():
            state["alice_id_token"] = self.sign_in_single("alice")
            status, answer = self.exchange(self.single, state["alice_id_token"])
            expect(status == 200, f"{status} {answer}")
            expect(answer["name"] == "alice" and answer["user"] == "alice" and answer["ca"] == "",
                   f"answer {answer}")
            expect(set(answer["scopes"]) == {"sign", "tokens", "certs"}, f"scopes {answer['scopes']}")
            state["alice_token"] = answer["token"]
        self.check("sign-in: alice by user rule gets the token of ca-admin", sign_in_alice)

        def links():
            status, _, answer = v.http("GET", self.single + "/api/links",
                                       headers={"Authorization": "Bearer " + state["alice_token"]})
            expect(status == 200, f"{status} {answer}")
            expect(answer.get("user") == "alice", f"/api/links user {answer.get('user')}")
        self.check("token use: /api/links accepts the token", links)

        def sign_cert():
            token_file = out / "alice.token"
            token_file.write_text(state["alice_token"] + "\n")
            token_file.chmod(0o600)
            done = run_program([str(self.bin / "request-cert"), "--token-file", str(token_file), "--out-dir", str(out),
                                self.single, DOMAIN])
            expect(done.returncode == 0, f"request-cert: {done.stdout}{done.stderr}")
            self.openssl_verify(out / f"{DOMAIN}_cert.pem")
        self.check("token use: request-cert --token-file gets a server certificate", sign_cert)

        def audit_made():
            self.last_audit("single", "token.oidc", name="alice", user="alice", issuer=self.vault.issuer("simple-ca"),
                            client_id=self.ids["web"], profile="ca-admin", action="made", via="oidc")
        self.check("audit: token.oidc made for alice", audit_made)

        def group():
            status, answer = self.exchange(self.single, self.sign_in_single("bob"))
            expect(status == 200 and answer["ca"] == "servers" and answer["name"] == "bob", f"{status} {answer}")
            self.last_audit("single", "token.oidc", name="bob", profile="web-signer")
        self.check("mapping: bob by Vault group web-team gets web-signer", group)

        def role():
            status, answer = self.exchange(self.single, self.sign_in_single("carol"))
            expect(status == 200 and answer["ca"] == "" and answer["name"] == "carol", f"{status} {answer}")
            self.last_audit("single", "token.oidc", name="carol", profile="ca-admin")
        self.check("mapping: carol by role ca-admin gets ca-admin", role)

        def no_profile():
            status, answer = self.exchange(self.single, self.sign_in_single("dave"))
            expect(status == 403 and "no profile" in answer.get("error", ""), f"{status} {answer}")
        self.check("mapping: dave without a profile is refused 403", no_profile)

        def active():
            id_token = self.sign_in_single("alice")
            status, answer = self.exchange(self.single, id_token)
            expect(status == 409 and answer.get("active", {}).get("name") == "alice", f"409 expected: {status} {answer}")
            status, answer = self.exchange(self.single, id_token, replace=True)
            expect(status == 200 and answer["token"] != state["alice_token"], f"replace: {status} {answer}")
            state["alice_token"] = answer["token"]
            self.last_audit("single", "token.oidc", name="alice", action="replaced")
            status, answer = self.exchange(self.single, self.sign_in_single("alice"), reuse=True)
            expect(status == 200 and answer["token"] == state["alice_token"], f"reuse: {status} {answer}")
            self.last_audit("single", "token.oidc", name="alice", action="reused")
        self.check("mapping: an active token gives 409, then replace and reuse", active)

        def replay():
            status, answer = self.exchange(self.single, state["alice_id_token"])
            expect(status == 401 and "used" in answer.get("error", ""), f"{status} {answer}")
        self.check("refusal: a replayed ID token is refused 401", replay)

        def other_client():
            id_token = self.sign_in_single("alice", client_id=self.ids["other"])
            status, answer = self.exchange(self.single, id_token)
            expect(status == 401 and "not issued for the client" in answer.get("error", ""), f"{status} {answer}")
        self.check("refusal: an ID token of a client not configured is refused 401", other_client)

        def other_issuer():
            status, answer = self.exchange(self.single, self.sign_in_sso("alice", "alt"))
            expect(status == 401 and "invalid ID token" in answer.get("error", ""), f"{status} {answer}")
        self.check("refusal: an ID token of another Vault provider is refused 401", other_issuer)

        def tampered():
            header, payload, sig = self.sign_in_single("alice").split(".")
            sig = sig[:10] + ("A" if sig[10] != "A" else "B") + sig[11:]
            status, answer = self.exchange(self.single, ".".join([header, payload, sig]))
            expect(status == 401 and "signature" in answer.get("error", ""), f"{status} {answer}")
        self.check("refusal: an ID token with a changed signature is refused 401", tampered)

        def no_nonce():
            status, answer = self.exchange(self.single, self.sign_in_single("alice", nonce=False))
            expect(status == 401 and "no nonce" in answer.get("error", ""), f"{status} {answer}")
        self.check("refusal: an ID token of the pages without a nonce is refused 401", no_nonce)

        def unassigned():
            settings = self.settings()
            query = urllib.parse.urlencode({
                "response_type": "code", "client_id": settings["client_id"],
                "redirect_uri": self.single + settings["redirect_path"], "scope": " ".join(settings["scopes"]),
                "state": "suite-state", "nonce": "suite-nonce",
                "code_challenge": v.b64url(b"x" * 32), "code_challenge_method": "S256"})
            status, answer = self.vault.authorize(self.vault.login("mallory"), settings["authorization_endpoint"], query)
            expect(status != 200 and (answer or {}).get("error") == "access_denied", f"{status} {answer}")
        self.check("refusal: Vault refuses a user not assigned to the client", unassigned)

        def audit_refused():
            refused = [r for r in audit_records(self.work / "single")
                       if r.get("event") == "auth.refused" and r.get("route") == "/api/oidc-token"]
            expect(len(refused) >= 4, f"{len(refused)} auth.refused records of /api/oidc-token")
        self.check("audit: auth.refused records of the refused ID tokens", audit_refused)

        def self_cert():
            status, answer = self.exchange(self.single, self.sign_in_single("erin"))
            expect(status == 200 and answer.get("certificate_ca") == "people" and answer["scopes"] == ["self-cert"],
                   f"{status} {answer}")
            status, _, cert = v.http("POST", self.single + "/api/self-cert", {"generate": True},
                                     {"Authorization": "Bearer " + answer["token"]})
            expect(status == 200 and cert.get("pfx"), f"/api/self-cert: {status} {cert}")
            path = out / "erin-generated_cert.pem"
            path.write_text(cert["certificate"])
            self.openssl_verify(path, self.work / "single" / "people" / "ca_cert.pem")
            text = self.openssl_text(path)
            expect("email:erin@example.com" in text and "Erin Staff" in text, f"certificate:\n{text}")
            expect("TLS Web Client Authentication" in text, f"certificate without clientAuth:\n{text}")
            self.last_audit("single", "cert.issue", oidc_user="erin", via="webui", generated_key="true")
        self.check("certificate: /api/self-cert with generate for erin", self_cert)

        def request_cert_oidc():
            erin_out = out / "request-cert"
            erin_out.mkdir(exist_ok=True)
            process = subprocess.Popen([str(self.bin / "request-cert"), "--oidc", "--no-browser", "--out-dir", str(erin_out),
                                        self.single], env=program_env(), stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True)
            try:
                lines = []
                url = None
                for line in process.stdout:
                    lines.append(line)
                    if line.startswith("  http"):
                        url = line.strip()
                        break
                expect(url, "request-cert printed no sign-in URL:\n" + "".join(lines))
                endpoint, _, query = url.partition("?")
                params = urllib.parse.parse_qs(query)
                status, answer = self.vault.authorize(self.vault.login("erin"), endpoint, query)
                expect(status == 200 and answer.get("code"), f"authorize: {status} {answer}")
                redirect = params["redirect_uri"][0] + "/?" + urllib.parse.urlencode(
                    {"code": answer["code"], "state": answer["state"]})
                status, _, _ = v.http("GET", redirect)
                expect(status == 200, f"loopback redirect {status}")
                rest, _ = process.communicate(timeout=120)
                lines.append(rest)
                expect(process.returncode == 0, "request-cert --oidc:\n" + "".join(lines))
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            self.openssl_verify(erin_out / "erin_cert.pem", erin_out / "erin_chain.pem")
            text = self.openssl_text(erin_out / "erin_cert.pem")
            expect("email:erin@example.com" in text, f"certificate:\n{text}")
            self.last_audit("single", "token.oidc", name="erin-cli", client_id=self.ids["cli"], action="replaced")
            self.last_audit("single", "cert.issue", oidc_user="erin", via="request-cert")
        self.check("certificate: request-cert --oidc with the loopback redirect", request_cert_oidc)

        def device():
            done = run_program([str(self.bin / "request-cert"), "--oidc-device", "--out-dir", str(out), self.single])
            expect(done.returncode != 0 and "no device authorization endpoint" in done.stdout + done.stderr,
                   f"exit {done.returncode}: {done.stdout}{done.stderr}")
        self.check("certificate: request-cert --oidc-device is refused without a device endpoint", device)

        def sso_alt():
            status, answer = self.exchange(self.sso, self.sign_in_sso("alice", "alt"), provider="alt")
            expect(status == 200 and answer["name"] == "alice", f"{status} {answer}")
            self.last_audit("sso", "token.oidc", name="alice", provider="alt", issuer=self.vault.issuer("alt"))
        self.check("sso_providers: sign-in with provider alt", sso_alt)

        def sso_cross():
            status, answer = self.exchange(self.sso, self.sign_in_sso("alice", "alt"), provider="alg-es256", replace=True)
            expect(status == 401, f"{status} {answer}")
        self.check("sso_providers: an ID token of alt sent as alg-es256 is refused 401", sso_cross)

        def sso_owner():
            status, answer = self.exchange(self.sso, self.sign_in_sso("alice", "alg-rs256"), provider="alg-rs256")
            expect(status == 409 and "active" not in answer and "not the token of this user" in answer.get("error", ""),
                   f"{status} {answer}")
        self.check("sso_providers: the token of alice of alt is not given to alice of another provider", sso_owner)

        for alg in v.ALGORITHMS:
            provider = "alg-" + alg.lower()

            def algorithm(alg=alg, provider=provider):
                id_token = self.sign_in_sso(ALGORITHM_USERS[alg], provider)
                header = v.claims_of(id_token, 0)
                expect(header.get("alg") == alg, f"Vault signed with {header.get('alg')}, not {alg}")
                status, answer = self.exchange(self.sso, id_token, provider=provider)
                if alg in ACCEPTED:
                    expect(status == 200, f"{status} {answer}")
                else:
                    expect(status == 401 and f'the algorithm "{alg}" is not accepted' in answer.get("error", ""),
                           f"{status} {answer}")
            verdict = "accepted" if alg in ACCEPTED else "refused 401"
            self.check(f"algorithm: {alg} {verdict}", algorithm)

        def cors():
            token_endpoint = self.settings()["token_endpoint"]
            status, allowed = v.preflight(token_endpoint, self.single)
            expect(status < 300 and allowed == self.single, f"from {self.single}: {status} {allowed}")
            status, allowed = v.preflight(token_endpoint, "http://elsewhere.example")
            expect(allowed != "http://elsewhere.example", f"from another origin: {status} {allowed}")
        self.check("cors: Vault allows the token endpoint to the serve origin alone", cors)

        return self.results


def report(results, header):
    """Print the report of the checks and return whether every check passed."""
    failed = [r for r in results if not r[1]]
    print()
    print(header)
    for name, ok, reason in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"\n        {reason}" if reason else ""))
    print(f"{len(results) - len(failed)} passed, {len(failed)} failed")
    return not failed
