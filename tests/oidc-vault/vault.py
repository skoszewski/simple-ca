"""The HTTP API of Vault for the suite: the setup of the identity OIDC provider with the root token,
and the sign-in of a userpass user as a browser and oidc.js of simple-ca serve make it."""

import base64
import hashlib
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

PASSWORD = "suite-password"


def http(method, url, body=None, headers=None, form=None):
    """Send a request and return the status, the headers and the decoded JSON body, None for an
    empty or non-JSON body; HTTP errors are answers, not exceptions."""
    data, sent = None, dict(headers or {})
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        sent["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        sent["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, method=method, headers=sent)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            status, answer_headers, raw = response.status, response.headers, response.read()
    except urllib.error.HTTPError as e:
        status, answer_headers, raw = e.code, e.headers, e.read()
    try:
        decoded = json.loads(raw) if raw else None
    except ValueError:
        decoded = None
    return status, answer_headers, decoded


def b64url(data):
    """Encode bytes as base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def claims_of(jwt, part=1):
    """Decode the payload of a JWT, or its header for part 0, without checking it."""
    text = jwt.split(".")[part]
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))


class Vault:
    """A Vault server at url, configured with the root token."""

    def __init__(self, url, root_token):
        self.url = url.rstrip("/")
        self.root_token = root_token

    def api(self, method, path, body=None):
        """Call the API with the root token and return the decoded body; a status of 300 or more
        raises RuntimeError."""
        status, _, answer = http(method, self.url + "/v1/" + path, body, {"X-Vault-Token": self.root_token})
        if status >= 300:
            raise RuntimeError(f"vault {method} {path}: {status} {answer}")
        return answer

    def wait(self, seconds=60):
        """Wait until the server answers its health check as initialized and unsealed."""
        deadline = time.monotonic() + seconds
        while True:
            try:
                status, _, _ = http("GET", self.url + "/v1/sys/health")
                if status == 200:
                    return
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError(f"vault at {self.url} did not start in {seconds}s")
            time.sleep(0.5)

    def setup(self, users, groups, assigned, web_redirects, sso_redirects, cors_origins):
        """Configure userpass, the entities and groups of users and groups, the scopes, keys,
        clients and providers of the suite and CORS; return the client IDs by client name.

        users maps a user name to the metadata of its entity; groups maps a group name to its
        users; assigned names the users of the assignment of every client."""
        self.api("POST", "sys/auth/userpass", {"type": "userpass"})
        accessor = self.api("GET", "sys/auth")["data"]["userpass/"]["accessor"]
        entity_ids = {}
        for user, metadata in users.items():
            self.api("POST", f"auth/userpass/users/{user}", {"password": PASSWORD})
            entity_ids[user] = self.api("POST", "identity/entity", {"name": user, "metadata": metadata})["data"]["id"]
            self.api("POST", "identity/entity-alias", {"name": user, "canonical_id": entity_ids[user],
                                                       "mount_accessor": accessor})
        for group, members in groups.items():
            self.api("POST", "identity/group", {"name": group, "type": "internal",
                                                "member_entity_ids": [entity_ids[u] for u in members]})
        self.api("POST", "identity/oidc/assignment/simple-ca-users",
                 {"entity_ids": [entity_ids[u] for u in assigned]})
        self.api("POST", "identity/oidc/scope/user", {"template":
                 '{"username": {{identity.entity.aliases.' + accessor + '.name}}, '
                 '"email": {{identity.entity.metadata.email}}, "name": {{identity.entity.metadata.name}}}'})
        self.api("POST", "identity/oidc/scope/groups", {"template":
                 '{"groups": {{identity.entity.groups.names}}, "roles": {{identity.entity.metadata.role}}}'})

        keys = {"simple-ca": "RS256"}
        keys.update({"alg-" + alg.lower(): alg for alg in ALGORITHMS})
        for key, algorithm in keys.items():
            self.api("POST", f"identity/oidc/key/{key}", {"algorithm": algorithm, "allowed_client_ids": ["*"]})

        # Clients: of the pages and request-cert of the CA tree single, one it does not know, and
        # those of the providers of the CA tree sso.
        clients = {"web": ("simple-ca", web_redirects), "cli": ("simple-ca", ["http://127.0.0.1"]),
                   "other": ("simple-ca", web_redirects), "alt-web": ("simple-ca", sso_redirects)}
        clients.update({"alg-" + alg.lower(): ("alg-" + alg.lower(), sso_redirects) for alg in ALGORITHMS})
        ids = {}
        for name, (key, redirects) in clients.items():
            self.api("POST", f"identity/oidc/client/{name}", {
                "key": key, "redirect_uris": redirects, "assignments": ["simple-ca-users"],
                "client_type": "public", "id_token_ttl": "30m", "access_token_ttl": "30m"})
            ids[name] = self.api("GET", f"identity/oidc/client/{name}")["data"]["client_id"]

        providers = {"simple-ca": ["web", "cli", "other"], "alt": ["alt-web"]}
        providers.update({"alg-" + alg.lower(): ["alg-" + alg.lower()] for alg in ALGORITHMS})
        for provider, members in providers.items():
            self.api("POST", f"identity/oidc/provider/{provider}", {
                "issuer": self.url, "allowed_client_ids": [ids[m] for m in members],
                "scopes_supported": ["user", "groups"]})

        self.api("POST", "sys/config/cors", {"allowed_origins": cors_origins})
        return ids

    def issuer(self, provider):
        """Return the issuer of a provider."""
        return f"{self.url}/v1/identity/oidc/provider/{provider}"

    def login(self, user):
        """Log the userpass user in and return its Vault token."""
        status, _, answer = http("POST", f"{self.url}/v1/auth/userpass/login/{user}", {"password": PASSWORD})
        if status != 200:
            raise RuntimeError(f"vault login of {user}: {status} {answer}")
        return answer["auth"]["client_token"]

    def authorize(self, vault_token, authorization_endpoint, query):
        """Call the authorize API of the provider of the UI authorization endpoint with the Vault
        token of the user, as the Vault UI does after its login; return the status and the body."""
        prefix = self.url + "/ui/vault/"
        if not authorization_endpoint.startswith(prefix):
            raise RuntimeError(f"the authorization endpoint {authorization_endpoint!r} is not under {prefix!r}")
        api = self.url + "/v1/" + authorization_endpoint[len(prefix):]
        status, _, answer = http("GET", api + "?" + query, headers={"X-Vault-Token": vault_token})
        return status, answer


ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"]


class SignInError(Exception):
    """A sign-in at Vault that did not give an ID token, with the status and body of the step."""


def sign_in(vault, user, settings, origin, nonce=True, client_id=None):
    """Sign the user in at Vault for the settings of /api/oidc or an entry of /api/sso, as oidc.js
    does for the serve at origin: PKCE S256, state and nonce, the code redeemed at the token
    endpoint without a secret, the state and the nonce checked; return the ID token.

    nonce False leaves the nonce out; client_id replaces the client of the settings."""
    verifier, state, sent_nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    redirect_uri = origin + settings["redirect_path"]
    client = client_id or settings["client_id"]
    params = {"response_type": "code", "client_id": client, "redirect_uri": redirect_uri,
              "scope": " ".join(settings["scopes"]), "state": state,
              "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
    if nonce:
        params["nonce"] = sent_nonce
    status, answer = vault.authorize(vault.login(user), settings["authorization_endpoint"], urllib.parse.urlencode(params))
    if status != 200 or not answer or answer.get("state") != state or not answer.get("code"):
        raise SignInError(f"authorize: {status} {answer}")
    status, _, answer = http("POST", settings["token_endpoint"], form={
        "grant_type": "authorization_code", "code": answer["code"], "client_id": client,
        "redirect_uri": redirect_uri, "code_verifier": verifier})
    if status != 200 or not answer or not answer.get("id_token"):
        raise SignInError(f"token: {status} {answer}")
    id_token = answer["id_token"]
    if nonce and claims_of(id_token).get("nonce") != sent_nonce:
        raise SignInError("the ID token does not carry the nonce sent")
    return id_token


def preflight(url, origin):
    """Send the CORS preflight of a POST from origin and return its status and
    Access-Control-Allow-Origin."""
    status, headers, _ = http("OPTIONS", url, headers={
        "Origin": origin, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type"})
    return status, headers.get("Access-Control-Allow-Origin")
