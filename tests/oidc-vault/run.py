#!/usr/bin/env python3
"""Test the OIDC sign-in of simple-ca serve against HashiCorp Vault Community Edition as the OIDC
provider.

  run.py local [--vault FILE] [--bin DIR] [--keep]   Vault and serve on this machine
  run.py lxd [--container [REMOTE:]NAME]              the same in an LXD container
  run.py docker                                        Vault, serve and the checks in three containers

The modes node, drive and install-vault are the parts the lxd and docker modes run in their
containers."""

import argparse
import hashlib
import io
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

import checks
import vault as v

VAULT_VERSION = "2.2.2"
SUITE = Path(__file__).resolve().parent
REPO = SUITE.parent.parent
SUITE_FILES = ["run.py", "vault.py", "checks.py"]
NODE_PORTS = {"single": 8080, "sso": 8081}


def free_port():
    """Return a TCP port of 127.0.0.1 free at the time of the call."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_serve(simple_ca, tree, address, port, log):
    """Start serve of the CA tree on address and port, its output to the file log."""
    return subprocess.Popen([str(simple_ca), "serve", "--ca-dir", str(tree), "--address", address, "--port", str(port)],
                            env=checks.program_env(), stdout=log, stderr=subprocess.STDOUT)


def stop(processes):
    """Stop the processes with SIGTERM, then SIGKILL after 15 seconds."""
    for p in processes:
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
    for p in processes:
        try:
            p.wait(timeout=15)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def drive(vault, single_url, sso_url, work, bin_dir, serve_up, header):
    """Configure Vault, create the CA trees in work, have serve_up start serve of them, run the
    checks and return whether all passed."""
    vault.wait()
    ids = vault.setup(checks.USERS, checks.GROUPS, checks.ASSIGNED,
                      [single_url + "/oidc-callback"], [sso_url + "/oidc-callback"], [single_url, sso_url])
    checks.make_trees(bin_dir / "simple-ca", work, vault, ids)
    serve_up()
    checks.wait_serve(single_url, "/api/oidc")
    checks.wait_serve(sso_url, "/api/sso")
    results = checks.Suite(vault, ids, single_url, sso_url, work, bin_dir).run()
    return checks.report(results, header)


def local(args):
    """Run Vault and serve on this machine and the checks against them."""
    bin_dir = Path(args.bin).resolve()
    for program in ("simple-ca", "request-cert"):
        if not (bin_dir / program).is_file():
            sys.exit(f"{bin_dir / program} is missing: build it with ./build.py build")
    vault_bin = args.vault or shutil.which("vault")
    if not vault_bin:
        sys.exit("vault is not on PATH: install Vault or give --vault FILE")
    vault_version = subprocess.run([vault_bin, "version"], capture_output=True, text=True).stdout.strip()
    simple_ca_version = subprocess.run([str(bin_dir / "simple-ca"), "--version"], capture_output=True,
                                       text=True).stdout.strip()

    work = Path(os.path.realpath(tempfile.mkdtemp(prefix="oidc-vault-")))
    processes, logs = [], []
    try:
        # Vault also listens on its port + 1, its cluster port.
        vault_port = free_port()
        ports = set()
        while len(ports) < 2:
            port = free_port()
            if port not in (vault_port, vault_port + 1):
                ports.add(port)
        single_port, sso_port = sorted(ports)
        root_token = secrets.token_hex(16)
        vault_env = {k: val for k, val in os.environ.items() if not k.startswith("VAULT_")}
        # Vault writes a goroutine dump to TMPDIR when it stops; the work directory takes it.
        vault_env["HOME"] = vault_env["TMPDIR"] = str(work)
        log = open(work / "vault.log", "w")
        logs.append(log)
        processes.append(subprocess.Popen(
            [vault_bin, "server", "-dev", f"-dev-listen-address=127.0.0.1:{vault_port}",
             f"-dev-root-token-id={root_token}", "-dev-no-store-token"],
            env=vault_env, stdout=log, stderr=subprocess.STDOUT))
        vault = v.Vault(f"http://127.0.0.1:{vault_port}", root_token)
        single_url, sso_url = f"http://127.0.0.1:{single_port}", f"http://127.0.0.1:{sso_port}"

        def serve_up():
            for tree, port in (("single", single_port), ("sso", sso_port)):
                serve_log = open(work / f"serve-{tree}.log", "w")
                logs.append(serve_log)
                processes.append(start_serve(bin_dir / "simple-ca", work / tree, "127.0.0.1", port, serve_log))

        header = f"local: {vault_version}; {simple_ca_version}; work {work}"
        ok = drive(vault, single_url, sso_url, work, bin_dir, serve_up, header)
    finally:
        stop(processes)
        for log in logs:
            log.close()
        if args.keep:
            print(f"kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    return ok


def lxd_exec(container, command, user=None, cwd=None, data=None, check=True):
    """Run a command in the container, as root or as user (uid, gid, home), with data as its
    standard input, and return the completed process with its output as bytes; a failure stops
    the run unless check is false."""
    args = ["lxc", "exec", container]
    if user:
        uid, gid, home = user
        args += ["--user", uid, "--group", gid, "--env", f"HOME={home}"]
    if cwd:
        args += ["--cwd", cwd]
    done = subprocess.run(args + ["--"] + command, input=data, capture_output=True)
    if check and done.returncode != 0:
        sys.exit(f"lxc exec {container} {' '.join(command)}: {done.stdout.decode()}{done.stderr.decode()}")
    return done


def lxd(args):
    """Copy the suite and the Linux programs to the container, install Vault there if needed,
    and run the local mode in it as the user tester."""
    container = args.container
    machine = lxd_exec(container, ["uname", "-m"]).stdout.decode().strip()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine)
    if not arch:
        sys.exit(f"the container {container} is {machine}, which the suite does not know")
    programs = {name: REPO / "bin" / f"{name}-linux-{arch}" for name in ("simple-ca", "request-cert")}
    for path in programs.values():
        if not path.is_file():
            sys.exit(f"{path} is missing: build it with ./build.py build linux/{arch}")

    uid = lxd_exec(container, ["id", "-u", "tester"]).stdout.decode().strip()
    gid = lxd_exec(container, ["id", "-g", "tester"]).stdout.decode().strip()
    home = "/home/tester"
    user = (uid, gid, home)
    remote = f"{home}/oidc-vault"

    # The archive: the suite files and the programs under bin/, as cpio newc.
    with tempfile.TemporaryDirectory() as staging:
        staging = Path(staging)
        (staging / "bin").mkdir()
        for name in SUITE_FILES:
            shutil.copy2(SUITE / name, staging / name)
        for name, path in programs.items():
            shutil.copy2(path, staging / "bin" / name)
            (staging / "bin" / name).chmod(0o755)
        names = "\n".join(SUITE_FILES + ["bin", "bin/simple-ca", "bin/request-cert"]) + "\n"
        archive = subprocess.run(["cpio", "-o", "-H", "newc"], input=names.encode(), cwd=staging,
                                 capture_output=True, check=True).stdout

    lxd_exec(container, ["rm", "-rf", remote])
    lxd_exec(container, ["mkdir", remote], user=user)
    try:
        lxd_exec(container, ["cpio", "-idm"], user=user, cwd=remote, data=archive)
        lxd_exec(container, ["python3", "-B", f"{remote}/run.py", "install-vault", "--arch", arch])
        done = subprocess.run(["lxc", "exec", container, "--user", uid, "--group", gid, "--env", f"HOME={home}",
                               "--cwd", remote, "--", "python3", "-B", "run.py", "local",
                               "--vault", "/usr/local/bin/vault", "--bin", f"{remote}/bin"])
        return done.returncode == 0
    finally:
        lxd_exec(container, ["rm", "-rf", remote], check=False)


def install_vault(args):
    """Install the pinned Vault release as /usr/local/bin/vault unless it is there already,
    the zip checked against the SHA256SUMS of the release."""
    target = Path("/usr/local/bin/vault")
    if target.exists():
        current = subprocess.run([str(target), "version"], capture_output=True, text=True).stdout
        if current.startswith(f"Vault v{VAULT_VERSION} "):
            print(f"{target}: {current.strip()}")
            return True
    base = f"https://releases.hashicorp.com/vault/{VAULT_VERSION}"
    zip_name = f"vault_{VAULT_VERSION}_linux_{args.arch}.zip"
    with urllib.request.urlopen(f"{base}/vault_{VAULT_VERSION}_SHA256SUMS", timeout=60) as r:
        sums = dict(reversed(line.split()) for line in r.read().decode().splitlines() if line.strip())
    with urllib.request.urlopen(f"{base}/{zip_name}", timeout=600) as r:
        data = r.read()
    if hashlib.sha256(data).hexdigest() != sums.get(zip_name):
        sys.exit(f"{zip_name}: the SHA-256 sum does not match vault_{VAULT_VERSION}_SHA256SUMS")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        binary = z.read("vault")
    temp = target.with_suffix(".tmp")
    temp.write_bytes(binary)
    temp.chmod(0o755)
    temp.replace(target)
    print(f"installed {target}: Vault v{VAULT_VERSION}")
    return True


def docker(args):
    """Run the three containers of compose.yaml, with the programs of .build/linux-ARCH/ for the
    architecture of the engine, and remove everything of the run afterwards."""
    arch = subprocess.run(["docker", "version", "--format", "{{.Server.Arch}}"], stdout=subprocess.PIPE, text=True,
                          check=True).stdout.strip()
    for program in ("simple-ca", "request-cert"):
        path = REPO / ".build" / f"linux-{arch}" / program
        if not path.is_file():
            sys.exit(f"{path} is missing: build it with ./build.py quick")
    project = "oidc-vault-" + secrets.token_hex(4)
    env = dict(os.environ, VAULT_ROOT_TOKEN=secrets.token_hex(16), SUITE_TAG=project)
    compose = ["docker", "compose", "-p", project, "-f", str(SUITE / "compose.yaml")]
    try:
        done = subprocess.run(compose + ["up", "--build", "--abort-on-container-exit", "--exit-code-from", "tests"],
                              env=env)
        return done.returncode == 0
    finally:
        subprocess.run(compose + ["down", "--volumes", "--rmi", "all"], env=env)


def node(args):
    """In the simple-ca container: wait for the CA trees the tests container writes to the shared
    work directory, serve them until it writes the file stop, then wait to be stopped."""
    work = Path(args.work)
    while not (work / "ready").exists():
        time.sleep(0.5)
    processes = [start_serve(Path(args.bin) / "simple-ca", work / tree, "0.0.0.0", port, None)
                 for tree, port in NODE_PORTS.items()]
    while not (work / "stop").exists() and all(p.poll() is None for p in processes):
        time.sleep(0.5)
    stop(processes)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    while True:
        time.sleep(3600)


def drive_mode(args):
    """In the tests container: drive the checks against the vault and simple-ca containers."""
    work = Path(args.work)
    vault = v.Vault(args.vault, os.environ["VAULT_ROOT_TOKEN"])
    vault_version = v.http("GET", args.vault + "/v1/sys/health")[2] or {}
    header = f"docker: Vault v{vault_version.get('version', '?')}"
    try:
        return drive(vault, args.single, args.sso, work, Path(args.bin), lambda: (work / "ready").touch(), header)
    finally:
        (work / "stop").touch()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(dest="mode", required=True)
    p = modes.add_parser("local", help="Vault and serve on this machine")
    p.add_argument("--vault", help="the vault program (default: vault on PATH)")
    p.add_argument("--bin", default=str(REPO / "bin"), help="directory of simple-ca and request-cert (default: bin/)")
    p.add_argument("--keep", action="store_true", help="keep the work directory")
    p.set_defaults(run=local)
    p = modes.add_parser("lxd", help="the local mode in an LXD container")
    p.add_argument("--container", default="simple-ca-test", help="[REMOTE:]NAME of the container (default: simple-ca-test)")
    p.set_defaults(run=lxd)
    p = modes.add_parser("docker", help="Vault, serve and the checks in three containers")
    p.set_defaults(run=docker)
    p = modes.add_parser("install-vault", help=argparse.SUPPRESS)
    p.add_argument("--arch", required=True)
    p.set_defaults(run=install_vault)
    p = modes.add_parser("node", help=argparse.SUPPRESS)
    p.add_argument("--work", required=True)
    p.add_argument("--bin", required=True)
    p.set_defaults(run=node)
    p = modes.add_parser("drive", help=argparse.SUPPRESS)
    p.add_argument("--vault", required=True)
    p.add_argument("--single", required=True)
    p.add_argument("--sso", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--bin", required=True)
    p.set_defaults(run=drive_mode)
    args = parser.parse_args()
    sys.exit(0 if args.run(args) else 1)


if __name__ == "__main__":
    main()
