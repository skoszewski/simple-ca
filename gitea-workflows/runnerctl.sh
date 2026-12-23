#!/bin/sh
# Downloads, installs, registers, configures, starts and stops the Gitea runner: the systemd service
# gitea-runner on Linux, and the Homebrew service gitea-runner on macOS. gt, logged in to Gitea,
# registers the runner with the repository of this script.
set -eu

cd "$(dirname "$0")"

# Install the latest release of the runner from gitea.com as /usr/local/bin/gitea-runner.
download() {
    arch="$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')"
    tag="$(curl -fsSL https://gitea.com/api/v1/repos/gitea/runner/releases/latest | jq -r .tag_name)"
    file="gitea-runner-${tag#v}-$(uname -s | tr '[:upper:]' '[:lower:]')-$arch"
    release="https://gitea.com/gitea/runner/releases/download/$tag"
    dir="$(mktemp -d)"
    trap 'rm -rf "$dir"' EXIT
    curl -fsSL -o "$dir/$file" "$release/$file"
    curl -fsSL "$release/checksums.txt" | grep " $file\$" > "$dir/checksum"
    (cd "$dir" && sha256sum -c checksum)
    sudo install -m 0755 "$dir/$file" /usr/local/bin/gitea-runner
    /usr/local/bin/gitea-runner --version
}

# Set up the service of /usr/local/bin/gitea-runner with its user and configuration file.
install_linux() {
    id gitea-runner > /dev/null 2>&1 ||
        sudo useradd --system --home-dir "$state" --create-home gitea-runner
    sudo mkdir -p /etc/gitea-runner
    [ -f "$config" ] || sudo "$runner" config init --config "$config"
    sudo chown gitea-runner "$config"
    sudo cp gitea-runner.service /etc/systemd/system/
    sudo systemctl daemon-reload
}

# Register the runner with the labels $1, or with the default labels of gitea-runner when it is empty.
register() {
    if $as_runner test -f "$state/.runner"; then
        echo "runnerctl.sh: the runner is already registered" >&2
        exit 1
    fi
    instance="$(gt doctor --jq .host)"
    gt runner token | $as_runner sh -c 'mkdir -p "$1" && cd "$1" &&
        GITEA_RUNNER_REGISTRATION_TOKEN="$(cat)" "$2" register --no-interactive --config "$3" --instance "$4" --labels "$5"' \
        sh "$state" "$runner" "$config" "$instance" "$1"
}

# Remove the runner from Gitea, and its registration file.
unregister() {
    id="$($as_runner jq .id "$state/.runner")"
    gt runner delete "$id" --yes
    $as_runner rm "$state/.runner"
}

if [ "${1:-}" = download ]; then
    download
    exit
fi

case "$(uname -s)" in
Linux)
    runner=/usr/local/bin/gitea-runner
    config=/etc/gitea-runner/config.yaml
    env_file=/etc/gitea-runner/gitea-runner.env
    state=/var/lib/gitea-runner
    path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin
    labels=
    sudo=sudo
    as_runner="sudo -u gitea-runner"
    install=install_linux
    start="sudo systemctl enable --now gitea-runner"
    stop="sudo systemctl disable --now gitea-runner"
    ;;
Darwin)
    prefix="$(brew --prefix)"
    runner="$prefix/bin/gitea-runner"
    config="$prefix/etc/gitea-runner/config.yaml"
    env_file="$HOME/.homebrew/services/gitea-runner.env"
    state="$prefix/var/lib/gitea-runner"
    path="$prefix/bin:$prefix/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
    labels=macos:host
    sudo=
    as_runner=
    install="brew install gitea-runner"
    start="brew services start gitea-runner"
    stop="brew services stop gitea-runner"
    ;;
*)
    echo "runnerctl.sh: this system is neither Linux nor macOS" >&2
    exit 1
    ;;
esac

case "${1:-}" in
install)
    $install
    ;;
register)
    register "${2:-$labels}"
    ;;
unregister)
    unregister
    ;;
configure)
    shift
    # Add the directory of go to the PATH of the service when it is not there.
    if go="$(command -v go)"; then
        case ":$path:" in
        *":${go%/*}:"*) ;;
        *) path="$path:${go%/*}" ;;
        esac
    fi
    $sudo mkdir -p "$(dirname "$env_file")"
    printf '%s\n' "PATH=$path" "$@" | $sudo tee "$env_file" > /dev/null
    echo "The variables of the runner are in $env_file"
    ;;
env-file)
    echo "$env_file"
    ;;
start)
    $start
    ;;
stop)
    $stop
    ;;
*)
    cat >&2 <<'EOF'
Usage: runnerctl.sh download | install
       runnerctl.sh register [LABELS] | unregister
       runnerctl.sh configure [NAME=VALUE]... | env-file
       runnerctl.sh start | stop
EOF
    exit 2
    ;;
esac
