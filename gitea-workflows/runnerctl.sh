#!/bin/sh
# Installs, registers, configures, starts and stops the Gitea runner: the systemd service gitea-runner
# on Linux, and the Homebrew service gitea-runner on macOS. gt, logged in to Gitea, registers the
# runner with the repository of this script.
set -eu

cd "$(dirname "$0")"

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
    id="$($as_runner sed -n 's/^ *"id": *\([0-9]*\).*/\1/p' "$state/.runner")"
    gt runner delete "$id" --yes
    $as_runner rm "$state/.runner"
}

case "$(uname -s)" in
Linux)
    runner=/usr/local/bin/gitea-runner
    config=/etc/gitea-runner/config.yaml
    env_file=/etc/gitea-runner/gitea-runner.env
    state=/var/lib/gitea-runner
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
    $sudo mkdir -p "$(dirname "$env_file")"
    printf '%s\n' "PATH=$PATH" "$@" | $sudo tee "$env_file" > /dev/null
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
Usage: runnerctl.sh install
       runnerctl.sh register [LABELS] | unregister
       runnerctl.sh configure [NAME=VALUE]... | env-file
       runnerctl.sh start | stop
EOF
    exit 2
    ;;
esac
