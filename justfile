# Project tasks. `just --list` names them.

dev_runner_dir := ".dev-bin/release"
dev_runner := ".dev-bin/release/netdebug-dev-runner"
# Same set as GRANTED in crates/dev-runner/src/main.rs, in setcap notation.
dev_runner_caps := "cap_net_raw+ep"

# The runner only executes binaries under this workspace's target/, so build nowhere else.
export CARGO_TARGET_DIR := justfile_directory() / "target"

# List the recipes.
default:
    @just --list

# Build every tool.
build:
    cargo build --locked

# Run every unit and integration test.
test:
    cargo test --locked

# What every commit has to pass: formatting, lints, tests, unused dependencies. Offline.
check:
    cargo fmt --all --check
    cargo clippy --locked --workspace --all-targets -- -D warnings
    cargo test --locked --workspace
    if command -v cargo-machete >/dev/null; then cargo machete; else echo "cargo-machete is not installed"; fi

# Report known vulnerabilities in dependencies. Needs the Internet and cargo-deny.
audit:
    cargo deny check advisories

# Install the capability runner (asks for a sudo password; repeat only when crates/dev-runner changes).
bless-dev-runner:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --locked --release -p netdebug-dev-runner
    built="target/release/netdebug-dev-runner"
    stable="{{dev_runner}}"
    stamp="{{dev_runner_dir}}/.blessed"
    h="$(sha256sum "$built" | cut -d' ' -f1)"
    if [ -f "$stamp" ] && [ "$(cat "$stamp")" = "$h" ] && just -q dev-runner-check; then
        echo "already blessed"
        exit 0
    fi
    # Stage, then swap: a declined sudo must not destroy a working install. Directories and file
    # are owner-only BEFORE setcap, so nobody else can ever run or replace a capable copy.
    staged="$stable.staging"
    mkdir -p "{{dev_runner_dir}}"
    chmod 0700 "{{dev_runner_dir}}" "$(dirname "{{dev_runner_dir}}")"
    install -m 0700 "$built" "$staged"
    if ! sudo setcap "{{dev_runner_caps}}" "$staged"; then
        rm -f "$staged"
        echo "setcap failed; $stable is unchanged" >&2
        exit 1
    fi
    mv -f "$staged" "$stable"
    echo "$h" >"$stamp"
    just -q dev-runner-check

# Report whether the installed runner is usable. Exit status 0 means yes.
dev-runner-check:
    #!/usr/bin/env bash
    set -uo pipefail
    path="{{dev_runner}}"
    refuse() { echo "dev-runner: NOT usable: $1. Run: just bless-dev-runner" >&2; exit 1; }
    getcap_bin="$(command -v getcap || echo /usr/sbin/getcap)"
    [ -x "$getcap_bin" ] || refuse "getcap is missing (apt install libcap2-bin)"
    [ -f "$path" ] || refuse "$path is not installed"
    me="$(id -u)"
    [ "$(stat -c %u "$path")" = "$me" ] || refuse "$path is not owned by you"
    [ "$(stat -c %a "$path")" = "700" ] || refuse "$path is not mode 0700"
    for dir in "$(dirname "$path")" "$(dirname "$(dirname "$path")")"; do
        [ "$(stat -c %u "$dir")" = "$me" ] || refuse "$dir is not owned by you"
        if (( 8#$(stat -c %a "$dir") & 8#0022 )); then refuse "$dir is writable by others"; fi
    done
    # getcap prints "<path> caps=ep" or, before libcap 2.48, "<path> = caps+ep".
    spec="$("$getcap_bin" "$path")"
    spec="${spec#"$path"}"
    spec="${spec//[[:space:]]/}"
    spec="${spec#=}"
    norm() { printf '%s' "${1%[+=]*}" | tr ',' '\n' | sort | paste -sd,; }
    [ "${spec##*[+=]}" = "ep" ] || refuse "$path carries '$spec'"
    [ "$(norm "$spec")" = "$(norm "{{dev_runner_caps}}")" ] || refuse "$path carries '$spec', expected '{{dev_runner_caps}}'"
    echo "dev-runner: blessed ($spec)" >&2

# Capture and sum up what Nest WiFi units send, for example: just nest-check eth0 --seconds 120
nest-check interface="" *ARGS: dev-runner-check
    cargo build --locked -p nest-wifi-pro-ethernet
    {{dev_runner}} target/debug/nest-check capture {{interface}} {{ARGS}}

# Test the Nest library against the real network: the router's status, and two captures of 65 seconds. Changes nothing.
nest-test-read: dev-runner-check
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="{{justfile_directory()}}/{{dev_runner}}" \
        cargo test --locked -p nest-wifi-pro-ethernet --test live -- --ignored --test-threads=1 --nocapture read_

# Test the gateway library against the real gateway, without changing anything.
gateway-test-read:
    cargo test --locked -p att-bgw320-config --test live -- --ignored --test-threads=1 --nocapture read_

# Test the gateway library against the real gateway. Changes inert settings, and changes them back.
gateway-test-write:
    cargo test --locked -p att-bgw320-config --test live -- --ignored --test-threads=1 --nocapture write_

# Test the library for this computer's connections against the real NetworkManager, without changing anything.
host-test-read:
    cargo test --locked -p host-network --test live -- --ignored --test-threads=1 --nocapture read_

# The same, with changes to an adapter that only exists for the test.
host-test-write:
    cargo test --locked -p host-network --test live -- --ignored --test-threads=1 --nocapture write_

# Test the switch library against the real switches, without changing anything.
switch-test-read:
    cargo test --locked -p trendnet-teg3102ws-config --test live -- --ignored --test-threads=1 --nocapture read_

# Have the second switch write its flash to a file twice, and compare the files.
switch-test-backup:
    cargo test --locked -p trendnet-teg3102ws-config --test live -- --ignored --test-threads=1 --nocapture backup_

# Test the switch library against the second switch. Changes inert settings, and changes them back.
switch-test-write:
    cargo test --locked -p trendnet-teg3102ws-config --test live -- --ignored --test-threads=1 --nocapture write_
