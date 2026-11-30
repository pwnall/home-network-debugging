# Project tasks. `just --list` names them.

dev_runner_dir := ".dev-bin/release"
dev_runner := ".dev-bin/release/netdebug-dev-runner"
# Same set as GRANTED in crates/dev-runner/src/main.rs, in setcap notation.
dev_runner_caps := "cap_net_raw+ep"

# The runner only executes binaries under this workspace's target/, so build nowhere else.
export CARGO_TARGET_DIR := justfile_directory() / "target"

# libpcap's linker name ships in libpcap-dev. Without it, link against the runtime library
# through a symlink, so that building never needs root.
export LIBPCAP_LIBDIR := if path_exists("/usr/lib/x86_64-linux-gnu/libpcap.so") == "true" { "/usr/lib/x86_64-linux-gnu" } else { justfile_directory() / "target/libpcap-shim" }
export LIBPCAP_VER := "1.10.0"

# List the recipes.
default:
    @just --list

[private]
_libpcap-shim:
    #!/usr/bin/env bash
    set -euo pipefail
    shim="{{justfile_directory()}}/target/libpcap-shim"
    if [ "$LIBPCAP_LIBDIR" = "$shim" ]; then
        mkdir -p "$shim"
        ln -sfn /usr/lib/x86_64-linux-gnu/libpcap.so.0.8 "$shim/libpcap.so"
    fi

# Build every tool.
build: _libpcap-shim
    cargo build --locked

# Run every unit and integration test.
test: _libpcap-shim
    cargo test --locked

# What every commit has to pass: formatting, lints, tests, unused dependencies. Offline.
check: _libpcap-shim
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

# Analyze Nest WiFi Pro packets on an interface, for example: just nest-check eth0
nest-check interface duration="65" *ARGS: dev-runner-check _libpcap-shim
    cargo build --locked -p nest-wifi-pro-ethernet
    {{dev_runner}} target/debug/nest-check --interface {{interface}} --duration {{duration}} {{ARGS}}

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
