# Development Runner

`netdebug-dev-runner` gives this project's tools `CAP_NET_RAW` (packet capture) without sudo. It
executes one binary from this workspace's `target/` directory with that capability, and refuses
every other target. Rebuilding a tool never asks for a password again.

```bash
just bless-dev-runner    # Once, and again when this crate changes. Asks for a sudo password.
just dev-runner-check    # Reports whether the installed copy is usable.
.dev-bin/release/netdebug-dev-runner target/debug/nest-check --interface <interface>
```

The grant is in `GRANTED` in `src/main.rs`, and in `dev_runner_caps` in the `justfile`. Keep both the
same, and keep the grant minimal. Any process running as you can write to `target/`, so any such
process can use this grant. The installed copy is mode 0700 in the gitignored `.dev-bin/`.
