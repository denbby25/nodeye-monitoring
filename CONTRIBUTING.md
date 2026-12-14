# Contributing to Nodeye Monitoring

This Rust crate owns shared monitoring rules, uptime settings, WebSocket commands, and the agent gRPC contract. Use this repository for shared changes. Report application-specific issues in [Nodeye Server](https://github.com/denbby25/nodeye-server/issues) or [Nodeye Agent](https://github.com/denbby25/nodeye-agent/issues).

Small fixes and documentation improvements can go straight to a pull request. For a larger change, open a [feature request](https://github.com/denbby25/nodeye-monitoring/issues/new?template=2-feature-request.yml) first so we can agree on the behavior.

## Run the local checks

Use the [pinned Rust toolchain](rust-toolchain.toml) and run these commands from the repository root.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

## Open a pull request

- Describe the change, the affected applications, and the checks you ran. Link a related issue if there is one.
- For [agent protobuf](proto/nodeye/agent/v1/agent.proto) changes, give new fields fresh numbers, reserve removed names and numbers, and check behavior with an older peer.
- When shared behavior changes, check Nodeye Server, Nodeye Agent, and the Nodeye Cloud API against the local crate. Use the [local checkout setup](https://github.com/denbby25/nodeye-server/blob/main/docs/development.md#shared-monitoring-library).

Follow the [code of conduct](CODE_OF_CONDUCT.md) and use the [security policy](SECURITY.md) for private vulnerability reports.
