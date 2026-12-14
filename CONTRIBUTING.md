# Contributing to Nodeye Monitoring

This crate contains the monitoring rules and contracts shared by Nodeye Server, Nodeye Agent, and the Nodeye Cloud API. Use the [issue chooser](https://github.com/denbby25/nodeye-monitoring/issues/new/choose) for changes to the shared crate. For issues specific to the [self-hosted server](https://github.com/denbby25/nodeye-server/issues) or the [Linux agent](https://github.com/denbby25/nodeye-agent/issues), report them in the affected repository.

## Local checks

Use the Rust toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml). Run these commands from the checkout root.

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

## Shared changes

The versioned [agent protobuf contract](proto/nodeye/agent/v1/agent.proto) is the source for generated gRPC bindings. Give new fields unused numbers and reserve removed field names and numbers. Preserve behavior for peers that omit new fields or lack new capabilities.

Run local checks in Nodeye Server, Nodeye Agent, and the Nodeye Cloud API for changes to the protobuf or uptime settings. In the pull request, list the consumers you checked and describe any compatibility impact. Keep credentials, enrollment tokens, and live monitoring data out of examples and fixtures.

Follow the [code of conduct](CODE_OF_CONDUCT.md) and use the [security policy](SECURITY.md) for private vulnerability reports.
