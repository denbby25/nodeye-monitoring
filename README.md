# nodeye-monitoring

Shared monitoring rules, client contracts, and live agent state for the Nodeye Cloud API and the self-hosted server. Both backends own their database queries, transactions, and audit writes. The Linux agent shares the uptime settings and agent wire types.

The build generates Tonic and Prost bindings from [the versioned agent contract](proto/nodeye/agent/v1/agent.proto). Run `cargo test --locked` in this checkout to exercise the shared rules and protocol contracts.

- [Nodeye Cloud](https://nodeye.app)
- [Nodeye Server](https://github.com/denbby25/nodeye-server) for self-hosted monitoring

## License

[MIT](LICENSE)
