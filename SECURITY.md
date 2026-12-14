# Security policy

## Report a vulnerability privately

Go to [GitHub Security Advisories](https://github.com/denbby25/nodeye-monitoring/security/advisories) and select **Report a vulnerability** if available. Otherwise, email [support@nodeye.app](mailto:support@nodeye.app) to arrange a private channel. Keep vulnerability details and fixes out of public issues and pull requests while maintainers investigate.

## What to include

- Crate version or commit, plus the affected consumer and version. For a gRPC issue, include both peer versions if known.
- The affected shared rule, command, or protocol message and how it changes what a caller can see or do.
- The conditions and steps that let maintainers confirm the issue in a local setup. For a dependency warning, explain how the affected code is used by Nodeye.

Remove tokens, credentials, private keys, and identifying host, workspace, or container data from attachments and logs.

## Affected versions and scope

Start with the newest shared crate revision you can test. Choose this repository when the issue comes from shared monitoring behavior, command handling, or the versioned agent protocol. Use the affected application’s policy when the issue is specific to that application.
