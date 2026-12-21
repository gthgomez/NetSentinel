# Contributor guidance

NetSentinel targets .NET 10 on Windows. Keep the core reducer deterministic and free of operating system calls. Use the solution build and test commands in README.md.

Safety boundaries:
- Public targets and active probes are disabled by default. Require user consent and approved endpoints.
- Skips, blocks, cancellation, and unsupported results are neutral evidence. Do not infer a broad outage from passive Windows hints alone.
- Network changes must pass through RecoveryPolicy and a typed IActionExecutor. The app clamps resilient mode until backup actions are qualified.
- Do not bypass credentials, TLS verification, VPN protection, path ownership, or metered consent.
- Persist and export only allowed aliases and redacted evidence. Fail closed when a report cannot be safely exported.
- Journal failures and unresolved actions inhibit network mutation. Preserve gaps and uncertainty.
- Label synthetic scenarios as synthetic. Tests and replays do not establish hardware or field qualification.

Projects: Core contains diagnosis and policy; Storage contains the SQLite journal; Probes contains bounded active checks; Windows contains observers and the reconnect executor; App contains the WPF interface; Cli contains local commands. Tests are under tests/.
