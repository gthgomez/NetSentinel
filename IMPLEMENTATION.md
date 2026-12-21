# Implementation status

The Windows solution includes a WPF app, CLI, local SQLite journal, diagnosis and recovery logic, bounded probes, and automated tests. The app exports redacted support reports.

The sample policy has no targets or probe authorization. Synthetic handoff replays run without sockets or actuators. Backup switching, automatic return, installation, signing, and long-running hardware checks remain unqualified.

See [README.md](README.md) for build and test commands.
