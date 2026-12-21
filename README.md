# NetSentinel

NetSentinel is a local Windows network reliability companion. It observes connection state, can run bounded checks against endpoints explicitly approved by the user, stores a local journal, and renders redacted support reports. The Windows app includes a dashboard and tray interface. The CLI provides passive snapshots, observation, policy validation, journal summaries, and synthetic handoff replays.

## Requirements

Windows and the .NET 10 SDK. The SDK version is specified in global.json.

## Build and test

    dotnet build NetSentinel.slnx -c Release
    dotnet test NetSentinel.slnx -c Release

## Run

    dotnet run --project src/NetSentinel.App -c Release
    dotnet run --project src/NetSentinel.Cli -c Release -- help

The app starts without approved public probe targets. Active probes require explicit consent and configured endpoints. fixtures/example-policy.json is an inert template with no targets or probe authorization. Add only endpoints you are authorized to test, then enable targets and probe authorization deliberately.

Recovery actions are constrained by the policy engine. The app currently clamps resilient mode to automatic because backup switching and return executors are not qualified. Do not treat synthetic replays as field evidence.

This review copy excludes a private case study. No incident measurements or owner account are represented here. Installed packaging, signing, hardware qualification, and soak evidence are not included.
