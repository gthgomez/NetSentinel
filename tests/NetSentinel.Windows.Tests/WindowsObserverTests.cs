using System.Text.Json;
using System.Text.RegularExpressions;
using NetSentinel.Core;
using NetSentinel.Windows;
using Xunit;

namespace NetSentinel.Windows.Tests;

public sealed class WindowsObserverTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netsentinel-win-tests-" + Guid.NewGuid().ToString("N"));

    public WindowsObserverTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    private static SampleTime Now() => new(Environment.TickCount64, DateTimeOffset.UtcNow);

    [Fact]
    public void SnapshotCollector_LiveReadOnlySnapshot_IsRedactedAndWellFormed()
    {
        var collector = new SnapshotCollector(new WlanObserver(new ProfileAliasRegistry(Path.Combine(_dir, "profiles.json"))));
        var collected = collector.Collect(Now(), new PolicyDocument());
        var s = collected.Path;

        Assert.False(string.IsNullOrWhiteSpace(s.PathToken));
        Assert.False(string.IsNullOrWhiteSpace(s.Alias));
        Assert.True(s.LinkUp || !s.HasUsablePath);
        if (!s.LinkUp) Assert.False(s.HasUsablePath);
        if (s.WlanDetailAvailable)
        {
            if (s.SignalQuality is { } q) Assert.InRange(q, 0, 100);
            if (s.SecondaryStaCount is { } n) Assert.InRange(n, 0, 8);
        }
        Assert.NotNull(collected.Targets);

        // Serialized snapshot must never contain raw IP addresses, MAC addresses or SSID/BSSID field names.
        var json = JsonSerializer.Serialize(s);
        Assert.DoesNotMatch(new Regex(@"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"), json);
        Assert.DoesNotMatch(new Regex(@"\b([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b"), json);
        Assert.DoesNotContain("ssid", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("bssid", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("gateway=", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SnapshotCollector_AppliesOwnerCostOverrides_InjectedNetworkListHints_PowerAndVpnRequirement()
    {
        var registry = new ProfileAliasRegistry(Path.Combine(_dir, "profiles.json"));
        var collector = new SnapshotCollector(
            new WlanObserver(registry),
            networkListProbe: () => (NcsiHint.Local, (CostClass?)CostClass.Metered, true, true),
            onAcPower: () => false);

        var probe = collector.Collect(Now(), new PolicyDocument());
        var token = probe.Path.PathToken;
        Assert.Equal(NcsiHint.Local, probe.Path.NcsiHint);
        Assert.False(probe.Path.OnAcPower);
        if (probe.Path.Kind is PathKind.Wlan or PathKind.Ethernet)
        {
            // NLM metered cost takes effect when available.
            Assert.Equal(CostClass.Metered, probe.Path.Cost);
            Assert.True(probe.Path.Roaming);
        }

        // Owner override wins over NLM and marks the path unmetered locally.
        var overridePolicy = new PolicyDocument { PathCostOverrides = new Dictionary<string, CostClass> { [token] = CostClass.Unmetered } };
        var overridden = collector.Collect(Now(), overridePolicy);
        Assert.Equal(CostClass.Unmetered, overridden.Path.Cost);

        // Required VPN that is not active is surfaced as expected/inactive and protection-uncertain.
        var vpnPolicy = new PolicyDocument { VpnRequired = true };
        var vpn = collector.Collect(Now(), vpnPolicy);
        Assert.True(vpn.Path.VpnExpected);
        Assert.True(vpn.Path.ProtectionUncertain);

        // Unavailable network list yields Unknown hint (never a fabricated negative).
        var unavailable = new SnapshotCollector(
            new WlanObserver(registry),
            networkListProbe: () => (NcsiHint.Unknown, null, false, false),
            onAcPower: () => true);
        var unknown = unavailable.Collect(Now(), new PolicyDocument());
        Assert.Equal(NcsiHint.Unknown, unknown.Path.NcsiHint);
        Assert.True(unknown.Path.OnAcPower);
    }

    [Fact]
    public void ProfileAliasRegistry_UsesOpaqueTokens_PersistsAndForgets()
    {
        var path = Path.Combine(_dir, "profiles.json");
        var registry = new ProfileAliasRegistry(path);
        var token = registry.GetToken("ExampleNetworkSSID");
        Assert.StartsWith("profile-ref-", token, StringComparison.Ordinal);
        Assert.DoesNotContain("ExampleNetworkSSID", token, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(token, registry.GetToken("ExampleNetworkSSID"));
        Assert.True(registry.TryResolve(token, out var profile));
        Assert.Equal("ExampleNetworkSSID", profile);

        var reloaded = new ProfileAliasRegistry(path);
        Assert.True(reloaded.TryResolve(token, out var profile2));
        Assert.Equal("ExampleNetworkSSID", profile2);
        reloaded.Forget(token);
        Assert.False(reloaded.TryResolve(token, out _));

        // The mapping file is the local profile-name exception; report/snapshot data never includes it.
        Assert.True(File.Exists(path));
    }

    [Fact]
    public void WlanObserver_Read_IsSafeAndReportsConsentAndSecondaryStaHonestly()
    {
        var registry = new ProfileAliasRegistry(Path.Combine(_dir, "profiles.json"));
        var observer = new WlanObserver(registry);
        var result = observer.Read();
        if (result.ApiAvailable)
        {
            Assert.False(string.IsNullOrEmpty(result.DetailCode));
            Assert.All(result.Interfaces, i =>
            {
                if (i.SignalQuality is { } q) Assert.InRange(q, 0, 100);
                if (i.SecondaryStaCount is { } n) Assert.InRange(n, 0, 8);
                if (i.ProfileToken is not null) Assert.StartsWith("profile-ref-", i.ProfileToken, StringComparison.Ordinal);
            });
        }
        else
        {
            Assert.False(string.IsNullOrEmpty(result.DetailCode));
            if (result.AccessDenied) Assert.Equal("AccessDenied", result.DetailCode);
        }
    }

    [Fact]
    public void SystemPowerAndNetworkList_AreBestEffortAndNeverThrow()
    {
        _ = SystemPowerObserver.IsOnAcPower();
        var nlm = NetworkListObserver.TryRead();
        if (!nlm.Available)
        {
            Assert.Equal(NcsiHint.Unknown, nlm.Hint);
            Assert.Null(nlm.Cost);
        }
        else
        {
            Assert.True(Enum.IsDefined(nlm.Hint));
        }
    }

    [Fact]
    public void NetworkChangeNotifier_RegistersAndDisposesCleanly()
    {
        var signals = 0;
        using (var notifier = new NetworkChangeNotifier(() => Interlocked.Increment(ref signals)))
        {
            // Initial notifications are disabled; no assertion on signal count because system activity varies.
            Assert.True(true);
        }
    }

    [Fact]
    public async Task WlanReconnectExecutor_ExecutesOnlyA1_AndRejectsUnknownProfileReferences()
    {
        var registry = new ProfileAliasRegistry(Path.Combine(_dir, "profiles.json"));
        var observer = new WlanObserver(registry);
        var executor = new WlanReconnectExecutor(observer, _ => "profile-ref-unknown");
        Assert.True(executor.Supports(ActionKind.A1_Reconnect));
        Assert.False(executor.Supports(ActionKind.A5_BackupHandoff));
        Assert.False(executor.Supports(ActionKind.A6_Restore));

        var a5 = new ActionIntent { ActionId = "a", Kind = ActionKind.A5_BackupHandoff, IncidentId = "i", EpochId = "e", CreatedAt = Now(), ExpiresUtc = DateTimeOffset.UtcNow, TargetPathToken = "home" };
        var unsupported = await executor.ExecuteAsync(a5, CancellationToken.None);
        Assert.False(unsupported.Accepted);
        Assert.Equal("UnsupportedActionKind", unsupported.DetailCode);

        var a1 = a5 with { Kind = ActionKind.A1_Reconnect };
        var unknown = await executor.ExecuteAsync(a1, CancellationToken.None);
        Assert.False(unknown.Accepted);
        Assert.Equal("ProfileReferenceNotEnrolled", unknown.DetailCode);

        var noPath = await executor.ExecuteAsync(a1 with { TargetPathToken = null }, CancellationToken.None);
        Assert.False(noPath.Accepted);
        Assert.Equal("NoTargetPath", noPath.DetailCode);
    }
}
