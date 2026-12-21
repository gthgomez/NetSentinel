namespace NetSentinel.Core;

/// <summary>
/// Redacted, transient snapshot of the selected network path. Raw addresses, SSIDs, BSSIDs and
/// profile XML never enter this record; only opaque tokens, counts, states and fingerprints.
/// </summary>
public sealed record PathSnapshot
{
    public required SampleTime Taken { get; init; }
    /// <summary>Opaque local path alias; stable within the local configuration.</summary>
    public string PathToken { get; init; } = "primary";
    public string Alias { get; init; } = "Current connection";
    public PathKind Kind { get; init; } = PathKind.Wlan;
    public string AdapterToken { get; init; } = "adapter-0";

    public bool LinkUp { get; init; } = true;
    public bool HasDefaultRoute { get; init; } = true;
    public bool HasUsableSourceAddress { get; init; } = true;
    public IpFamily UsableFamilies { get; init; } = IpFamily.Dual;
    public IpFamily GatewayFamilies { get; init; } = IpFamily.Dual;
    public string? GatewayToken { get; init; } = "gateway";

    // WLAN detail is only populated when the owner granted WLAN access (B0/AB0).
    public bool WlanDetailAvailable { get; init; }
    public WlanLinkState WlanState { get; init; } = WlanLinkState.Unknown;
    public WlanAuthOutcome WlanAuth { get; init; } = WlanAuthOutcome.Unknown;
    public int? SignalQuality { get; init; }
    public bool RadioOn { get; init; } = true;
    public string? ProfileToken { get; init; }
    public int? BandMhz { get; init; }
    public int? Channel { get; init; }
    public int? SecondaryStaCount { get; init; }
    public long? RxRateKbps { get; init; }
    public long? TxRateKbps { get; init; }

    // Address configuration state (never raw addresses).
    public bool DhcpV4Enabled { get; init; }
    public bool HasV4Lease { get; init; } = true;
    public bool LinkLocalOnly { get; init; }
    public bool IpConfigInvalid { get; init; }
    /// <summary>True when DHCP is enabled, no lease arrived after the grace period, or only link-local remains.</summary>
    public bool DhcpStalled { get; init; }

    // Policy / protection / attribution context.
    public bool ProxyPresent { get; init; }
    public bool VpnExpected { get; init; }
    public bool VpnActive { get; init; }
    public bool ProtectionUncertain { get; init; }
    public bool AttributionUncertain { get; init; }
    public bool RouteConflict { get; init; }

    // Explicit user/OS intent signals.
    public bool ManualDisconnect { get; init; }
    public bool AirplaneMode { get; init; }
    public bool UserDisabledAdapter { get; init; }
    /// <summary>User intent cannot be ruled out (for example WLAN disconnected with radio on); suppress automatic actions.</summary>
    public bool IntentAmbiguous { get; init; }
    public bool AdapterError { get; init; }

    // Cost and power.
    public CostClass Cost { get; init; } = CostClass.Unmetered;
    public bool CostKnown { get; init; } = true;
    public bool Roaming { get; init; }
    public bool OnAcPower { get; init; } = true;

    // Windows hint only; never a health verdict by itself.
    public NcsiHint NcsiHint { get; init; } = NcsiHint.Internet;
    public bool NcsiCaptivePortalHint { get; init; }

    /// <summary>Fingerprint of association identity (adapter, profile, link); raw values excluded.</summary>
    public string AssociationFingerprint { get; init; } = "assoc-0";
    /// <summary>Fingerprint of route, DNS, proxy and VPN configuration.</summary>
    public string ConfigFingerprint { get; init; } = "cfg-0";

    public bool HasUsablePath => LinkUp && HasDefaultRoute && HasUsableSourceAddress && UsableFamilies != IpFamily.None;
    public bool InvoluntaryDisconnect => !LinkUp && !UserIntentOff;
    public bool UserIntentOff => ManualDisconnect || AirplaneMode || UserDisabledAdapter || IntentAmbiguous || (Kind == PathKind.Wlan && !RadioOn);
    public bool WlanAssociationLost => Kind == PathKind.Wlan && WlanState == WlanLinkState.Disconnected;
    public bool WlanAuthFailed => Kind == PathKind.Wlan && WlanAuth == WlanAuthOutcome.Failed;
}

public sealed record EpochInfo
{
    public required string EpochId { get; init; }
    public required string PathToken { get; init; }
    public required SampleTime StartedAt { get; init; }
    public IReadOnlyList<string> GenerationReasons { get; init; } = [];
    public string AssociationFingerprint { get; init; } = "";
    public string ConfigFingerprint { get; init; } = "";
    public bool OnAcPower { get; init; } = true;
    public bool PolicyRevisionChanged { get; init; }
    public bool LinkUp { get; init; } = true;
}

/// <summary>
/// Snapshot reconciler: any change to association, route/DNS/VPN/proxy configuration, power source,
/// link state or material policy creates a new immutable path epoch.
/// </summary>
public sealed class EpochTracker
{
    private EpochInfo? _current;
    private long _counter;

    public EpochInfo? Current => _current;
    public string? CurrentId => _current?.EpochId;

    public (EpochInfo Epoch, bool Changed, IReadOnlyList<string> Reasons) Reconcile(
        PathSnapshot snapshot, int policyRevision, bool policyMaterialChange)
    {
        var reasons = new List<string>();
        if (_current is null)
        {
            reasons.Add("Initial");
        }
        else
        {
            if (!string.Equals(_current.PathToken, snapshot.PathToken, StringComparison.Ordinal)) reasons.Add("Path");
            if (!string.Equals(_current.AssociationFingerprint, snapshot.AssociationFingerprint, StringComparison.Ordinal)) reasons.Add("Association");
            if (!string.Equals(_current.ConfigFingerprint, snapshot.ConfigFingerprint, StringComparison.Ordinal)) reasons.Add("Config");
            if (_current.OnAcPower != snapshot.OnAcPower) reasons.Add("Power");
            if (_current.LinkUp != snapshot.LinkUp) reasons.Add("Link");
            if (_current.PolicyRevisionChanged) reasons.Add("Policy");
        }

        if (policyMaterialChange) reasons.Add("Policy");

        // A policy change alone is recorded as a fresh epoch via the marker below.
        var deduped = reasons.Distinct(StringComparer.Ordinal).ToList();
        var changed = _current is not null && deduped.Count > 0;

        if (_current is null || changed)
        {
            _counter++;
            _current = new EpochInfo
            {
                EpochId = $"e{_counter}",
                PathToken = snapshot.PathToken,
                StartedAt = snapshot.Taken,
                GenerationReasons = deduped,
                AssociationFingerprint = snapshot.AssociationFingerprint,
                ConfigFingerprint = snapshot.ConfigFingerprint,
                OnAcPower = snapshot.OnAcPower,
                LinkUp = snapshot.LinkUp,
                PolicyRevisionChanged = false,
            };
        }
        else
        {
            _current = _current with { LinkUp = snapshot.LinkUp };
        }

        return (_current, changed, deduped);
    }

    /// <summary>Forces a generation change (material policy/consent change) without a new snapshot.</summary>
    public (EpochInfo Epoch, IReadOnlyList<string> Reasons) Invalidate(string reason, string pathToken, SampleTime at, bool onAcPower)
    {
        _counter++;
        var previous = _current;
        _current = new EpochInfo
        {
            EpochId = $"e{_counter}",
            PathToken = pathToken,
            StartedAt = at,
            GenerationReasons = [reason],
            AssociationFingerprint = previous?.AssociationFingerprint ?? "",
            ConfigFingerprint = previous?.ConfigFingerprint ?? "",
            OnAcPower = onAcPower,
            LinkUp = previous?.LinkUp ?? true,
            PolicyRevisionChanged = false,
        };
        return (_current, [reason]);
    }

    public void Restore(EpochInfo epoch, long counter)
    {
        _current = epoch;
        _counter = Math.Max(counter, ParseCounter(epoch.EpochId));
    }

    private static long ParseCounter(string epochId)
    {
        return epochId.StartsWith('e') && long.TryParse(epochId.AsSpan(1), out var value) ? value : 0;
    }
}
