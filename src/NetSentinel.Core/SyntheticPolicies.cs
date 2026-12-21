namespace NetSentinel.Core;

/// <summary>Synthetic policy/snapshot builders for scenarios and tests. Not production defaults.</summary>
public static class SyntheticPolicies
{
    public static ApprovedTarget[] StandardTargets() =>
    [
        new ApprovedTarget { Id = "web-alpha-1", Group = "alpha", Role = TargetRole.WebMarker, Url = "https://alpha.example.org/marker", ExpectedMarker = "netsentinel-ok-alpha", Families = IpFamily.Dual },
        new ApprovedTarget { Id = "web-beta-1", Group = "beta", Role = TargetRole.WebMarker, Url = "https://beta.example.org/marker", ExpectedMarker = "netsentinel-ok-beta", Families = IpFamily.Dual },
        new ApprovedTarget { Id = "tr-alpha-v4", Group = "alpha", Role = TargetRole.TransportKnownAddress, Host = "alpha.example.org", KnownAddress = "203.0.113.10", Families = IpFamily.V4 },
        new ApprovedTarget { Id = "tr-alpha-v6", Group = "alpha", Role = TargetRole.TransportKnownAddress, Host = "alpha.example.org", KnownAddress = "2001:db8::10", Families = IpFamily.V6 },
        new ApprovedTarget { Id = "tr-beta-v4", Group = "beta", Role = TargetRole.TransportKnownAddress, Host = "beta.example.org", KnownAddress = "203.0.113.20", Families = IpFamily.V4 },
        new ApprovedTarget { Id = "tr-beta-v6", Group = "beta", Role = TargetRole.TransportKnownAddress, Host = "beta.example.org", KnownAddress = "2001:db8::20", Families = IpFamily.V6 },
        new ApprovedTarget { Id = "dns-alpha", Group = "alpha", Role = TargetRole.DnsControlled, Host = "dns-alpha.example.org", Families = IpFamily.Dual },
        new ApprovedTarget { Id = "dns-beta", Group = "beta", Role = TargetRole.DnsControlled, Host = "dns-beta.example.org", Families = IpFamily.Dual },
    ];

    public static EnrolledPrimaryPath[] Primary() =>
    [
        new EnrolledPrimaryPath
        {
            PathToken = "home",
            Alias = "Home Wi-Fi",
            Kind = PathKind.Wlan,
            OsProfileToken = "profile-ref-1",
            BindingFingerprint = "assoc-home",
            AutoReconnectQualified = true,
            Enabled = true,
        },
    ];

    public static EnrolledBackup[] Backup(bool enabled = true, bool unmetered = true, bool qualified = true) =>
        enabled
            ? [
                new EnrolledBackup
                {
                    PathToken = "phone",
                    Alias = "USB tether",
                    Kind = PathKind.UsbTether,
                    IsMobile = !unmetered,
                    DeclaredCost = unmetered ? CostClass.Unmetered : CostClass.Metered,
                    Qualified = qualified,
                    PreauthorizedAutomatic = true,
                    PreauthorizedCompensation = true,
                    AdvisoryAllowanceMiB = 100,
                    MaxMinutes = 15,
                    StrictCap = true,
                    RequiredFamilies = IpFamily.V4,
                    BindingFingerprint = "",
                },
            ]
            : [];

    public static PolicyDocument ResilientUnmetered(bool developmentPreset = false) => new()
    {
        SchemaVersion = 1,
        Revision = 1,
        Mode = SentinelMode.Resilient,
        ProbesAuthorized = true,
        WlanDetailConsent = true,
        AutoReconnectOptIn = true,
        DevelopmentPreset = developmentPreset,
        NonUrgentGraceSeconds = developmentPreset ? 90 : 0,
        WorkHoldDefaultMinutes = 30,
        ReconnectCooldownMinutes = 15,
        HandoffCooldownMinutes = 30,
        TransactionDeadlineSeconds = 60,
        ReturnNoticeSeconds = 30,
        BackupDwellSeconds = 300,
        PrimaryCheckIntervalSeconds = 60,
        EnableGatewayEcho = true,
        NotificationsEnabled = true,
        Targets = StandardTargets(),
        EnrolledPrimaries = Primary(),
        EnrolledBackups = Backup(),
    };

    public static PolicyDocument Assist() => ResilientUnmetered() with { Mode = SentinelMode.Assist, Revision = 2 };

    public static PolicyDocument Observe() => ResilientUnmetered() with { Mode = SentinelMode.Observe, ProbesAuthorized = false, Revision = 3 };

    public static PolicyDocument Automatic() => ResilientUnmetered() with { Mode = SentinelMode.Automatic, Revision = 4 };

    public static PathSnapshot HealthySnapshot(double t, string pathToken = "home", string alias = "Home Wi-Fi", PathKind kind = PathKind.Wlan)
    {
        return new PathSnapshot
        {
            Taken = SyntheticEvidence.T(t),
            PathToken = pathToken,
            Alias = alias,
            Kind = kind,
            AssociationFingerprint = pathToken == "home" ? "assoc-home" : $"assoc-{pathToken}",
            ConfigFingerprint = pathToken == "home" ? "cfg-home" : $"cfg-{pathToken}",
            WlanDetailAvailable = kind == PathKind.Wlan,
            WlanState = kind == PathKind.Wlan ? WlanLinkState.Connected : WlanLinkState.Unknown,
            WlanAuth = kind == PathKind.Wlan ? WlanAuthOutcome.Success : WlanAuthOutcome.Unknown,
            RadioOn = true,
            ProfileToken = pathToken == "home" ? "profile-ref-1" : null,
            SignalQuality = kind == PathKind.Wlan ? 80 : null,
            Cost = pathToken == "home" ? CostClass.Unmetered : CostClass.Unmetered,
            CostKnown = true,
            OnAcPower = true,
            NcsiHint = NcsiHint.Internet,
        };
    }
}
