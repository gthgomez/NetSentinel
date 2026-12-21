using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using NetSentinel.Core;
using NetSentinel.Probes;

namespace NetSentinel.Windows;

public sealed record TransientTargets(string? GatewayV4, string? GatewayV6, IReadOnlyList<string> UpInterfaceTokens);

public sealed record AdapterInfo(string Token, string Alias, PathKind Kind, bool IsUp, bool HasGateway);

/// <summary>
/// Redacted snapshot plus transient targets (gateway addresses) that must never be persisted.
/// </summary>
public sealed record CollectedSnapshot(PathSnapshot Path, TransientTargets Targets, IReadOnlyList<AdapterInfo> Adapters);

/// <summary>
/// Read-only collector combining NetworkInterface/route lookup (GetBestRoute2), WLAN API details
/// (only when permitted), system proxy registry state, VPN adapter presence, power status and a
/// best-effort Network List Manager connectivity/cost hint. Raw addresses, SSIDs, BSSIDs and DNS
/// servers never leave this class; only counts, states, opaque tokens and salted fingerprints do.
/// </summary>
public sealed class SnapshotCollector
{
    private readonly WlanObserver _wlan;
    private readonly Func<(NcsiHint Hint, CostClass? Cost, bool Roaming, bool Available)> _networkListProbe;
    private readonly Func<bool> _onAcPower;

    public SnapshotCollector(WlanObserver? wlan = null,
        Func<(NcsiHint Hint, CostClass? Cost, bool Roaming, bool Available)>? networkListProbe = null,
        Func<bool>? onAcPower = null)
    {
        _wlan = wlan ?? new WlanObserver();
        _networkListProbe = networkListProbe ?? NetworkListObserver.TryRead;
        _onAcPower = onAcPower ?? SystemPowerObserver.IsOnAcPower;
    }

    public ProfileAliasRegistry Profiles => _wlan.Profiles;

    private sealed record NicDetails(NetworkInterface Nic, string Token, string Alias, PathKind Kind, bool IsUp,
        bool HasGateway, string? GatewayV4, string? GatewayV6, IpFamily UsableFamilies, IpFamily GatewayFamilies,
        bool HasUsableSource, int? V4Index, int? V6Index, string ConfigFingerprint, bool IsTunnel, bool HasLinkLocalV4Only,
        bool DhcpV4Enabled);

    public CollectedSnapshot Collect(SampleTime at, PolicyDocument policy)
    {
        var wlanRead = _wlan.Read();
        var wlanByGuid = new Dictionary<Guid, WlanInterfaceStateInfo>();
        foreach (var i in wlanRead.Interfaces) wlanByGuid[i.InterfaceGuid] = i;

        var nics = new List<NicDetails>();
        var visibleAdapters = new List<NicDetails>();
        var tunnelIndexes = new HashSet<uint>();
        foreach (var nic in SafeGetInterfaces())
        {
            if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); } catch { continue; }

            var isTunnel = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel || LooksLikeVpnTunnel(nic);
            if (isTunnel)
            {
                if (nic.OperationalStatus == OperationalStatus.Up)
                {
                    try { var v4 = props.GetIPv4Properties(); if (v4 is not null) tunnelIndexes.Add(unchecked((uint)v4.Index)); } catch { }
                    try { var v6 = props.GetIPv6Properties(); if (v6 is not null) tunnelIndexes.Add(unchecked((uint)v6.Index)); } catch { }
                }
                continue;
            }
            if (IsVirtualAdapter(nic)) continue;

            var guid = Guid.TryParse(nic.Id, out var parsed) ? parsed : Guid.Empty;
            wlanByGuid.TryGetValue(guid, out var wlan);
            var kind = DetectKind(nic, wlan);
            var token = $"{Prefix(kind)}-{StableOrdinal(nic)}";
            var adapterAlias = kind switch
            {
                PathKind.Wlan => "Wi-Fi connection",
                PathKind.Ethernet => "Ethernet connection",
                PathKind.UsbTether => "USB tether connection",
                _ => "Network connection",
            };

            var up = nic.OperationalStatus == OperationalStatus.Up;
            var unicast = props.UnicastAddresses.Select(u => u.Address).ToList();
            var v4Sources = unicast.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
            var v6Sources = unicast.Where(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.IsIPv6LinkLocal && !a.IsIPv6Multicast).ToList();
            var v4Usable = v4Sources.Any(a => !IsLinkLocalV4(a));
            var v4LinkLocalOnly = !v4Usable && v4Sources.Any(IsLinkLocalV4);
            var v6Usable = v6Sources.Count > 0;
            var usableFamilies = (v4Usable ? IpFamily.V4 : IpFamily.None) | (v6Usable ? IpFamily.V6 : IpFamily.None);

            var gateways = props.GatewayAddresses.Select(g => g.Address).Where(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any)).ToList();
            var gw4 = gateways.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)?.ToString();
            var gw6 = gateways.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6)?.ToString();
            var gatewayFamilies = (gw4 is not null ? IpFamily.V4 : IpFamily.None) | (gw6 is not null ? IpFamily.V6 : IpFamily.None);

            int? v4Index = null, v6Index = null;
            try { v4Index = props.GetIPv4Properties()?.Index; } catch { }
            try { v6Index = props.GetIPv6Properties()?.Index; } catch { }
            var dhcpV4 = false;
            try { dhcpV4 = props.GetIPv4Properties()?.IsDhcpEnabled ?? false; } catch { }

            var dns = props.DnsAddresses.Select(a => a.ToString()).OrderBy(s => s, StringComparer.Ordinal).ToList();
            var configFingerprint = Hash($"{nic.Id}|{string.Join(',', v4Sources.OrderBy(a => a.ToString()).Select(a => a.ToString()))}|{string.Join(',', v6Sources.OrderBy(a => a.ToString()).Select(a => a.ToString()))}|{gw4}|{gw6}|{string.Join(',', dns)}|{up}|{nic.Speed}");

            nics.Add(new NicDetails(nic, token, adapterAlias, kind, up, gateways.Count > 0, gw4, gw6, usableFamilies, gatewayFamilies,
                v4Usable || v6Usable, v4Index, v6Index, configFingerprint, false, v4LinkLocalOnly, dhcpV4));
        }

        // Effective path selection: Windows route lookup to public destinations (no packets sent).
        var v4Route = PathBinding.Resolve(IPAddress.Parse("1.1.1.1"));
        var v6Route = PathBinding.Resolve(IPAddress.Parse("2606:4700:4700::1111"));
        NicDetails? selected = null;
        var selectedByRoute = false;
        if (v4Route.Success && v4Route.InterfaceIndex != 0)
        {
            selected = nics.FirstOrDefault(n => n.V4Index is { } idx && unchecked((uint)idx) == v4Route.InterfaceIndex && n.IsUp);
            selectedByRoute = selected is not null;
        }
        if (selected is null && v6Route.Success && v6Route.InterfaceIndex != 0)
        {
            selected = nics.FirstOrDefault(n => n.V6Index is { } idx && unchecked((uint)idx) == v6Route.InterfaceIndex && n.IsUp);
            selectedByRoute = selected is not null;
        }
        selected ??= nics.Where(n => n.IsUp && n.HasGateway).OrderBy(n => n.Kind == PathKind.Wlan ? 1 : 0).FirstOrDefault()
                     ?? nics.FirstOrDefault(n => n.IsUp);

        var adapters = nics.Where(n => (n.IsUp && (n.HasGateway || n.Kind == PathKind.UsbTether)) || n.Token == selected?.Token)
            .Select(n => new AdapterInfo(n.Token, n.Alias, n.Kind, n.IsUp, n.HasGateway)).ToList();

        var nlm = SafeNetworkList();
        var proxyPresent = ReadProxyPresent();
        // VPN is active only when the effective route to public destinations uses a tunnel adapter.
        var vpnActive = (v4Route.Success && tunnelIndexes.Contains(v4Route.InterfaceIndex)) ||
                        (v6Route.Success && tunnelIndexes.Contains(v6Route.InterfaceIndex));
        var onAc = SafeOnAc();

        // WLAN detail: use the selected adapter when WLAN, else the first WLAN interface if present.
        WlanInterfaceStateInfo? wlanState = null;
        if (selected is not null && selected.Kind == PathKind.Wlan && Guid.TryParse(selected.Nic.Id, out var selGuid))
            wlanByGuid.TryGetValue(selGuid, out wlanState);
        var firstWlan = wlanRead.Interfaces.FirstOrDefault();
        var wlanDetailAvailable = wlanRead.ApiAvailable && (wlanState ?? firstWlan) is not null;
        var effectiveWlan = wlanState ?? firstWlan;

        var hasUsablePath = selected is not null && selected.IsUp && selected.HasUsableSource;
        var linkUp = selected is not null && selected.IsUp;
        var pathToken = selected?.Token ?? (firstWlan is not null ? $"wifi-{firstWlan.InterfaceOrdinal}" : "disconnected");
        var pathKind = selected?.Kind ?? (firstWlan is not null ? PathKind.Wlan : PathKind.Unknown);
        var alias = selected?.Alias ?? (firstWlan is not null ? "Wi-Fi connection" : "No connection");

        var wlanConnected = effectiveWlan?.Connected ?? false;
        var wlanDisconnected = !wlanConnected && wlanDetailAvailable && pathKind == PathKind.Wlan;
        var radioOn = effectiveWlan?.RadioOn ?? true;
        // User intent is ambiguous when WLAN is disconnected with the radio still on; automatic actions are suppressed.
        var intentAmbiguous = wlanDisconnected && radioOn && !wlanConnected;
        var wlanStateEnum = wlanDetailAvailable && pathKind == PathKind.Wlan
            ? (wlanConnected ? WlanLinkState.Connected : WlanLinkState.Disconnected)
            : WlanLinkState.Unknown;
        var wlanAuth = wlanConnected ? WlanAuthOutcome.Success : WlanAuthOutcome.Unknown;

        // Cost classification.
        CostClass cost;
        var costKnown = true;
        if (policy.PathCostOverrides.TryGetValue(pathToken, out var marked))
        {
            cost = marked;
        }
        else if (policy.EnrolledBackups.FirstOrDefault(b => b.IsMobile && b.PathToken == pathToken) is not null)
        {
            cost = CostClass.Metered; // owner-marked mobile is always metered
        }
        else if (nlm.Available && nlm.Cost is { } nlmCost)
        {
            cost = nlmCost;
        }
        else if (pathKind is PathKind.UsbTether or PathKind.Other or PathKind.Unknown)
        {
            cost = CostClass.Unknown;
            costKnown = false;
        }
        else
        {
            cost = CostClass.Unmetered; // WLAN/Ethernet default; owner can mark metered; NLM overrides when available
        }

        // NCSI-style hint only from NLM when available; otherwise unknown (never fabricated negative).
        var ncsiHint = nlm.Available ? nlm.Hint : NcsiHint.Unknown;

        var associationFingerprint = selected is not null
            ? Hash($"{selected.Nic.Id}|{pathKind}|{effectiveWlan?.ProfileToken}|{wlanConnected}|{linkUp}")
            : Hash($"none|{pathKind}|{effectiveWlan?.ProfileToken}|{radioOn}");

        var snapshot = new PathSnapshot
        {
            Taken = at,
            PathToken = pathToken,
            Alias = alias,
            Kind = pathKind,
            AdapterToken = selected?.Token ?? "none",
            LinkUp = linkUp,
            HasDefaultRoute = selected is not null && selected.IsUp && selected.HasGateway && (selectedByRoute || selected.GatewayFamilies != IpFamily.None),
            HasUsableSourceAddress = selected?.HasUsableSource ?? false,
            UsableFamilies = selected is { IsUp: true } ? selected.UsableFamilies : IpFamily.None,
            GatewayFamilies = selected is { IsUp: true } ? selected.GatewayFamilies : IpFamily.None,
            GatewayToken = selected?.HasGateway == true ? "gateway" : null,
            WlanDetailAvailable = wlanDetailAvailable,
            WlanState = wlanStateEnum,
            WlanAuth = wlanAuth,
            SignalQuality = effectiveWlan?.SignalQuality,
            RadioOn = radioOn,
            ProfileToken = wlanConnected ? effectiveWlan?.ProfileToken : null,
            BandMhz = effectiveWlan?.BandMhz,
            Channel = null,
            SecondaryStaCount = wlanRead.ApiAvailable ? effectiveWlan?.SecondaryStaCount ?? 0 : null,
            RxRateKbps = effectiveWlan?.RxRateKbps,
            TxRateKbps = effectiveWlan?.TxRateKbps,
            DhcpV4Enabled = selected?.DhcpV4Enabled ?? false,
            HasV4Lease = selected is null || !selected.DhcpV4Enabled || (selected.UsableFamilies.HasFlag(IpFamily.V4) && !selected.HasLinkLocalV4Only),
            LinkLocalOnly = selected?.HasLinkLocalV4Only ?? false,
            IpConfigInvalid = selected is { IsUp: true } && !selected.HasUsableSource,
            DhcpStalled = false,
            ProxyPresent = proxyPresent,
            VpnExpected = policy.VpnRequired,
            VpnActive = vpnActive,
            ProtectionUncertain = policy.VpnRequired || vpnActive,
            AttributionUncertain = vpnActive,
            RouteConflict = false,
            ManualDisconnect = false,
            AirplaneMode = false,
            UserDisabledAdapter = false,
            IntentAmbiguous = intentAmbiguous,
            AdapterError = false,
            Cost = cost,
            CostKnown = costKnown,
            Roaming = nlm.Roaming,
            OnAcPower = onAc,
            NcsiHint = ncsiHint,
            NcsiCaptivePortalHint = false,
            AssociationFingerprint = associationFingerprint,
            ConfigFingerprint = selected?.ConfigFingerprint ?? "no-path",
        };

        var targets = new TransientTargets(selected?.GatewayV4, selected?.GatewayV6, nics.Where(n => n.IsUp).Select(n => n.Token).ToList());
        return new CollectedSnapshot(snapshot, targets, adapters);
    }

    private (NcsiHint Hint, CostClass? Cost, bool Roaming, bool Available) SafeNetworkList()
    {
        try { return _networkListProbe(); }
        catch { return (NcsiHint.Unknown, null, false, false); }
    }

    private bool SafeOnAc()
    {
        try { return _onAcPower(); }
        catch { return true; }
    }

    private static IEnumerable<NetworkInterface> SafeGetInterfaces()
    {
        try { return NetworkInterface.GetAllNetworkInterfaces(); }
        catch { return []; }
    }

    private static string StableOrdinal(NetworkInterface nic)
    {
        // Never persist raw adapter ids; derive a short stable alias from a salted hash of the adapter id.
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("netsentinel-adapter|" + nic.Id));
        return Convert.ToHexString(hash.AsSpan(0, 2)).ToLowerInvariant();
    }

    private static bool IsLinkLocalV4(IPAddress address)
    {
        var b = address.GetAddressBytes();
        return b.Length == 4 && b[0] == 169 && b[1] == 254;
    }

    private static PathKind DetectKind(NetworkInterface nic, WlanInterfaceStateInfo? wlan)
    {
        if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 || wlan is not null) return PathKind.Wlan;
        var desc = (nic.Description ?? "").ToLowerInvariant();
        var name = (nic.Name ?? "").ToLowerInvariant();
        if (desc.Contains("remote ndis") || desc.Contains("rndis") || desc.Contains("tether") || name.Contains("tether") || desc.Contains("usb ethernet") || desc.Contains("usb ncm"))
            return PathKind.UsbTether;
        if (nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.FastEthernetFx or NetworkInterfaceType.FastEthernetT or NetworkInterfaceType.GigabitEthernet)
            return PathKind.Ethernet;
        return PathKind.Other;
    }

    private static string Prefix(PathKind kind) => kind switch
    {
        PathKind.Wlan => "wifi",
        PathKind.Ethernet => "eth",
        PathKind.UsbTether => "usb",
        _ => "net",
    };

    private static bool IsVirtualAdapter(NetworkInterface nic)
    {
        var d = (nic.Description ?? "").ToLowerInvariant();
        var n = (nic.Name ?? "").ToLowerInvariant();
        return d.Contains("hyper-v") || d.Contains("vethernet") || n.StartsWith("vethernet", StringComparison.Ordinal) || d.Contains("virtualbox") ||
               d.Contains("vmware") || d.Contains("wsl") || d.Contains("loopback") || d.Contains("npcap") || d.Contains("bluetooth") ||
               d.Contains("kernel debug") || d.Contains("teredo") || d.Contains("isatap") || d.Contains("zerotier") || d.Contains("docker");
    }

    private static bool LooksLikeVpnTunnel(NetworkInterface nic)
    {
        if (nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) return true;
        var d = (nic.Description ?? "").ToLowerInvariant();
        return d.Contains("tap-windows") || d.Contains("wintun") || d.Contains("wireguard") || d.Contains("openvpn") || d.Contains("nordlynx") || d.Contains("tailscale");
    }

    private static bool ReadProxyPresent()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            if (key is null) return false;
            var enabled = key.GetValue("ProxyEnable");
            var server = key.GetValue("ProxyServer") as string;
            var pac = key.GetValue("AutoConfigURL") as string;
            if (enabled is not null && Convert.ToInt32(enabled) != 0 && !string.IsNullOrWhiteSpace(server)) return true;
            return !string.IsNullOrWhiteSpace(pac);
        }
        catch { return false; }
    }

    private static string Hash(string value)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("netsentinel-fingerprint|" + value));
        return Convert.ToHexString(hash.AsSpan(0, 8)).ToLowerInvariant();
    }
}

/// <summary>Power status via GetSystemPowerStatus. No simulated battery/energy claims.</summary>
public static class SystemPowerObserver
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte AcLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public uint BatteryLifeTime;
        public uint BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemPowerStatus(out SystemPowerStatus status);

    public static bool IsOnAcPower()
    {
        try
        {
            if (!GetSystemPowerStatus(out var status)) return true;
            return status.AcLineStatus != 0; // 1 = AC, 0 = battery, 255 = unknown (treat as AC so cadence is not throttled unexpectedly)
        }
        catch { return true; }
    }
}

/// <summary>
/// Best-effort Network List Manager connectivity/cost hint through late-bound COM. Any failure
/// yields Available=false (unknown), never a fabricated negative or unmetered cost.
/// </summary>
public static class NetworkListObserver
{
    public static (NcsiHint Hint, CostClass? Cost, bool Roaming, bool Available) TryRead()
    {
        try
        {
            var type = Type.GetTypeFromCLSID(new Guid("DCB00C01-570F-4A9B-8D69-199FDBA5723B"));
            if (type is null) return (NcsiHint.Unknown, null, false, false);
            dynamic nlm = Activator.CreateInstance(type)!;
            int connectivity = Convert.ToInt32(nlm.GetConnectivity());
            var hint = (connectivity & 0x40) != 0 ? NcsiHint.Internet : (connectivity & 0x10) != 0 ? NcsiHint.Local : NcsiHint.None;

            CostClass? cost = null;
            var roaming = false;
            try
            {
                var connections = nlm.GetNetworkConnections();
                if (connections is not null)
                {
                    dynamic? first = null;
                    foreach (var c in connections) { first = c; break; }
                    if (first is not null)
                    {
                        int raw = Convert.ToInt32(first.GetConnectionCost().GetCost());
                        cost = raw switch
                        {
                            0 => CostClass.Unmetered,
                            _ when (raw & 0x10) != 0 => CostClass.Metered,
                            _ when (raw & 0x0F) != 0 => CostClass.Metered,
                            _ => CostClass.Unknown,
                        };
                        roaming = (raw & 0x10) != 0;
                    }
                }
            }
            catch { cost = null; }

            return (hint, cost, roaming, true);
        }
        catch
        {
            return (NcsiHint.Unknown, null, false, false);
        }
    }
}
