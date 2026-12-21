using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NetSentinel.Windows;

/// <summary>
/// ACL-protected local mapping between opaque profile tokens and Windows-managed saved profile
/// names. Raw names never appear in snapshots, journals or reports. The file lives under the user
/// profile (LocalAppData) which inherits user-only OS ACLs; it is never exported.
/// </summary>
public sealed class ProfileAliasRegistry
{
    private readonly string _path;
    private readonly object _gate = new();
    private string _salt = "";
    private readonly Dictionary<string, string> _tokenToProfile = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _profileToToken = new(StringComparer.Ordinal);

    private sealed record StoredForm(string Salt, Dictionary<string, string> TokenToProfile);

    public ProfileAliasRegistry(string? path = null)
    {
        _path = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetSentinel", "profile-aliases.json");
        Load();
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                var stored = JsonSerializer.Deserialize<StoredForm>(File.ReadAllText(_path));
                if (stored is not null && !string.IsNullOrEmpty(stored.Salt))
                {
                    _salt = stored.Salt;
                    foreach (var (token, profile) in stored.TokenToProfile)
                    {
                        _tokenToProfile[token] = profile;
                        _profileToToken[profile] = token;
                    }
                    return;
                }
            }
        }
        catch { /* corrupt mapping is rebuilt; tokens may change and require re-enrollment */ }
        _salt = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var stored = new StoredForm(_salt, new Dictionary<string, string>(_tokenToProfile, StringComparer.Ordinal));
            File.WriteAllText(_path, JsonSerializer.Serialize(stored));
        }
        catch { /* mapping persistence is best effort; session mapping remains usable */ }
    }

    public string GetToken(string profileName)
    {
        lock (_gate)
        {
            if (_profileToToken.TryGetValue(profileName, out var existing)) return existing;
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(_salt + "|" + profileName));
            var token = "profile-ref-" + Convert.ToHexString(hash.AsSpan(0, 5)).ToLowerInvariant();
            while (_tokenToProfile.ContainsKey(token)) token += "x";
            _tokenToProfile[token] = profileName;
            _profileToToken[profileName] = token;
            Save();
            return token;
        }
    }

    public bool TryResolve(string token, out string profileName)
    {
        lock (_gate) return _tokenToProfile.TryGetValue(token, out profileName!);
    }

    public IReadOnlyList<(string Token, string Profile)> Snapshot()
    {
        lock (_gate) return _tokenToProfile.Select(kv => (kv.Key, kv.Value)).ToList();
    }

    public void Forget(string token)
    {
        lock (_gate)
        {
            if (!_tokenToProfile.Remove(token, out var profile)) return;
            _profileToToken.Remove(profile);
            Save();
        }
    }
}

public sealed record WlanInterfaceStateInfo
{
    public required Guid InterfaceGuid { get; init; }
    public int InterfaceOrdinal { get; init; }
    public bool Connected { get; init; }
    public bool Associating { get; init; }
    public bool RadioOn { get; init; } = true;
    public int? SignalQuality { get; init; }
    public string? ProfileToken { get; init; }
    public int? BandMhz { get; init; }
    public int? FrequencyMhz { get; init; }
    public int? SecondaryStaCount { get; init; }
    public long? RxRateKbps { get; init; }
    public long? TxRateKbps { get; init; }
}

public sealed record WlanReadResult(bool ApiAvailable, bool AccessDenied, IReadOnlyList<WlanInterfaceStateInfo> Interfaces, string DetailCode)
{
    public static WlanReadResult Unavailable(string code, bool accessDenied = false) => new(false, accessDenied, [], code);
}

/// <summary>
/// Read-only WLAN observer built on WlanOpenHandle/WlanEnumInterfaces/WlanQueryInterface. When
/// location consent is denied the API returns access denied: the observer degrades to basic
/// observation (ApiAvailable false, AccessDenied true) and never attempts to force location.
/// </summary>
public sealed class WlanObserver
{
    private readonly ProfileAliasRegistry _profiles;

    public WlanObserver(ProfileAliasRegistry? profiles = null)
    {
        _profiles = profiles ?? new ProfileAliasRegistry();
    }

    public ProfileAliasRegistry Profiles => _profiles;

    public WlanReadResult Read()
    {
        var open = NativeWlan.WlanOpenHandle(2, IntPtr.Zero, out _, out var client);
        if (open != 0)
            return WlanReadResult.Unavailable(open == 5 ? "AccessDenied" : $"WlanOpen:{open}", open == 5);

        try
        {
            var enumResult = NativeWlan.WlanEnumInterfaces(client, IntPtr.Zero, out var listPtr);
            if (enumResult != 0)
            {
                // Windows 11 location consent denial surfaces here as ERROR_ACCESS_DENIED (5).
                return WlanReadResult.Unavailable(enumResult == 5 ? "AccessDenied" : $"WlanEnum:{enumResult}", enumResult == 5);
            }
            try
            {
                var count = Marshal.ReadInt32(listPtr, 0);
                var interfaces = new List<WlanInterfaceStateInfo>();
                const int entrySize = 16 + NativeWlan.WlanMaxNameLength * 2 + 4; // GUID + WCHAR[256] + enum = 532
                for (var i = 0; i < count; i++)
                {
                    var entry = listPtr + 8 + i * entrySize;
                    var guidBytes = new byte[16];
                    Marshal.Copy(entry, guidBytes, 0, 16);
                    var guid = new Guid(guidBytes);
                    var state = Marshal.ReadInt32(entry, 16 + NativeWlan.WlanMaxNameLength * 2);
                    interfaces.Add(ReadInterface(client, guid, i, state));
                }
                return new WlanReadResult(true, false, interfaces, "Ok");
            }
            finally
            {
                NativeWlan.WlanFreeMemory(listPtr);
            }
        }
        finally
        {
            NativeWlan.WlanCloseHandle(client, IntPtr.Zero);
        }
    }

    private WlanInterfaceStateInfo ReadInterface(IntPtr client, Guid guid, int ordinal, int interfaceState)
    {
        var connected = interfaceState == NativeWlan.WlanInterfaceStateConnected;
        var associating = interfaceState is 5 or 6 or 7;
        var info = new WlanInterfaceStateInfo
        {
            InterfaceGuid = guid,
            InterfaceOrdinal = ordinal,
            Connected = connected,
            Associating = associating,
        };

        // Current connection attributes: parse documented offsets instead of a 600-byte struct.
        if (NativeWlan.Query(client, guid, NativeWlan.OpcodeCurrentConnection, out var connPtr, out var connSize) == 0 && connPtr != IntPtr.Zero)
        {
            try
            {
                if (connSize >= 588)
                {
                    var isState = Marshal.ReadInt32(connPtr, 0);
                    var profileName = Marshal.PtrToStringUni(connPtr + 8, NativeWlan.WlanMaxNameLength);
                    profileName = profileName?.Split('\0')[0];
                    var signal = Marshal.ReadInt32(connPtr, 576);
                    var rx = unchecked((uint)Marshal.ReadInt32(connPtr, 580));
                    var tx = unchecked((uint)Marshal.ReadInt32(connPtr, 584));
                    var isConnected = isState == NativeWlan.WlanInterfaceStateConnected;
                    info = info with
                    {
                        Connected = isConnected,
                        Associating = isState is 5 or 6 or 7,
                        SignalQuality = signal is >= 0 and <= 100 ? signal : null,
                        ProfileToken = isConnected && !string.IsNullOrEmpty(profileName) ? _profiles.GetToken(profileName) : null,
                        RxRateKbps = isConnected ? rx : null,
                        TxRateKbps = isConnected ? tx : null,
                    };
                }
            }
            finally { NativeWlan.WlanFreeMemory(connPtr); }
        }

        // Radio state: first PHY software radio state.
        if (NativeWlan.Query(client, guid, NativeWlan.OpcodeRadioState, out var radioPtr, out var radioSize) == 0 && radioPtr != IntPtr.Zero)
        {
            try
            {
                if (radioSize >= 12)
                {
                    var phys = Marshal.ReadInt32(radioPtr, 0);
                    var swState = Marshal.ReadInt32(radioPtr, 8);
                    info = info with { RadioOn = phys == 0 || swState != NativeWlan.Dot11RadioStateOff };
                }
            }
            finally { NativeWlan.WlanFreeMemory(radioPtr); }
        }

        // Optional real-time connection quality (band/frequency and rates).
        if (info is { Connected: true } && NativeWlan.Query(client, guid, NativeWlan.OpcodeRealtimeConnectionQuality, out var qualityPtr, out var qualitySize) == 0 && qualityPtr != IntPtr.Zero)
        {
            try
            {
                if (qualitySize >= 40)
                {
                    var numLinks = Marshal.ReadInt32(qualityPtr, 20);
                    if (numLinks >= 1)
                    {
                        var frequency = unchecked((uint)Marshal.ReadInt32(qualityPtr, 28));
                        if (frequency is > 0 and < 100_000)
                        {
                            var band = frequency < 3000 ? 2400 : frequency < 5900 ? 5000 : 6000;
                            info = info with { FrequencyMhz = (int)frequency, BandMhz = band };
                        }
                    }
                }
            }
            finally { NativeWlan.WlanFreeMemory(qualityPtr); }
        }

        // Dual-STA exposure (D0/D2): count only; the audited adapter exposes zero secondary stations.
        if (NativeWlan.Query(client, guid, NativeWlan.OpcodeSecondaryStaInterfaces, out var staPtr, out var staSize) == 0 && staPtr != IntPtr.Zero)
        {
            try
            {
                if (staSize >= 8)
                    info = info with { SecondaryStaCount = Marshal.ReadInt32(staPtr, 0) };
            }
            finally { NativeWlan.WlanFreeMemory(staPtr); }
        }

        return info;
    }

    public bool TryGetInterface(Guid guid, out WlanInterfaceStateInfo? state)
    {
        var read = Read();
        state = read.Interfaces.FirstOrDefault(i => i.InterfaceGuid == guid);
        return state is not null;
    }
}
