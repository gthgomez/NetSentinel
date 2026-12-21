using NetSentinel.Core;

namespace NetSentinel.Windows;

/// <summary>
/// Typed executor for A1 (reconnect). Supported only for an explicitly enrolled, qualified
/// Windows-managed saved profile on a WLAN interface; the profile reference is resolved through
/// the ACL-protected alias registry. WlanConnect is asynchronous and its API return is never
/// treated as connectivity success: fresh probe rounds verify the postcondition. No other action
/// kind is executed on this machine (A5/A6 require independently qualified topology control).
/// </summary>
public sealed class WlanReconnectExecutor : IActionExecutor
{
    private readonly WlanObserver _observer;
    private readonly ProfileAliasRegistry _profiles;
    private readonly Func<string, string?> _profileTokenForPath;

    public WlanReconnectExecutor(WlanObserver observer, Func<string, string?> profileTokenForPath)
    {
        _observer = observer;
        _profiles = observer.Profiles;
        _profileTokenForPath = profileTokenForPath;
    }

    public bool Supports(ActionKind kind) => kind == ActionKind.A1_Reconnect;

    public async Task<ActionExecutionResult> ExecuteAsync(ActionIntent intent, CancellationToken ct)
    {
        if (intent.Kind != ActionKind.A1_Reconnect)
            return new ActionExecutionResult(false, "UnsupportedActionKind");
        if (string.IsNullOrEmpty(intent.TargetPathToken))
            return new ActionExecutionResult(false, "NoTargetPath");
        var profileToken = _profileTokenForPath(intent.TargetPathToken);
        if (string.IsNullOrEmpty(profileToken) || !_profiles.TryResolve(profileToken, out var profileName))
            return new ActionExecutionResult(false, "ProfileReferenceNotEnrolled");
        return await ConnectAsync(profileName, ct).ConfigureAwait(false);
    }

    public Task<ActionExecutionResult> ConnectAsync(string profileName, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var read = _observer.Read();
        if (!read.ApiAvailable) return Task.FromResult(new ActionExecutionResult(false, "WlanApiUnavailable:" + read.DetailCode));
        var iface = read.Interfaces.FirstOrDefault();
        if (iface is null) return Task.FromResult(new ActionExecutionResult(false, "NoWlanInterface"));
        if (!iface.RadioOn) return Task.FromResult(new ActionExecutionResult(false, "RadioOff"));

        var open = NativeWlan.WlanOpenHandle(2, IntPtr.Zero, out _, out var client);
        if (open != 0) return Task.FromResult(new ActionExecutionResult(false, $"WlanOpen:{open}"));
        try
        {
            var guid = iface.InterfaceGuid;
            var parameters = new NativeWlan.WlanConnectionParameters
            {
                ConnectionMode = NativeWlan.WlanConnectionModeProfile,
                Profile = profileName,
                Dot11Ssid = IntPtr.Zero,
                DesiredBssidList = IntPtr.Zero,
                BssType = NativeWlan.Dot11BssTypeInfrastructure,
                Flags = 0,
            };
            var result = NativeWlan.WlanConnect(client, ref guid, ref parameters, IntPtr.Zero);
            // API acceptance only; verification requires associated state, fresh configuration and R rounds.
            return Task.FromResult(result == 0
                ? new ActionExecutionResult(true, "WlanConnectAccepted")
                : new ActionExecutionResult(false, $"WlanConnectError:{result}"));
        }
        finally
        {
            NativeWlan.WlanCloseHandle(client, IntPtr.Zero);
        }
    }
}
