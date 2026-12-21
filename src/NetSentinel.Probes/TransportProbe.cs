using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using NetSentinel.Core;

namespace NetSentinel.Probes;

public sealed record PathBindingInfo(bool Success, IPAddress? SourceAddress, uint InterfaceIndex, string? ErrorCode);

/// <summary>
/// Read-only route lookup via GetBestRoute2 (I3). Used to select a source address and interface
/// for path-bound transport probes and to re-check the route after completion. The two-uplink lab
/// proof (T12/T18) still requires external egress receipts; without them results remain unverified.
/// </summary>
public static class PathBinding
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestRoute2(
        IntPtr interfaceLuid,
        uint interfaceIndex,
        IntPtr sourceAddress,
        IntPtr destinationAddress,
        uint addressSortOptions,
        IntPtr bestRoute,
        IntPtr bestSourceAddress);

    private const int SockaddrInetSize = 28;
    private const int RouteRowSize = 160;

    public static PathBindingInfo Resolve(IPAddress destination)
    {
        var destPtr = IntPtr.Zero;
        var routePtr = IntPtr.Zero;
        var sourcePtr = IntPtr.Zero;
        try
        {
            destPtr = Marshal.AllocHGlobal(SockaddrInetSize);
            routePtr = Marshal.AllocHGlobal(RouteRowSize);
            sourcePtr = Marshal.AllocHGlobal(SockaddrInetSize);
            Zero(destPtr, SockaddrInetSize);
            Zero(routePtr, RouteRowSize);
            Zero(sourcePtr, SockaddrInetSize);
            FillSockaddr(destPtr, destination, 0);

            var result = GetBestRoute2(IntPtr.Zero, 0, IntPtr.Zero, destPtr, 0, routePtr, sourcePtr);
            if (result != 0)
                return new PathBindingInfo(false, null, 0, $"GetBestRoute2:{result}");

            var family = (AddressFamily)(ushort)Marshal.ReadInt16(sourcePtr, 0);
            IPAddress? source = family switch
            {
                AddressFamily.InterNetwork => new IPAddress(ReadBytes(sourcePtr, 4, 4)),
                AddressFamily.InterNetworkV6 => new IPAddress(ReadBytes(sourcePtr, 8, 16)),
                _ => null,
            };
            if (source is null || source.Equals(IPAddress.Any) || source.Equals(IPAddress.IPv6Any))
                return new PathBindingInfo(false, null, 0, "NoSourceAddress");
            var interfaceIndex = unchecked((uint)Marshal.ReadInt32(routePtr, 8));
            if (interfaceIndex == 0)
                return new PathBindingInfo(false, null, 0, "NoInterfaceIndex");
            return new PathBindingInfo(true, source, interfaceIndex, null);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ArgumentException)
        {
            return new PathBindingInfo(false, null, 0, "PathBindingUnavailable");
        }
        finally
        {
            if (destPtr != IntPtr.Zero) Marshal.FreeHGlobal(destPtr);
            if (routePtr != IntPtr.Zero) Marshal.FreeHGlobal(routePtr);
            if (sourcePtr != IntPtr.Zero) Marshal.FreeHGlobal(sourcePtr);
        }
    }

    private static void FillSockaddr(IntPtr ptr, IPAddress address, int port)
    {
        Marshal.WriteInt16(ptr, 0, (short)(address.AddressFamily == AddressFamily.InterNetworkV6 ? 23 : 2));
        Marshal.WriteInt16(ptr, 2, unchecked((short)IPAddress.HostToNetworkOrder((short)port)));
        var bytes = address.GetAddressBytes();
        Marshal.Copy(bytes, 0, ptr + (address.AddressFamily == AddressFamily.InterNetworkV6 ? 8 : 4), bytes.Length);
    }

    private static byte[] ReadBytes(IntPtr ptr, int offset, int length)
    {
        var bytes = new byte[length];
        Marshal.Copy(ptr + offset, bytes, 0, length);
        return bytes;
    }

    private static void Zero(IntPtr ptr, int length)
    {
        var zeros = new byte[length];
        Marshal.Copy(zeros, 0, ptr, length);
    }
}

public sealed class TransportProbeOptions
{
    /// <summary>Test seam only; production uses 443.</summary>
    public int Port { get; init; } = 443;
    /// <summary>Test seam only; production false.</summary>
    public bool AllowNonPublicTargets { get; init; }
    /// <summary>Test seam only; production null (strict normal certificate validation).</summary>
    public RemoteCertificateValidationCallback? TestOnlyCertificateValidator { get; init; }
    public bool UsePathBinding { get; init; }
    public int EstimatedBytes { get; init; } = 2048;
}

/// <summary>
/// Known-address transport check: TCP 443 plus TLS with the intended hostname/SNI and normal
/// certificate validation, independent of DNS. Optionally binds source address and interface via
/// GetBestRoute2/IP_UNICAST_IF and verifies the local endpoint and post-route; unverified binding is
/// reported as PathBoundUnverified and never counts as path-specific proof.
/// </summary>
public sealed class TransportProbe
{
    private readonly TransportProbeOptions _options;

    public TransportProbe(TransportProbeOptions? options = null)
    {
        _options = options ?? new TransportProbeOptions();
    }

    public async Task<ProbeOutcome> ProbeAsync(ApprovedTarget target, IpFamily family, CancellationToken ct)
    {
        if (target.Role != TargetRole.TransportKnownAddress || string.IsNullOrWhiteSpace(target.Host) ||
            string.IsNullOrWhiteSpace(target.KnownAddress) || !IPAddress.TryParse(target.KnownAddress, out var destination))
            return Blocked("InvalidTarget");

        if (!_options.AllowNonPublicTargets)
        {
            var validation = TargetValidator.ValidateTarget(target);
            if (!validation.IsValid) return Blocked("TargetRejectedByPolicy");
        }
        if (destination.AddressFamily == AddressFamily.InterNetwork && family != IpFamily.V4) return Blocked("FamilyMismatch");
        if (destination.AddressFamily == AddressFamily.InterNetworkV6 && family != IpFamily.V6) return Blocked("FamilyMismatch");

        var started = Stopwatch.GetTimestamp();
        var bindingRequested = _options.UsePathBinding;
        var bindingVerified = false;
        PathBindingInfo? binding = null;

        try
        {
            using var socket = new Socket(destination.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            if (bindingRequested)
            {
                binding = PathBinding.Resolve(destination);
                if (binding.Success && binding.SourceAddress is not null)
                {
                    try
                    {
                        socket.Bind(new IPEndPoint(binding.SourceAddress, 0));
                        if (destination.AddressFamily == AddressFamily.InterNetwork)
                            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(unchecked((int)binding.InterfaceIndex)));
                        else
                            socket.SetSocketOption(SocketOptionLevel.IPv6, (SocketOptionName)31, unchecked((int)binding.InterfaceIndex));
                    }
                    catch (SocketException)
                    {
                        bindingVerified = false;
                    }
                }
            }

            await socket.ConnectAsync(new IPEndPoint(destination, _options.Port), ct).ConfigureAwait(false);

            if (bindingRequested && binding is { Success: true, SourceAddress: not null })
            {
                var local = socket.LocalEndPoint as IPEndPoint;
                var post = PathBinding.Resolve(destination);
                bindingVerified = local is not null && local.Address.Equals(binding.SourceAddress) &&
                                  post.Success && post.InterfaceIndex == binding.InterfaceIndex;
            }

            using var network = new NetworkStream(socket, ownsSocket: false);
            var sslOptions = new SslClientAuthenticationOptions
            {
                TargetHost = target.Host,
                EnabledSslProtocols = SslProtocols.None,
                CertificateRevocationCheckMode = System.Security.Cryptography.X509Certificates.X509RevocationMode.NoCheck,
            };
            if (_options.TestOnlyCertificateValidator is not null)
                sslOptions.RemoteCertificateValidationCallback = _options.TestOnlyCertificateValidator;
            using var ssl = new SslStream(network, leaveInnerStreamOpen: true);
            await ssl.AuthenticateAsClientAsync(sslOptions, ct).ConfigureAwait(false);

            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            return new ProbeOutcome
            {
                Outcome = Outcome.Success,
                RttMs = elapsed,
                Sent = 1,
                Received = 1,
                BytesEstimate = _options.EstimatedBytes,
                UsedFreshConnection = true,
                Vantage = bindingRequested ? (bindingVerified ? Vantage.PathBoundVerified : Vantage.PathBoundUnverified) : Vantage.Effective,
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (AuthenticationException)
        {
            return Fail(Outcome.CertificateError, "CertificateValidationFailed", bindingRequested, bindingVerified);
        }
        catch (SocketException ex)
        {
            return Fail(HttpsProbe.MapSocket(ex.SocketErrorCode), ex.SocketErrorCode.ToString(), bindingRequested, bindingVerified);
        }
        catch (IOException ex)
        {
            var mapped = HttpsProbe.MapIoException(ex);
            return Fail(mapped.Outcome, mapped.Code, bindingRequested, bindingVerified);
        }
    }

    private ProbeOutcome Fail(Outcome outcome, string code, bool bindingRequested, bool bindingVerified) => new()
    {
        Outcome = outcome,
        Sent = 1,
        Received = 0,
        BytesEstimate = _options.EstimatedBytes,
        ErrorCode = code,
        Vantage = bindingRequested ? (bindingVerified ? Vantage.PathBoundVerified : Vantage.PathBoundUnverified) : Vantage.Effective,
    };

    private static ProbeOutcome Blocked(string code) => new()
    {
        Outcome = Outcome.BlockedByPolicy,
        Sent = 0,
        Received = 0,
        BytesEstimate = 0,
        ErrorCode = code,
    };
}
