using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using NetSentinel.Core;

namespace NetSentinel.Probes;

/// <summary>
/// Optional ICMP echo via Windows ICMP APIs (AG0): scoped gateway echo and consenting remote
/// targets only. Reports sent, replies, deadline and RTT separately; missing replies are neutral
/// evidence (gateway echo filtering or ICMP blocking) and never neighbors are probed.
/// IPv4 only; IPv6 echo is reported as Unsupported (neutral).
/// </summary>
public sealed class IcmpEchoProbe
{
    private const int RequestSize = 8;
    private const int ReplyBufferSize = 96;
    private const int IcmpRequestTimedOut = 11010;

    [DllImport("icmp.dll", SetLastError = true)]
    private static extern IntPtr IcmpCreateFile();

    [DllImport("icmp.dll", SetLastError = true)]
    private static extern bool IcmpCloseHandle(IntPtr handle);

    [DllImport("icmp.dll", SetLastError = true)]
    private static extern uint IcmpSendEcho(IntPtr icmpHandle, uint destinationAddress, byte[] requestData, short requestSize,
        IntPtr requestOptions, byte[] replyBuffer, int replySize, int timeout);

    public Task<ProbeOutcome> ProbeAsync(string? addressText, int timeoutMs = 1000, CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(addressText, out var address))
            return Task.FromResult(new ProbeOutcome { Outcome = Outcome.BlockedByPolicy, Sent = 0, BytesEstimate = 0, ErrorCode = "InvalidEchoAddress" });
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return Task.FromResult(new ProbeOutcome { Outcome = Outcome.Unsupported, Sent = 0, BytesEstimate = 0, ErrorCode = "IcmpV6Unsupported" });

        return Task.Run(() => SendV4(address, timeoutMs, ct), ct);
    }

    private static ProbeOutcome SendV4(IPAddress address, int timeoutMs, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var handle = IntPtr.Zero;
        try
        {
            handle = IcmpCreateFile();
            if (handle == IntPtr.Zero || handle == new IntPtr(-1))
                return new ProbeOutcome { Outcome = Outcome.Unsupported, Sent = 0, BytesEstimate = 0, ErrorCode = "IcmpUnavailable" };

            var request = new byte[] { 0x4e, 0x53, 0x45, 0x4e, 0x54, 0x49, 0x4e, 0x45 };
            var reply = new byte[ReplyBufferSize];
            var destination = BitConverter.ToUInt32(address.GetAddressBytes(), 0); // network byte order as IPAddr
            var started = System.Diagnostics.Stopwatch.GetTimestamp();
            var count = IcmpSendEcho(handle, destination, request, RequestSize, IntPtr.Zero, reply, reply.Length, Math.Clamp(timeoutMs, 100, 2000));
            if (count == 0)
            {
                var error = Marshal.GetLastWin32Error();
                return new ProbeOutcome
                {
                    Outcome = error == IcmpRequestTimedOut ? Outcome.Timeout : Outcome.Unreachable,
                    Sent = 1,
                    Received = 0,
                    BytesEstimate = 256,
                    ErrorCode = $"IcmpError{error}",
                };
            }

            var status = BitConverter.ToUInt32(reply, 0);
            var rtt = BitConverter.ToUInt32(reply, 8);
            if (status == 0)
            {
                // Prefer measured RTT, fall back to stopwatch.
                var measured = rtt > 0 ? rtt : System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                return new ProbeOutcome
                {
                    Outcome = Outcome.Success,
                    RttMs = measured,
                    Sent = 1,
                    Received = 1,
                    BytesEstimate = 256,
                    UsedFreshConnection = true,
                };
            }
            return new ProbeOutcome { Outcome = Outcome.Timeout, Sent = 1, Received = 0, BytesEstimate = 256, ErrorCode = $"IcmpStatus{status}" };
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return new ProbeOutcome { Outcome = Outcome.Unsupported, Sent = 0, BytesEstimate = 0, ErrorCode = "IcmpUnavailable" };
        }
        finally
        {
            if (handle != IntPtr.Zero && handle != new IntPtr(-1)) IcmpCloseHandle(handle);
        }
    }
}
