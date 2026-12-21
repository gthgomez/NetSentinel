using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using NetSentinel.Core;

namespace NetSentinel.Probes;

/// <summary>
/// Options for the HTTPS marker probe. AllowNonPublicTargets and TestOnlyCertificateValidator are
/// test seams for loopback fixtures and are never set by the production composition root.
/// </summary>
public sealed class HttpsProbeOptions
{
    public bool AllowNonPublicTargets { get; init; }
    public RemoteCertificateValidationCallback? TestOnlyCertificateValidator { get; init; }
    public int MaxBodyBytes { get; init; } = 1024;
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(2);
    public int EstimatedBytes { get; init; } = 8192;
    public string UserAgent { get; init; } = "NetSentinel/1.0 (probe)";
}

/// <summary>
/// Effective-path HTTPS probe: tiny GET with expected status and stable marker, system proxy and
/// normal certificate/host validation, no cookies, credentials, integrated auth or redirect
/// following, response capped at 1 KiB and discarded after comparison. Errors are mapped to
/// outcome enums only. Confirmation probes use a fresh client/handler (new connection and pool).
/// </summary>
public sealed class HttpsProbe : IDisposable
{
    private readonly HttpsProbeOptions _options;
    private SocketsHttpHandler? _sharedHandler;
    private HttpClient? _sharedClient;
    private bool _disposed;

    public HttpsProbe(HttpsProbeOptions? options = null)
    {
        _options = options ?? new HttpsProbeOptions();
    }

    public async Task<ProbeOutcome> ProbeAsync(ApprovedTarget target, IpFamily family, bool freshConnection, CancellationToken ct)
    {
        if (target.Role != TargetRole.WebMarker || string.IsNullOrWhiteSpace(target.Url) || !Uri.TryCreate(target.Url, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            return Blocked("InvalidTarget");

        if (!_options.AllowNonPublicTargets)
        {
            var validation = TargetValidator.ValidateTarget(target);
            if (!validation.IsValid) return Blocked("TargetRejectedByPolicy");

            // Rebinding guard: resolve with the normal system resolver and refuse non-public answers.
            try
            {
                var addresses = await Dns.GetHostAddressesAsync(uri.DnsSafeHost, ct).ConfigureAwait(false);
                if (addresses.Length > 0 && addresses.Any(a => !TargetValidator.IsPublicAddress(a)))
                    return Blocked("NonPublicAddress");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (SocketException) { /* Resolution failure is reported by the probe itself as DnsError. */ }
        }

        var handler = CreateHandler();
        var client = freshConnection ? new HttpClient(handler, disposeHandler: true) : EnsureSharedClient(handler);
        var started = Stopwatch.GetTimestamp();
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri)
            {
                Version = HttpVersion.Version11,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
            };
            request.Headers.ConnectionClose = true;
            request.Headers.TryAddWithoutValidation("User-Agent", _options.UserAgent);
            request.Headers.TryAddWithoutValidation("Accept", "text/plain");

            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var status = (int)response.StatusCode;
            if (status == 407)
                return Fail(Outcome.ProxyAuthRequired, "Http407ProxyAuth");
            if (status is >= 300 and < 400)
                return Fail(Outcome.Redirect, "UnexpectedRedirectNotFollowed");
            if (status != target.ExpectedStatus)
                return Fail(Outcome.UnexpectedStatus, $"Http{status}");

            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            var buffer = new byte[_options.MaxBodyBytes + 1];
            var total = 0;
            while (total < buffer.Length)
            {
                var read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), ct).ConfigureAwait(false);
                if (read == 0) break;
                total += read;
            }
            if (total > _options.MaxBodyBytes)
                return Fail(Outcome.BodyTooLarge, "BodyExceeded1KiB");
            var body = Encoding.UTF8.GetString(buffer, 0, total).Trim();
            if (!string.Equals(body, (target.ExpectedMarker ?? string.Empty).Trim(), StringComparison.Ordinal))
                return Fail(Outcome.WrongMarker, "MarkerMismatch");

            var elapsed = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
            return new ProbeOutcome
            {
                Outcome = Outcome.Success,
                RttMs = elapsed,
                Sent = 1,
                Received = 1,
                BytesEstimate = _options.EstimatedBytes,
                UsedFreshConnection = freshConnection,
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (HttpRequestException ex)
        {
            var (outcome, code) = MapRequestException(ex);
            return Fail(outcome, code);
        }
        catch (IOException ex)
        {
            var (outcome, code) = MapIoException(ex);
            return Fail(outcome, code);
        }
        catch (AuthenticationException)
        {
            return Fail(Outcome.CertificateError, "TlsAuthenticationFailed");
        }
        catch (SocketException ex)
        {
            return Fail(MapSocket(ex.SocketErrorCode), ex.SocketErrorCode.ToString());
        }
        finally
        {
            if (freshConnection)
            {
                client.Dispose();
                handler.Dispose();
            }
        }
    }

    private SocketsHttpHandler CreateHandler()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = _options.ConnectTimeout,
            UseProxy = true,
            PreAuthenticate = false,
            MaxConnectionsPerServer = 1,
            PooledConnectionLifetime = TimeSpan.Zero,
            PooledConnectionIdleTimeout = TimeSpan.Zero,
            Expect100ContinueTimeout = TimeSpan.Zero,
        };
        if (_options.TestOnlyCertificateValidator is not null)
        {
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = _options.TestOnlyCertificateValidator,
            };
        }
        return handler;
    }

    private HttpClient EnsureSharedClient(SocketsHttpHandler candidate)
    {
        if (_sharedClient is not null)
        {
            candidate.Dispose();
            return _sharedClient;
        }
        _sharedHandler = candidate;
        _sharedClient = new HttpClient(candidate, disposeHandler: true);
        return _sharedClient;
    }

    private ProbeOutcome Fail(Outcome outcome, string code) => new()
    {
        Outcome = outcome,
        Sent = 1,
        Received = 0,
        BytesEstimate = _options.EstimatedBytes,
        ErrorCode = code,
    };

    private static ProbeOutcome Blocked(string code) => new()
    {
        Outcome = Outcome.BlockedByPolicy,
        Sent = 0,
        Received = 0,
        BytesEstimate = 0,
        ErrorCode = code,
    };

    internal static (Outcome Outcome, string Code) MapRequestException(HttpRequestException ex)
    {
        if (ex.InnerException is AuthenticationException)
            return (Outcome.CertificateError, "CertificateValidationFailed");
        switch (ex.HttpRequestError)
        {
            case HttpRequestError.NameResolutionError:
                return (Outcome.DnsError, "NameResolutionError");
            case HttpRequestError.SecureConnectionError:
                if (ex.InnerException is AuthenticationException) return (Outcome.CertificateError, "CertificateValidationFailed");
                if (ex.InnerException is IOException io && io.InnerException is SocketException se) return (MapSocket(se.SocketErrorCode), se.SocketErrorCode.ToString());
                return (Outcome.TlsError, "SecureConnectionError");
            case HttpRequestError.ConnectionError:
                if (ex.InnerException is SocketException socket) return (MapSocket(socket.SocketErrorCode), socket.SocketErrorCode.ToString());
                if (ex.InnerException is IOException ioEx && ioEx.InnerException is SocketException socket2) return (MapSocket(socket2.SocketErrorCode), socket2.SocketErrorCode.ToString());
                return (Outcome.Timeout, "ConnectionError");
            case HttpRequestError.UserAuthenticationError:
            case HttpRequestError.ProxyTunnelError:
                return (Outcome.ProxyAuthRequired, "ProxyAuthenticationRequired");
            case HttpRequestError.ResponseEnded:
            case HttpRequestError.InvalidResponse:
            case HttpRequestError.HttpProtocolError:
                return (Outcome.Reset, "HttpProtocolError");
            default:
                return (Outcome.Timeout, ex.HttpRequestError.ToString());
        }
    }

    internal static (Outcome Outcome, string Code) MapIoException(IOException ex)
    {
        if (ex.InnerException is SocketException se) return (MapSocket(se.SocketErrorCode), se.SocketErrorCode.ToString());
        if (ex.InnerException is AuthenticationException) return (Outcome.CertificateError, "CertificateValidationFailed");
        return (Outcome.Reset, "IoError");
    }

    internal static Outcome MapSocket(SocketError error) => error switch
    {
        SocketError.TimedOut => Outcome.Timeout,
        SocketError.ConnectionRefused => Outcome.Refused,
        SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.Shutdown => Outcome.Reset,
        SocketError.HostUnreachable or SocketError.NetworkUnreachable or SocketError.NetworkDown or SocketError.HostDown => Outcome.Unreachable,
        SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain => Outcome.DnsError,
        _ => Outcome.Timeout,
    };

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _sharedClient?.Dispose();
        _sharedHandler?.Dispose();
    }
}
