using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace NetSentinel.Probes.Tests;

/// <summary>Loopback TLS fixture for probe behaviour tests. Synthetic only; never used by production code paths.</summary>
internal sealed class LoopbackTlsServer : IAsyncDisposable
{
    public sealed record Response(int Status, string Body, string? Location = null, int DelayMs = 0);

    private readonly TcpListener _listener;
    private readonly X509Certificate2 _certificate;
    private readonly Func<string, Response> _handler;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentDictionary<int, TcpClient> _clients = new();
    private readonly ConcurrentDictionary<int, Task> _handlers = new();
    private int _clientCounter;
    public readonly ConcurrentQueue<string> RequestPaths = new();
    public int Port { get; }

    public LoopbackTlsServer(Func<string, Response>? handler = null)
    {
        _handler = handler ?? DefaultHandler;
        _certificate = CreateCertificate();
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    private static Response DefaultHandler(string path) => path switch
    {
        "/marker" => new Response(200, "netsentinel-ok"),
        "/wrong" => new Response(200, "unexpected-body"),
        "/redirect" => new Response(302, "", "/marker"),
        "/big" => new Response(200, new string('x', 2048)),
        "/proxy" => new Response(407, "proxy auth required"),
        "/error" => new Response(500, "server error"),
        "/slow" => new Response(200, "netsentinel-ok", DelayMs: 5000),
        _ => new Response(404, "not found"),
    };

    private static X509Certificate2 CreateCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        // Re-import via PFX so Schannel can use the private key for server authentication.
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { break; }
            var id = Interlocked.Increment(ref _clientCounter);
            _clients[id] = client;
            var handler = Task.Run(() => HandleClientAsync(id, client));
            _handlers[id] = handler;
            _ = handler.ContinueWith(t => { _handlers.TryRemove(id, out _); _clients.TryRemove(id, out _); }, TaskScheduler.Default);
        }
    }

    private async Task HandleClientAsync(int id, TcpClient client)
    {
        _ = id;
        await HandleClientCoreAsync(client).ConfigureAwait(false);
    }

    private async Task HandleClientCoreAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                await using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(_certificate, clientCertificateRequired: false, enabledSslProtocols: System.Security.Authentication.SslProtocols.None, checkCertificateRevocation: false).ConfigureAwait(false);

                var buffer = new byte[4096];
                var total = 0;
                while (total < buffer.Length)
                {
                    var read = await ssl.ReadAsync(buffer.AsMemory(total, buffer.Length - total), _cts.Token).ConfigureAwait(false);
                    if (read == 0) break;
                    total += read;
                    if (Encoding.ASCII.GetString(buffer, 0, total).Contains("\r\n\r\n", StringComparison.Ordinal)) break;
                }
                var requestText = Encoding.ASCII.GetString(buffer, 0, total);
                var firstLine = requestText.Split("\r\n", StringSplitOptions.None)[0];
                var parts = firstLine.Split(' ');
                var path = parts.Length >= 2 ? parts[1] : "/";
                RequestPaths.Enqueue(path);
                var response = _handler(path);
                if (response.DelayMs > 0)
                    await Task.Delay(response.DelayMs, _cts.Token).ConfigureAwait(false);

                var bodyBytes = Encoding.UTF8.GetBytes(response.Body);
                var head = new StringBuilder();
                head.Append($"HTTP/1.1 {response.Status} {(response.Status == 200 ? "OK" : "Status")}\r\n");
                head.Append("Content-Type: text/plain; charset=utf-8\r\n");
                head.Append($"Content-Length: {bodyBytes.Length}\r\n");
                if (response.Location is not null) head.Append($"Location: {response.Location}\r\n");
                head.Append("Connection: close\r\n\r\n");
                var headBytes = Encoding.ASCII.GetBytes(head.ToString());
                await ssl.WriteAsync(headBytes, _cts.Token).ConfigureAwait(false);
                if (bodyBytes.Length > 0) await ssl.WriteAsync(bodyBytes, _cts.Token).ConfigureAwait(false);
                await ssl.FlushAsync(_cts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Fixture connections are best effort; tests assert probe outcomes, not server errors.
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _listener.Stop();
        // Abort any open client sockets first so SSL reads/writes unblock, then wait for every handler
        // to finish before disposing the server certificate (avoids native TLS teardown races).
        foreach (var client in _clients.Values)
        {
            try { client.Close(); } catch { }
        }
        try { await _acceptLoop.ConfigureAwait(false); } catch { }
        var pending = _handlers.Values.ToArray();
        if (pending.Length > 0)
        {
            try { await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
            catch { /* fixture teardown is best effort */ }
        }
        _certificate.Dispose();
        _cts.Dispose();
    }
}
