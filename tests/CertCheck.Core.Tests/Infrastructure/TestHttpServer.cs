using System.Globalization;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CertCheck.Core.Interop;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>An HTTP request received by a <see cref="TestHttpServer"/>.</summary>
/// <param name="Method">The request method.</param>
/// <param name="Target">The request target as sent: the path and any query.</param>
/// <param name="Host">The Host header value, or null when there was none.</param>
public sealed record TestHttpRequest(string Method, string Target, string? Host);

/// <summary>A response for a <see cref="TestHttpServer"/> route to send.</summary>
/// <param name="Status">The status code.</param>
/// <param name="Reason">The reason phrase.</param>
/// <param name="Headers">
/// The headers, in order; the server adds Content-Length or Transfer-Encoding, and Connection: close.
/// </param>
/// <param name="Body">The body, sent as UTF-8.</param>
/// <param name="Chunked">true to send the body with chunked transfer encoding instead of Content-Length.</param>
public sealed record TestHttpResponse(int Status, string Reason, IReadOnlyList<KeyValuePair<string, string>> Headers, string Body = "", bool Chunked = false)
{
    /// <summary>
    /// Creates a redirect to <paramref name="location"/> with the usual reason phrase for <paramref name="status"/>.
    /// </summary>
    /// <param name="status">The redirect status code, e.g. 301 or 302.</param>
    /// <param name="location">The Location header value.</param>
    /// <returns>The response.</returns>
    public static TestHttpResponse Redirect(int status, string location) =>
        new(status, status switch { 301 => "Moved Permanently", 302 => "Found", 307 => "Temporary Redirect", 308 => "Permanent Redirect", _ => "Redirect" },
            [new("Location", location)]);

    /// <summary>Creates a 200 OK HTML response.</summary>
    /// <param name="body">The body.</param>
    /// <param name="headers">More headers, sent after Content-Type.</param>
    /// <returns>The response.</returns>
    public static TestHttpResponse Ok(string body = "<html>ok</html>", params KeyValuePair<string, string>[] headers) =>
        new(200, "OK", [new("Content-Type", "text/html"), .. headers], body);
}

/// <summary>
/// A minimal HTTP/1.1 server on 127.0.0.1, plain or TLS (OpenSSL, with the given certificate and chain), answering from
/// a route table keyed by path.
/// </summary>
public sealed class TestHttpServer : IDisposable
{
    private readonly TcpListener _listener;
    /// <summary>The OpenSSL server context, or null for plain HTTP.</summary>
    private readonly SslCtxHandle? _context;
    private readonly CancellationTokenSource _stop = new();
    /// <summary>The OpenSSL certificates the context uses, disposed with the server.</summary>
    private readonly List<OsslCertificate> _owned = [];

    /// <summary>
    /// Initializes a new instance of the <see cref="TestHttpServer"/> class, listening on a free port of 127.0.0.1.
    /// </summary>
    /// <param name="leaf">The server certificate, with its key, for HTTPS; null for plain HTTP.</param>
    /// <param name="chain">The certificates to send after <paramref name="leaf"/>, in order.</param>
    public TestHttpServer(TestCert? leaf = null, IEnumerable<TestCert>? chain = null)
    {
        if (leaf is not null)
        {
            _context = LibSsl.SSL_CTX_new(LibSsl.TLS_server_method());
            using var key = leaf.ToOsslKey();
            var certificate = leaf.ToOssl();
            _owned.Add(certificate);
            if (LibSsl.SSL_CTX_use_certificate(_context, certificate.Handle) != 1 || LibSsl.SSL_CTX_use_PrivateKey(_context, key.Handle) != 1)
            {
                throw OpenSslException.FromErrorQueue("Test server certificate setup failed");
            }

            foreach (var chainCert in chain ?? [])
            {
                var ossl = chainCert.ToOssl();
                _owned.Add(ossl);
                LibSsl.SSL_CTX_ctrl(_context, LibSsl.SSL_CTRL_CHAIN_CERT, new CLong(1), ossl.Handle.DangerousGetHandle());
            }
        }

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        ServerThread.Start("TestHttpServer accept", AcceptLoop);
    }

    /// <summary>Gets the port the server listens on.</summary>
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>Gets a value indicating whether the server speaks TLS (HTTPS).</summary>
    public bool IsTls => _context is not null;

    /// <summary>
    /// Returns a URL for this server with <paramref name="host"/> as the host name. Any name but 127.0.0.1 must resolve
    /// to 127.0.0.1, or the client must be told to connect to 127.0.0.1.
    /// </summary>
    /// <param name="host">The host name to put in the URL.</param>
    /// <param name="path">The path, starting with a slash.</param>
    /// <returns>An http or https URL, depending on <see cref="IsTls"/>.</returns>
    public string Url(string host = "127.0.0.1", string path = "/") => $"{(IsTls ? "https" : "http")}://{host}:{Port}{path}";

    /// <summary>
    /// Gets the routes: handlers by exact request target, by path without the query, or <c>*</c> for any other request.
    /// Requests no route matches get 404 Not Found.
    /// </summary>
    public ConcurrentDictionary<string, Func<TestHttpRequest, TestHttpResponse>> Routes { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets the requests received, in order.</summary>
    public ConcurrentQueue<TestHttpRequest> Requests { get; } = new();

    /// <summary>
    /// Gets or sets a value indicating whether the server reads each request but never answers it, to test timeouts.
    /// </summary>
    public bool Hang { get; set; }

    /// <summary>Answers every request for <paramref name="path"/> with <paramref name="response"/>.</summary>
    /// <param name="path">The request target or path.</param>
    /// <param name="response">The response to send.</param>
    /// <returns>This server, so calls can be chained.</returns>
    public TestHttpServer Map(string path, TestHttpResponse response)
    {
        Routes[path] = _ => response;
        return this;
    }

    /// <summary>
    /// Accepts connections until the server stops (<see cref="Dispose"/> stops the listener, which ends the wait),
    /// serving each on its own thread (see <see cref="ServerThread"/>).
    /// </summary>
    private void AcceptLoop()
    {
        while (!_stop.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = _listener.AcceptSocket();
            }
            catch (Exception)
            {
                return;
            }

            ServerThread.Start("TestHttpServer connection", () => Serve(socket));
        }
    }

    /// <summary>
    /// Serves one request on <paramref name="socket"/>, over TLS when the server has a certificate, then closes the
    /// connection.
    /// </summary>
    private void Serve(Socket socket)
    {
        using (socket)
        {
            socket.ReceiveTimeout = 5000;
            socket.SendTimeout = 5000;
            try
            {
                if (_context is null)
                {
                    Handle(b => socket.Receive(b), d => socket.Send(d));
                    socket.Shutdown(SocketShutdown.Both);
                    return;
                }

                using var session = new TlsSession(_context, socket, isServer: true, null, false);
                session.Handshake(_stop.Token);
                Handle(b => session.Read(b, _stop.Token), d => session.Write(d, _stop.Token));
                session.TryShutdown();
            }
            catch (Exception)
            {
                // The client went away or the handshake failed, as some tests intend.
            }
        }
    }

    /// <summary>Reads from the connection into a buffer and returns the byte count (0 at the end).</summary>
    private delegate int Reader(Span<byte> buffer);

    /// <summary>Writes all of the given bytes to the connection.</summary>
    private delegate void Writer(ReadOnlySpan<byte> data);

    /// <summary>Reads the request head, finds its route, and writes the response.</summary>
    private void Handle(Reader read, Writer write)
    {
        var received = new List<byte>();
        var buffer = new byte[4096];
        while (Encoding.Latin1.GetString(received.ToArray()).IndexOf("\r\n\r\n", StringComparison.Ordinal) < 0)
        {
            var n = read(buffer);
            if (n <= 0)
            {
                return;
            }

            received.AddRange(buffer.AsSpan(0, n).ToArray());
        }

        if (Hang)
        {
            _stop.Token.WaitHandle.WaitOne();
            return;
        }

        var lines = Encoding.Latin1.GetString(received.ToArray()).Split("\r\n");
        var requestLine = lines[0].Split(' ');
        var host = lines.Skip(1).FirstOrDefault(l => l.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))?[5..].Trim();
        var request = new TestHttpRequest(requestLine[0], requestLine[1], host);
        Requests.Enqueue(request);

        var path = request.Target.Split('?')[0];
        var response = Routes.TryGetValue(request.Target, out var exact) ? exact(request)
            : Routes.TryGetValue(path, out var handler) ? handler(request)
            : Routes.TryGetValue("*", out var fallback) ? fallback(request)
            : new TestHttpResponse(404, "Not Found", [new("Content-Type", "text/plain")], "not found");

        var text = new StringBuilder();
        text.Append(CultureInfo.InvariantCulture, $"HTTP/1.1 {response.Status} {response.Reason}\r\n");
        foreach (var (name, value) in response.Headers)
        {
            text.Append(CultureInfo.InvariantCulture, $"{name}: {value}\r\n");
        }

        var body = Encoding.UTF8.GetBytes(response.Body);
        text.Append(response.Chunked ? "Transfer-Encoding: chunked\r\n" : $"Content-Length: {body.Length}\r\n");
        text.Append("Connection: close\r\n\r\n");
        var output = new List<byte>(Encoding.Latin1.GetBytes(text.ToString()));
        if (response.Chunked)
        {
            // Two chunks, so the client's chunked decoder has to join them.
            var half = body.Length / 2;
            foreach (var part in new[] { body[..half], body[half..] }.Where(p => p.Length > 0))
            {
                output.AddRange(Encoding.ASCII.GetBytes($"{part.Length:x}\r\n"));
                output.AddRange(part);
                output.AddRange("\r\n"u8.ToArray());
            }

            output.AddRange("0\r\n\r\n"u8.ToArray());
        }
        else
        {
            output.AddRange(body);
        }

        write(output.ToArray());
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _context?.Dispose();
        _owned.ForEach(c => c.Dispose());
        _stop.Dispose();
    }
}
