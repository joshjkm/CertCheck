using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Dns;
using CertCheck.Core.Interop;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Http;

/// <summary>Input for <see cref="HttpProbe"/>: the URL to request and how to connect.</summary>
public sealed record HttpProbeRequest
{
    /// <summary>
    /// Gets an absolute http:// or https:// URL. The request is sent for its path and query, with its host in the Host
    /// header.
    /// </summary>
    public required Uri Url { get; init; }

    /// <summary>Gets the addresses to connect to instead of resolving the URL's host (bypasses DNS).</summary>
    public IReadOnlyList<IPAddress>? Addresses { get; init; }

    /// <summary>Gets the time limit for connecting and for each send and receive (default 10 seconds).</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets the upper bound for the whole request, from connecting to the end of the response, on top of the per-step
    /// <see cref="Timeout"/>: without it, a server that keeps sending a few bytes could hold the request open forever.
    /// Default 60 seconds; it does not cover resolving the host.
    /// </summary>
    public TimeSpan OverallTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Gets how much of the body to read, in bytes (0 reads the headers only).</summary>
    public int MaxBodyBytes { get; init; }

    /// <summary>Gets the time at which the certificate is evaluated (defaults to now).</summary>
    public DateTimeOffset? Now { get; init; }
}

/// <summary>The TLS side of an HTTPS request.</summary>
/// <param name="Protocol">The negotiated protocol, e.g. TLSv1.3.</param>
/// <param name="Cipher">The negotiated cipher suite.</param>
/// <param name="ServedCertificates">The certificates exactly as sent by the server.</param>
/// <param name="Analysis">
/// The OpenSSL chain analysis of the served certificates against the URL's host name, or null when the server sent
/// none.
/// </param>
public sealed record HttpTlsInfo(string? Protocol, string? Cipher, IReadOnlyList<CertificateInfo> ServedCertificates, ChainAnalysis? Analysis)
{
    /// <summary>
    /// Gets a value indicating whether the certificate has no errors for the host (valid, name matches, chain complete,
    /// root trusted here or in Mozilla's list).
    /// </summary>
    public bool CertificateValid => Analysis is not null && Analysis.ErrorCount == 0;
}

/// <summary>The response to one HTTP request, as received.</summary>
public sealed record HttpProbeResult
{
    /// <summary>Gets the URL that was requested.</summary>
    public required Uri Url { get; init; }

    /// <summary>Gets the address connected to.</summary>
    public required IPAddress RemoteAddress { get; init; }

    /// <summary>Gets the port connected to.</summary>
    public required int Port { get; init; }

    /// <summary>Gets the HTTP status code.</summary>
    public required int StatusCode { get; init; }
    /// <summary>Gets the reason phrase from the status line (empty when the server sent none).</summary>
    public required string ReasonPhrase { get; init; }

    /// <summary>Gets the HTTP version from the status line, e.g. "HTTP/1.1".</summary>
    public required string HttpVersion { get; init; }

    /// <summary>Gets the response headers in the order received.</summary>
    public required IReadOnlyList<KeyValuePair<string, string>> Headers { get; init; }

    /// <summary>
    /// Gets the start of the body, at most <see cref="HttpProbeRequest.MaxBodyBytes"/> bytes (null when the body was
    /// not read).
    /// </summary>
    public byte[]? Body { get; init; }

    /// <summary>Gets the time from the start of the connection to the end of the response that was read.</summary>
    public TimeSpan Elapsed { get; init; }

    /// <summary>Gets the TLS details of an HTTPS request (null for HTTP).</summary>
    public HttpTlsInfo? Tls { get; init; }

    /// <summary>Returns the value of the first header with this name (case-insensitive).</summary>
    /// <param name="name">The header name.</param>
    /// <returns>The header value, or null when there is no such header.</returns>
    public string? Header(string name) => Headers.FirstOrDefault(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).Value;

    /// <summary>Gets a value indicating whether the status is a redirect (301, 302, 303, 307 or 308).</summary>
    public bool IsRedirect => StatusCode is 301 or 302 or 303 or 307 or 308;
}

/// <summary>
/// Thrown when a request could not be completed. <see cref="Tls"/> is set when the TLS handshake succeeded first.
/// </summary>
/// <param name="message">What went wrong.</param>
/// <param name="tls">The TLS details, when the handshake succeeded before the failure.</param>
/// <param name="remoteAddress">The address connected to, when a connection was made.</param>
/// <param name="inner">The underlying error, if any.</param>
public sealed class HttpProbeException(string message, HttpTlsInfo? tls = null, IPAddress? remoteAddress = null, Exception? inner = null)
    : Exception(message, inner)
{
    /// <summary>Gets the TLS details, when the handshake succeeded before the failure.</summary>
    public HttpTlsInfo? Tls { get; } = tls;

    /// <summary>Gets the address connected to, when a connection was made.</summary>
    public IPAddress? RemoteAddress { get; } = remoteAddress;
}

/// <summary>
/// Sends one HTTP/1.1 request and reads the raw response, without following redirects or rewriting headers. HTTPS goes
/// through OpenSSL (like the website scan), so the certificates the server sends are analyzed exactly. Host names are
/// resolved with CertCheck's own DNS client, never the operating system's resolver.
/// </summary>
/// <param name="resolver">The resolver for the URL's host name.</param>
/// <param name="trustStore">The roots used to anchor the server's certificate chain.</param>
public sealed class HttpProbe(IDnsResolver resolver, ITrustStore trustStore)
{
    /// <summary>The largest response head (status line and headers) accepted, in bytes.</summary>
    private const int MaxHeaderBytes = 64 * 1024;

    /// <summary>The most interim (1xx) responses skipped before the final one.</summary>
    private const int MaxInterimResponses = 20;

    /// <summary>UTF-8 that throws on invalid bytes instead of replacing them.</summary>
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Gets the User-Agent header sent with every request, e.g. <c>CertCheck/1.0.43</c>.</summary>
    public static string UserAgent => ProductInfo.UserAgent;

    /// <summary>
    /// Sends a GET request for the request's URL and reads the response; redirects are not followed. The connection is
    /// closed afterwards (<c>Connection: close</c>).
    /// </summary>
    /// <param name="request">The URL and connection settings.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response, with the TLS details for HTTPS.</returns>
    /// <exception cref="HttpProbeException">
    /// The URL is not http or https, or the host could not be resolved, connected to or did not complete the exchange.
    /// </exception>
    public async Task<HttpProbeResult> SendAsync(HttpProbeRequest request, CancellationToken cancellationToken = default)
    {
        var url = request.Url;
        if (!url.IsAbsoluteUri || url.Scheme is not ("http" or "https"))
        {
            throw new HttpProbeException($"'{url}' is not an http:// or https:// URL.");
        }

        var https = url.Scheme == "https";
        if (https)
        {
            OpenSsl.EnsureAvailable();
        }

        var host = HostOf(url);
        var addresses = request.Addresses is { Count: > 0 } given ? given.ToArray() : await ResolveAsync(host, cancellationToken).ConfigureAwait(false);
        return await Task.Run(() => Send(request, host, addresses, https, cancellationToken), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Returns the host of a URL as used for DNS, SNI and certificate checks (punycode, no brackets, no trailing dot).
    /// </summary>
    /// <param name="url">The URL.</param>
    /// <returns>The host name or IP address.</returns>
    public static string HostOf(Uri url) => url.HostNameType == UriHostNameType.IPv6 ? url.DnsSafeHost.Trim('[', ']') : url.IdnHost.TrimEnd('.');

    /// <summary>Resolves the host, turning a resolution failure into an <see cref="HttpProbeException"/>.</summary>
    private async Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        try
        {
            // IPv4 first (more commonly reachable), then IPv6, like the website scan.
            return (await resolver.ResolveHostAsync(host, cancellationToken).ConfigureAwait(false)).ToArray();
        }
        catch (HostResolutionException ex)
        {
            throw new HttpProbeException(ex.Message + ".");
        }
    }

    /// <summary>
    /// Connects, completes the TLS handshake for HTTPS, then sends the request and reads the response (blocking).
    /// Cancellation and the overall deadline close the socket to unblock a pending read.
    /// </summary>
    private HttpProbeResult Send(HttpProbeRequest request, string host, IPAddress[] addresses, bool https, CancellationToken callerToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(callerToken);
        deadline.CancelAfter(request.OverallTimeout);
        var cancellationToken = deadline.Token;

        // What to throw once cancellationToken is cancelled: the caller's cancellation, else the deadline as a failure.
        Exception Stopped(HttpTlsInfo? tls, IPAddress? address) => callerToken.IsCancellationRequested
            ? new OperationCanceledException(callerToken)
            : new HttpProbeException($"{host} did not complete the response within {request.OverallTimeout.TotalSeconds:0.###} seconds.", tls, address);

        var url = request.Url;
        var port = url.Port;
        var stopwatch = Stopwatch.StartNew();
        Socket socket;
        IPAddress connectedTo;
        try
        {
            socket = TlsScanner.Connect(addresses, port, request.Timeout, cancellationToken, out connectedTo);
        }
        catch (TlsScanException ex)
        {
            throw new HttpProbeException(ex.Message, inner: ex);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw Stopped(null, null);
        }

        using (socket)
        using (cancellationToken.Register(socket.Dispose))
        {
            HttpTlsInfo? tls = null;
            try
            {
                if (!https)
                {
                    return Exchange(new PlainTransport(socket), request, connectedTo, port, null, stopwatch, cancellationToken);
                }

                using var context = TlsScanner.CreateClientContext(null);
                var serverName = DnsServerAddress.TryParseAddress(host, out _) ? null : host;
                using var session = new TlsSession(context, socket, isServer: false, serverName, requestOcsp: false);
                try
                {
                    session.Handshake(cancellationToken);
                }
                catch (TlsHandshakeException ex) when (!cancellationToken.IsCancellationRequested)
                {
                    LibCrypto.ERR_clear_error();
                    throw new HttpProbeException($"TLS handshake with {host} failed: {TlsScanner.DescribeHandshakeError(ex)}", null, connectedTo, ex);
                }

                tls = InspectTls(session, host, request.Now, cancellationToken);
                var result = Exchange(new TlsTransport(session), request, connectedTo, port, tls, stopwatch, cancellationToken);
                session.TryShutdown();
                return result;
            }
            catch (Exception ex) when (ex is TlsHandshakeException or SocketException or ObjectDisposedException or OperationCanceledException &&
                                       cancellationToken.IsCancellationRequested)
            {
                throw Stopped(tls, connectedTo);
            }
            catch (TlsHandshakeException ex)
            {
                throw new HttpProbeException(ex.Message, tls, connectedTo, ex);
            }
            catch (SocketException ex)
            {
                var message = ex.SocketErrorCode == SocketError.TimedOut ? $"Timed out waiting for {host} to respond." : $"The connection to {host} failed: {ex.Message}";
                throw new HttpProbeException(message, tls, connectedTo, ex);
            }
            catch (HttpProbeException ex) when (ex.RemoteAddress is null)
            {
                throw new HttpProbeException(ex.Message, tls, connectedTo, ex.InnerException);
            }
        }
    }

    /// <summary>
    /// Reads the negotiated protocol and cipher, and analyzes the certificates the server sent against the host name.
    /// </summary>
    private HttpTlsInfo InspectTls(TlsSession session, string host, DateTimeOffset? now, CancellationToken cancellationToken)
    {
        var certificates = session.PeerCertificates();
        try
        {
            ChainAnalysis? analysis = null;
            if (certificates.Count > 0)
            {
                analysis = new ChainAnalyzer(trustStore).Analyze(certificates, null, new ChainAnalysisOptions
                {
                    SourceKind = ChainSourceKind.ServerSent,
                    HostNames = [host],
                    Now = now,
                }, cancellationToken);
            }

            return new HttpTlsInfo(session.Protocol, session.Cipher, certificates.Select(c => c.Info).ToList(), analysis);
        }
        finally
        {
            certificates.ForEach(c => c.Dispose());
            LibCrypto.ERR_clear_error();
        }
    }

    /// <summary>Sends the GET request and reads the final response, skipping interim 1xx responses.</summary>
    private static HttpProbeResult Exchange(ITransport transport, HttpProbeRequest request, IPAddress connectedTo, int port, HttpTlsInfo? tls,
        Stopwatch stopwatch, CancellationToken cancellationToken)
    {
        var url = request.Url;
        var hostHeader = url.HostNameType == UriHostNameType.IPv6 ? $"[{HostOf(url)}]" : HostOf(url);
        if (!url.IsDefaultPort)
        {
            hostHeader += ":" + port.ToString(CultureInfo.InvariantCulture);
        }

        var target = string.IsNullOrEmpty(url.PathAndQuery) ? "/" : url.PathAndQuery;
        var message = $"GET {target} HTTP/1.1\r\nHost: {hostHeader}\r\nUser-Agent: {UserAgent}\r\nAccept: */*\r\n" +
                      "Accept-Encoding: identity\r\nConnection: close\r\n\r\n";
        transport.Write(Encoding.ASCII.GetBytes(message), cancellationToken);

        var reader = new ResponseReader(transport, cancellationToken);
        var interim = 0;
        while (true)
        {
            var head = reader.ReadHead();
            if (head is null)
            {
                throw new HttpProbeException(reader.Received == 0
                    ? $"{HostOf(url)} closed the connection without sending an HTTP response."
                    : $"{HostOf(url)} sent an incomplete HTTP response.", tls, connectedTo);
            }

            var (version, status, reason, headers) = ParseHead(head, url);
            if (status is >= 100 and < 200)
            {
                // Interim responses such as 100 Continue and 103 Early Hints come before the real response.
                if (++interim > MaxInterimResponses)
                {
                    throw new HttpProbeException($"{HostOf(url)} sent more than {MaxInterimResponses} interim (1xx) responses without a final one.",
                        tls, connectedTo);
                }

                continue;
            }

            byte[]? body = null;
            if (request.MaxBodyBytes > 0 && status is not (204 or 304))
            {
                body = reader.ReadBody(headers, request.MaxBodyBytes);
            }

            stopwatch.Stop();
            return new HttpProbeResult
            {
                Url = url,
                RemoteAddress = connectedTo,
                Port = port,
                StatusCode = status,
                ReasonPhrase = reason,
                HttpVersion = version,
                Headers = headers,
                Body = body,
                Elapsed = stopwatch.Elapsed,
                Tls = tls,
            };
        }
    }

    /// <summary>
    /// Parses the status line and headers of a response head; header lines without a colon are skipped.
    /// </summary>
    /// <exception cref="HttpProbeException">The status line is not an HTTP status line.</exception>
    private static (string Version, int Status, string Reason, List<KeyValuePair<string, string>> Headers) ParseHead(string head, Uri url)
    {
        var lines = head.Split('\n').Select(l => DecodeLine(l.EndsWith('\r') ? l[..^1] : l)).ToArray();
        var statusLine = lines[0].Split(' ', 3);
        if (statusLine.Length < 2 || !statusLine[0].StartsWith("HTTP/", StringComparison.Ordinal) ||
            !int.TryParse(statusLine[1], NumberStyles.None, CultureInfo.InvariantCulture, out var status) || status is < 100 or > 999)
        {
            var shown = lines[0].Length > 60 ? lines[0][..60] + "…" : lines[0];
            throw new HttpProbeException($"{HostOf(url)} did not answer with HTTP (received \"{shown}\").");
        }

        var headers = new List<KeyValuePair<string, string>>();
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':');
            if (colon > 0)
            {
                headers.Add(new(line[..colon].Trim(), line[(colon + 1)..].Trim()));
            }
        }

        return (statusLine[0], status, statusLine.Length > 2 ? statusLine[2].Trim() : string.Empty, headers);
    }

    /// <summary>
    /// Decodes a line of the head, read as Latin-1 (one character per byte), as UTF-8 when its bytes are valid UTF-8:
    /// servers that send raw non-ASCII characters, e.g. in Location, nearly always send UTF-8, and browsers read it so.
    /// </summary>
    private static string DecodeLine(string line)
    {
        if (Ascii.IsValid(line))
        {
            return line;
        }

        try
        {
            return StrictUtf8.GetString(Encoding.Latin1.GetBytes(line));
        }
        catch (DecoderFallbackException)
        {
            return line;
        }
    }

    /// <summary>The byte stream to the server: the plain socket for HTTP, the TLS session for HTTPS.</summary>
    private interface ITransport
    {
        /// <summary>Sends all of <paramref name="data"/> (blocking).</summary>
        void Write(ReadOnlySpan<byte> data, CancellationToken cancellationToken);

        /// <summary>
        /// Receives up to the size of <paramref name="buffer"/> (blocking); returns 0 at the end of the stream.
        /// </summary>
        int Read(Span<byte> buffer, CancellationToken cancellationToken);
    }

    /// <summary>A transport over the plain TCP socket.</summary>
    private sealed class PlainTransport(Socket socket) : ITransport
    {
        /// <inheritdoc />
        public void Write(ReadOnlySpan<byte> data, CancellationToken cancellationToken)
        {
            while (!data.IsEmpty)
            {
                cancellationToken.ThrowIfCancellationRequested();
                data = data[socket.Send(data)..];
            }
        }

        /// <inheritdoc />
        public int Read(Span<byte> buffer, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return socket.Receive(buffer);
        }
    }

    /// <summary>A transport over the TLS session.</summary>
    private sealed class TlsTransport(TlsSession session) : ITransport
    {
        /// <inheritdoc />
        public void Write(ReadOnlySpan<byte> data, CancellationToken cancellationToken) => session.Write(data, cancellationToken);

        /// <inheritdoc />
        public int Read(Span<byte> buffer, CancellationToken cancellationToken) => session.Read(buffer, cancellationToken);
    }

    /// <summary>
    /// Buffered reader for the status line, headers and (optionally) the body, including chunked transfer encoding.
    /// </summary>
    private sealed class ResponseReader(ITransport transport, CancellationToken cancellationToken)
    {
        /// <summary>The buffer for one read from the transport.</summary>
        private readonly byte[] _chunk = new byte[16 * 1024];
        /// <summary>
        /// Received bytes; those from <see cref="_start"/> to <see cref="_end"/> are not consumed yet.
        /// </summary>
        private byte[] _buffer = new byte[8 * 1024];
        private int _start;
        private int _end;
        private bool _eof;

        /// <summary>Gets the total number of bytes received.</summary>
        public long Received { get; private set; }

        /// <summary>Gets the received bytes that are not consumed yet.</summary>
        private ReadOnlySpan<byte> Pending => _buffer.AsSpan(_start, _end - _start);

        /// <summary>
        /// Reads more data from the transport into the buffer, dropping consumed bytes and growing it when needed; returns
        /// false at the end of the stream.
        /// </summary>
        private bool Fill()
        {
            if (_eof)
            {
                return false;
            }

            var read = transport.Read(_chunk, cancellationToken);
            if (read <= 0)
            {
                _eof = true;
                return false;
            }

            Received += read;
            if (_end + read > _buffer.Length)
            {
                var pending = _end - _start;
                var target = pending + read > _buffer.Length ? new byte[Math.Max(_buffer.Length * 2, pending + read)] : _buffer;
                Pending.CopyTo(target);
                _buffer = target;
                _start = 0;
                _end = pending;
            }

            _chunk.AsSpan(0, read).CopyTo(_buffer.AsSpan(_end));
            _end += read;
            return true;
        }

        /// <summary>
        /// Reads the status line and headers, up to the blank line after them; returns null at the end of the stream.
        /// Lines may end in a bare LF instead of CRLF (RFC 9112 §2.2), as some servers and scripts send them.
        /// </summary>
        /// <exception cref="HttpProbeException">The head is larger than <see cref="MaxHeaderBytes"/>.</exception>
        public string? ReadHead()
        {
            while (true)
            {
                var (length, end) = FindHeadEnd(Pending);
                if (length >= 0)
                {
                    var head = Encoding.Latin1.GetString(Pending[..length]);
                    _start += end;
                    return head;
                }

                if (_end - _start > MaxHeaderBytes)
                {
                    throw new HttpProbeException("The response headers are larger than 64 KB.");
                }

                if (!Fill())
                {
                    return null;
                }
            }
        }

        /// <summary>
        /// Finds the first blank line: returns the length of the head before it, without its last line ending, and the
        /// position after it; -1 for both when there is none yet.
        /// </summary>
        private static (int Length, int End) FindHeadEnd(ReadOnlySpan<byte> data)
        {
            var bare = data.IndexOf("\n\n"u8);
            var crlf = data.IndexOf("\n\r\n"u8);
            var index = bare < 0 || (crlf >= 0 && crlf < bare) ? crlf : bare;
            return index < 0 ? (-1, -1) : (index > 0 && data[index - 1] == '\r' ? index - 1 : index, index + (index == crlf ? 3 : 2));
        }

        /// <summary>
        /// Reads one line, ending in CRLF or a bare LF; returns null at the end of the stream or when no line ends within
        /// <see cref="MaxHeaderBytes"/>.
        /// </summary>
        private string? ReadLine()
        {
            while (true)
            {
                var index = Pending.IndexOf((byte)'\n');
                if (index >= 0)
                {
                    var line = Encoding.Latin1.GetString(Pending[..index]);
                    _start += index + 1;
                    return line.EndsWith('\r') ? line[..^1] : line;
                }

                if (_end - _start > MaxHeaderBytes || !Fill())
                {
                    return null;
                }
            }
        }

        /// <summary>
        /// Appends up to <paramref name="count"/> bytes to <paramref name="body"/>, stopping once it holds
        /// <paramref name="limit"/> bytes; returns whether all <paramref name="count"/> bytes were read.
        /// </summary>
        private bool ReadInto(List<byte> body, long count, int limit)
        {
            while (count > 0 && body.Count < limit)
            {
                if (_end == _start && !Fill())
                {
                    return false;
                }

                var take = (int)Math.Min(Math.Min(count, _end - _start), limit - body.Count);
                body.AddRange(Pending[..take]);
                _start += take;
                count -= take;
            }

            return count == 0;
        }

        /// <summary>
        /// Reads the body as framed by the headers (chunked, Content-Length, or until the connection closes), up to
        /// <paramref name="limit"/> bytes. A malformed chunk or an early end returns what was read so far.
        /// </summary>
        public byte[] ReadBody(List<KeyValuePair<string, string>> headers, int limit)
        {
            var body = new List<byte>();
            string? Header(string name) => headers.FirstOrDefault(h => string.Equals(h.Key, name, StringComparison.OrdinalIgnoreCase)).Value;

            if (Header("Transfer-Encoding")?.Contains("chunked", StringComparison.OrdinalIgnoreCase) == true)
            {
                while (body.Count < limit)
                {
                    var sizeLine = ReadLine();
                    if (sizeLine is null)
                    {
                        break;
                    }

                    var semicolon = sizeLine.IndexOf(';');
                    var sizeText = (semicolon >= 0 ? sizeLine[..semicolon] : sizeLine).Trim();
                    if (!long.TryParse(sizeText, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var size) || size <= 0)
                    {
                        break;
                    }

                    if (!ReadInto(body, size, limit) || ReadLine() is null)
                    {
                        break;
                    }
                }

                return body.ToArray();
            }

            if (long.TryParse(Header("Content-Length"), NumberStyles.None, CultureInfo.InvariantCulture, out var length))
            {
                ReadInto(body, length, limit);
                return body.ToArray();
            }

            ReadInto(body, long.MaxValue, limit);
            return body.ToArray();
        }
    }
}
