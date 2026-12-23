using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Dns;
using CertCheck.Core.Interop;
using CertCheck.Core.Revocation;

namespace CertCheck.Core.Tls;

/// <summary>Input for a TLS scan: the target and what to test.</summary>
public sealed record TlsScanRequest
{
    /// <summary>
    /// Gets the target: "example.com", "example.com:8443", "https://example.com/path" or an IP address.
    /// </summary>
    public required string Target { get; init; }

    /// <summary>Gets the time limit for connecting and for each send and receive (default 10 seconds).</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Gets a value indicating whether to also test which TLS protocol versions the server accepts. Ignored with
    /// <see cref="StartTls"/>: probes start TLS straight away, which a STARTTLS server doesn't answer.
    /// </summary>
    public bool ProbeProtocolVersions { get; init; } = true;

    /// <summary>Gets the SNI name to send instead of the host (e.g. when connecting by IP address).</summary>
    public string? ServerNameOverride { get; init; }

    /// <summary>
    /// Gets a value indicating whether to ask the CA (OCSP responder or CRL) whether the certificates have been
    /// revoked. Requires a transport to be given to the scanner. A stapled OCSP response is evaluated either way (no
    /// network needed).
    /// </summary>
    public bool CheckRevocation { get; init; }

    /// <summary>Gets the time at which the certificates are evaluated (defaults to now).</summary>
    public DateTimeOffset? Now { get; init; }

    /// <summary>
    /// Gets the plain-text protocol to speak before the TLS handshake (STARTTLS). <see cref="StartTlsProtocol.None"/>
    /// starts TLS straight away. With STARTTLS, protocol version probes are not run (see
    /// <see cref="ProbeProtocolVersions"/>).
    /// </summary>
    public StartTlsProtocol StartTls { get; init; } = StartTlsProtocol.None;

    /// <summary>
    /// Gets the upper bound for the whole connect, STARTTLS and handshake phase (including the retry for legacy
    /// servers), on top of the per-step <see cref="Timeout"/>, which applies to each read separately: without it, a
    /// server that keeps sending a few bytes could hold the scan open forever. Each protocol version probe gets the
    /// same bound of its own. Default 60 seconds; null means no overall bound. It does not cover revocation lookups.
    /// </summary>
    public TimeSpan? OverallTimeout { get; init; } = TimeSpan.FromSeconds(60);
}

/// <summary>How a connection is upgraded to TLS.</summary>
public enum StartTlsProtocol
{
    /// <summary>TLS from the first byte (e.g. HTTPS).</summary>
    None,

    /// <summary>
    /// SMTP: read the greeting, send <c>EHLO</c>, then <c>STARTTLS</c>, then start TLS on the same connection.
    /// </summary>
    Smtp,
}

/// <summary>Whether a server accepts a TLS protocol version, as found by a version probe.</summary>
public enum ProtocolState
{
    /// <summary>The server completed a handshake limited to this version.</summary>
    Supported,
    /// <summary>The server refused a handshake limited to this version, with an alert or by closing it.</summary>
    NotSupported,
    /// <summary>
    /// The version could not be tested, e.g. because the server didn't answer in time or the local OpenSSL build can't
    /// negotiate it.
    /// </summary>
    NotTested,
}

/// <summary>The result of probing one TLS protocol version.</summary>
/// <param name="Name">The protocol name, e.g. "TLS 1.2".</param>
/// <param name="State">Whether the server accepts the version.</param>
/// <param name="Note">
/// The cipher negotiated when supported, why the version was not tested, or that the server closed the connection
/// instead of refusing the version with an alert; otherwise null.
/// </param>
public sealed record ProtocolSupport(string Name, ProtocolState State, string? Note);

/// <summary>
/// The result of a TLS scan: the connection, the certificates the server sent and their analysis, and the findings.
/// </summary>
public sealed record TlsScanResult
{
    /// <summary>Gets the host scanned: an IP address, or a lower-case ASCII name.</summary>
    public required string Host { get; init; }
    /// <summary>Gets the port scanned.</summary>
    public required int Port { get; init; }
    /// <summary>Gets the SNI name sent, or null when none was sent (connecting by IP address).</summary>
    public string? ServerName { get; init; }
    /// <summary>Gets the address connected to.</summary>
    public required string RemoteAddress { get; init; }
    /// <summary>Gets the negotiated protocol, e.g. TLSv1.3 (null when the handshake did not complete).</summary>
    public string? Protocol { get; init; }
    /// <summary>Gets the negotiated cipher suite (null when the handshake did not complete).</summary>
    public string? Cipher { get; init; }
    /// <summary>Gets a value indicating whether the server stapled an OCSP response to the handshake.</summary>
    public bool OcspStapled { get; init; }
    /// <summary>Gets how long the TLS handshake took.</summary>
    public TimeSpan HandshakeDuration { get; init; }

    /// <summary>Gets the certificates exactly as sent by the server, in order.</summary>
    public required IReadOnlyList<CertificateInfo> ServedCertificates { get; init; }

    /// <summary>Gets the chain analysis of the served certificates against the host name.</summary>
    public required ChainAnalysis Analysis { get; init; }

    /// <summary>Gets the protocol version probe results, newest version first (empty when not probed).</summary>
    public required IReadOnlyList<ProtocolSupport> Protocols { get; init; }

    /// <summary>
    /// Gets the connection-level findings (protocols, stapling…). Chain findings are in <see cref="Analysis"/>.
    /// </summary>
    public required IReadOnlyList<Finding> ConnectionFindings { get; init; }

    /// <summary>Gets the revocation results, when checked (or when the server stapled an OCSP response).</summary>
    public RevocationReport? Revocation { get; init; }

    /// <summary>Gets the first line of the server's SMTP greeting (STARTTLS scans only; null otherwise).</summary>
    public string? SmtpBanner { get; init; }

    /// <summary>Gets the connection, chain and revocation findings together.</summary>
    public IEnumerable<Finding> AllFindings => ConnectionFindings.Concat(Analysis.Findings).Concat(Revocation?.Findings ?? []);

    /// <summary>Gets the highest severity among all findings (Ok when there are none).</summary>
    public Severity OverallSeverity => AllFindings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();
}

/// <summary>
/// Why a scan failed, so callers can tell "could not connect" from other failures without parsing messages.
/// </summary>
public enum TlsFailureKind
{
    /// <summary>
    /// Any other failure, e.g. an invalid target, a name that doesn't resolve, or the overall deadline.
    /// </summary>
    Other,
    /// <summary>No address of the host accepted the TCP connection.</summary>
    ConnectFailed,
    /// <summary>The server sent no SMTP greeting (timeout, closed connection or network error).</summary>
    NoGreeting,
    /// <summary>The server's SMTP greeting was not a 220 reply, or was too long.</summary>
    BadGreeting,

    /// <summary>
    /// The server answered EHLO with something other than 250 (or the exchange failed there); STARTTLS was never sent.
    /// </summary>
    EhloRejected,
    /// <summary>The server's EHLO reply does not list STARTTLS.</summary>
    StartTlsNotOffered,
    /// <summary>The server refused STARTTLS (or the exchange failed there).</summary>
    StartTlsRefused,
    /// <summary>The TLS handshake failed before the server sent any certificates.</summary>
    HandshakeFailed,
}

/// <summary>
/// Thrown when the target is not valid or cannot be reached, does not complete a TLS handshake, or (with STARTTLS) does
/// not get as far as the handshake.
/// </summary>
/// <param name="message">What went wrong, including the server's own words when it said something.</param>
/// <param name="inner">The underlying error, if any.</param>
/// <param name="kind">Which step failed.</param>
/// <param name="banner">The first line of the server's SMTP greeting, when one was received.</param>
public sealed class TlsScanException(string message, Exception? inner = null, TlsFailureKind kind = TlsFailureKind.Other, string? banner = null)
    : Exception(message, inner)
{
    /// <summary>Gets which step failed.</summary>
    public TlsFailureKind Kind { get; } = kind;

    /// <summary>
    /// Gets the first line of the server's SMTP greeting, when one was received (STARTTLS scans only).
    /// </summary>
    public string? Banner { get; } = banner;
}

/// <summary>Connects to a TLS server with OpenSSL and analyzes exactly what it sends.</summary>
/// <param name="trustStore">The roots used to anchor the chain.</param>
/// <param name="revocationTransport">
/// The network access for OCSP and CRL checks (see <see cref="TlsScanRequest.CheckRevocation"/>), or null for none.
/// </param>
/// <param name="resolver">
/// The resolver for the host name (default: this computer's DNS servers, queried by CertCheck's own DNS client).
/// </param>
public sealed class TlsScanner(ITrustStore trustStore, IRevocationTransport? revocationTransport = null, IDnsResolver? resolver = null)
{
    /// <summary>The protocol versions probed, newest first, with OpenSSL's name for each.</summary>
    private static readonly (string Name, string OpenSslName, int Version)[] ProtocolVersions =
    [
        ("TLS 1.3", "TLSv1.3", LibSsl.TLS1_3_VERSION),
        ("TLS 1.2", "TLSv1.2", LibSsl.TLS1_2_VERSION),
        ("TLS 1.1", "TLSv1.1", LibSsl.TLS1_1_VERSION),
        ("TLS 1.0", "TLSv1", LibSsl.TLS1_VERSION),
    ];

    /// <summary>
    /// Connects to the target, completes the TLS handshake (after STARTTLS when asked) and analyzes the certificates
    /// the server sent, then probes the protocol versions and checks revocation when asked.
    /// </summary>
    /// <remarks>
    /// When the handshake fails because the server only offers protocols or ciphers that OpenSSL refuses by default, it
    /// is retried with legacy settings so the certificates can still be inspected; the outdated configuration is then
    /// reported as an error.
    /// </remarks>
    /// <param name="request">The target and what to test.</param>
    /// <param name="cancellationToken">Cancels the scan.</param>
    /// <returns>The scan result.</returns>
    /// <exception cref="TlsScanException">
    /// The target is not valid, could not be resolved or reached, did not complete the STARTTLS exchange, sent no
    /// certificates, or the overall deadline passed.
    /// </exception>
    public async Task<TlsScanResult> ScanAsync(TlsScanRequest request, CancellationToken cancellationToken = default)
    {
        OpenSsl.EnsureAvailable();
        var (host, port) = ParseTarget(request.Target);
        var serverName = !string.IsNullOrWhiteSpace(request.ServerNameOverride)
            ? NormalizeServerName(request.ServerNameOverride)
            : DnsServerAddress.TryParseAddress(host, out _) ? null : host;

        var addresses = await ResolveAsync(host, cancellationToken).ConfigureAwait(false);

        // A STARTTLS failure (no greeting, STARTTLS not offered…) is thrown from Handshake and is not retried. The
        // overall deadline bounds the main handshake and its legacy retry; each probe has its own, and revocation
        // lookups have none.
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (request.OverallTimeout is { } overall)
        {
            deadline.CancelAfter(overall);
        }

        var handshakeToken = deadline.Token;
        HandshakeOutcome main;
        try
        {
            main = await Task.Run(() => Handshake(addresses, port, serverName, null, request.Timeout, collect: true, request.StartTls, handshakeToken),
                handshakeToken).ConfigureAwait(false);
            if (main.Error is not null && main.Certificates.Count == 0 && IsProtocolOrCipherMismatch(main.Error))
            {
                // The server may only offer protocols or ciphers that modern OpenSSL refuses by default. Retry with
                // permissive settings so its certificates can still be inspected; the outdated configuration is
                // reported as an error. This is a new connection, so a STARTTLS exchange is repeated from the greeting.
                HandshakeOutcome? legacy;
                try
                {
                    legacy = await Task.Run(() => Handshake(addresses, port, serverName, null, request.Timeout, collect: true, request.StartTls,
                        handshakeToken, legacy: true), handshakeToken).ConfigureAwait(false);
                }
                catch (TlsScanException) when (request.StartTls != StartTlsProtocol.None)
                {
                    // The second connection didn't get as far as the handshake (refused, 421 at the greeting…). The
                    // first one did, so its handshake error is the result rather than the retry's failure.
                    legacy = null;
                }

                if (legacy is { Certificates.Count: > 0 })
                {
                    main = legacy;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && request.OverallTimeout is { } expired)
        {
            throw new TlsScanException(
                $"The scan did not finish within its overall deadline of {expired.TotalSeconds:0.###} seconds.", kind: TlsFailureKind.Other);
        }

        // From here on the certificates are released however the scan ends, including cancellation during the probes.
        try
        {
            if (main.Error is not null && main.Certificates.Count == 0)
            {
                throw new TlsScanException(main.Error, kind: TlsFailureKind.HandshakeFailed, banner: main.SmtpBanner);
            }

            var protocols = new List<ProtocolSupport>();
            if (request.ProbeProtocolVersions && request.StartTls == StartTlsProtocol.None)
            {
                // The version just negotiated is known to work, whatever happens to another connection.
                var probes = ProtocolVersions.Select(p => p.OpenSslName == main.Protocol
                    ? Task.FromResult(new ProtocolSupport(p.Name, ProtocolState.Supported, main.Cipher))
                    : Task.Run(() => Probe(addresses, port, serverName, p.Name, p.Version, request.Timeout, request.OverallTimeout, cancellationToken),
                        cancellationToken));
                protocols.AddRange(await Task.WhenAll(probes).ConfigureAwait(false));
            }

            var analyzer = new ChainAnalyzer(trustStore);
            var hostNames = new List<string> { serverName ?? host };
            var analysis = analyzer.Analyze(main.Certificates, null, new ChainAnalysisOptions
            {
                SourceKind = ChainSourceKind.ServerSent,
                HostNames = hostNames,
                Now = request.Now,
            }, cancellationToken);

            RevocationReport? revocation = null;
            if (analysis.Chain.Count > 0 && (request.CheckRevocation || main.StapledResponse is not null))
            {
                var checker = new RevocationChecker(request.CheckRevocation ? revocationTransport : null);
                revocation = await checker.CheckAsync(analysis, main.Certificates, main.StapledResponse, cancellationToken).ConfigureAwait(false);
            }

            var connectionFindings = BuildConnectionFindings(main, protocols, revocation);
            return new TlsScanResult
            {
                Host = host,
                Port = port,
                ServerName = serverName,
                RemoteAddress = main.RemoteAddress ?? host,
                Protocol = main.Protocol,
                Cipher = main.Cipher,
                OcspStapled = main.OcspStapled,
                HandshakeDuration = main.Duration,
                ServedCertificates = main.Certificates.Select(c => c.Info).ToList(),
                Analysis = analysis,
                Protocols = protocols,
                ConnectionFindings = connectionFindings,
                Revocation = revocation,
                SmtpBanner = main.SmtpBanner,
            };
        }
        finally
        {
            foreach (var certificate in main.Certificates)
            {
                certificate.Dispose();
            }
        }
    }

    /// <summary>
    /// Parses "host", "host:port", "[v6]:port", or a URL into a host and port (default 443). The host comes back as an
    /// IP address or as a validated lower-case ASCII name (punycode for an internationalized name) without a trailing
    /// dot.
    /// </summary>
    /// <param name="target">The target as typed.</param>
    /// <returns>The host and port.</returns>
    /// <exception cref="TlsScanException">The target is empty or its host or port is not valid.</exception>
    public static (string Host, int Port) ParseTarget(string target)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            throw new TlsScanException("Enter a host name, e.g. www.example.com or www.example.com:8443.");
        }

        var text = target.Trim();
        string host;
        var port = 443;

        if (text.Contains("://", StringComparison.Ordinal))
        {
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
            {
                throw new TlsScanException($"'{target}' is not a valid URL.");
            }

            port = uri.IsDefaultPort ? 443 : uri.Port;
            return (ValidateHost(uri.IdnHost.Trim('[', ']'), target), port);
        }

        var slash = text.IndexOfAny(['/', '?', '#']);
        if (slash >= 0)
        {
            text = text[..slash];
        }

        if (text.StartsWith('['))
        {
            var close = text.IndexOf(']');
            if (close < 0)
            {
                throw new TlsScanException($"'{target}' has an unterminated IPv6 address.");
            }

            host = text[1..close];
            var rest = text[(close + 1)..];
            if (rest.StartsWith(':'))
            {
                port = ParsePort(rest[1..], target);
            }
        }
        else if (text.Count(c => c == ':') == 1)
        {
            var colon = text.IndexOf(':');
            host = text[..colon];
            port = ParsePort(text[(colon + 1)..], target);
        }
        else
        {
            host = text;
        }

        return (ValidateHost(host, target), port);
    }

    /// <summary>
    /// Checks the host part of a target. An IP address is returned as it is (IPv4 only in full dotted-quad decimal
    /// form); a name loses its trailing dot (not allowed in SNI, RFC 6066) and becomes lower-case ASCII.
    /// </summary>
    private static string ValidateHost(string host, string target)
    {
        host = host.Trim().TrimEnd('.');
        if (host.Length == 0)
        {
            throw new TlsScanException($"'{target}' does not contain a host name.");
        }

        if (DnsServerAddress.TryParseAddress(host, out _))
        {
            return host;
        }

        if (host.All(c => char.IsAsciiDigit(c) || c == '.'))
        {
            // IPAddress.TryParse would read "192.168.1" as 192.168.0.1 and "010.0.0.1" as 8.0.0.1: a different server.
            throw new TlsScanException($"'{host}' is not a valid IP address. Write it as four numbers without leading zeros, e.g. 192.168.1.10.");
        }

        if (host.Contains(':'))
        {
            // Two or more colons outside brackets: a mistyped IPv6 address, or a name followed by more than one port.
            throw new TlsScanException(host.Contains("::", StringComparison.Ordinal) || host.Count(c => c == ':') > 2
                ? $"'{host}' is not a valid IPv6 address."
                : $"'{target}' has more than one port. Use host:port, e.g. www.example.com:8443.");
        }

        try
        {
            return DnsNames.Normalize(host);
        }
        catch (DnsInputException ex)
        {
            throw new TlsScanException(ex.Message, ex);
        }
    }

    /// <summary>
    /// The SNI name to send for <see cref="TlsScanRequest.ServerNameOverride"/>: without a trailing dot (RFC 6066) and
    /// in ASCII, so an internationalized name is sent (and matched against the certificate) as punycode.
    /// </summary>
    private static string NormalizeServerName(string name)
    {
        var text = name.Trim().TrimEnd('.');
        if (DnsServerAddress.TryParseAddress(text, out _))
        {
            return text;
        }

        try
        {
            if (text.Length > 0)
            {
                return HostNames.ToAscii(text);
            }
        }
        catch (ArgumentException)
        {
        }

        throw new TlsScanException($"'{name.Trim()}' is not a valid server name (SNI).");
    }

    /// <summary>
    /// Parses a port number from 1 to 65535; <paramref name="target"/> is the whole target, for the error message.
    /// </summary>
    private static int ParsePort(string text, string target) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? port
            : throw new TlsScanException($"'{target}' has an invalid port number.");

    /// <summary>
    /// Resolves the host to the addresses to try, turning a resolution failure into a <see cref="TlsScanException"/>.
    /// </summary>
    private async Task<IPAddress[]> ResolveAsync(string host, CancellationToken cancellationToken)
    {
        if (DnsServerAddress.TryParseAddress(host, out var ip))
        {
            return [ip];
        }

        try
        {
            // IPv4 first (more commonly reachable), then IPv6.
            var addresses = await (resolver ?? SystemDnsResolver.Shared).ResolveHostAsync(host, cancellationToken).ConfigureAwait(false);
            return addresses.ToArray();
        }
        catch (HostResolutionException ex)
        {
            throw new TlsScanException(ex.Message + ".", ex);
        }
    }

    /// <summary>
    /// Connects a TCP socket to the first address that accepts, trying them in order (blocking). Each attempt gets
    /// <paramref name="timeout"/>, which also becomes the socket's send and receive timeout.
    /// </summary>
    /// <param name="addresses">The addresses to try, in order.</param>
    /// <param name="port">The TCP port.</param>
    /// <param name="timeout">The time limit for each connection attempt and for each later send and receive.</param>
    /// <param name="cancellationToken">Cancels the connection attempts.</param>
    /// <param name="connectedTo">The address that accepted the connection.</param>
    /// <param name="closedKind">
    /// The failure kind when an address accepts the connection and closes it before the connection is reported, i.e.
    /// the failure the first send or receive would have given.
    /// </param>
    /// <returns>The connected socket, which the caller owns.</returns>
    /// <exception cref="TlsScanException">
    /// No address accepted the connection (<see cref="TlsFailureKind.ConnectFailed"/>), or one accepted it and closed
    /// it at once (<paramref name="closedKind"/>).
    /// </exception>
    internal static Socket Connect(IPAddress[] addresses, int port, TimeSpan timeout, CancellationToken cancellationToken, out IPAddress connectedTo,
        TlsFailureKind closedKind = TlsFailureKind.Other)
    {
        Exception? last = null;
        foreach (var address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true,
                ReceiveTimeout = (int)timeout.TotalMilliseconds,
                SendTimeout = (int)timeout.TotalMilliseconds,
            };

            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(timeout);
                socket.ConnectAsync(new IPEndPoint(address, port), cts.Token).AsTask().GetAwaiter().GetResult();
                connectedTo = address;
                return socket;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                socket.Dispose();
                last = new TimeoutException($"Connection to {address}:{port} timed out.");
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.Shutdown or SocketError.ConnectionAborted)
            {
                // The server completed the TCP handshake, then reset the connection before the connect was reported
                // (Linux then fails the connect with ECONNRESET or EPIPE; Windows reports it as connected). The port is
                // open, so this is not a connection failure, and like a connection that succeeds it ends the search.
                socket.Dispose();
                throw new TlsScanException($"{address}:{port} accepted the connection and closed it at once: {ex.Message}", ex, closedKind);
            }
            catch (SocketException ex)
            {
                socket.Dispose();
                last = new TlsScanException($"Connection to {address}:{port} failed: {ex.Message}", ex);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw new TlsScanException(last?.Message ?? $"Unable to connect to port {port}.", last, TlsFailureKind.ConnectFailed);
    }

    /// <summary>
    /// Creates an OpenSSL client context whose handshakes complete whatever the server's certificate, so CertCheck can
    /// analyze the chain itself.
    /// </summary>
    /// <param name="exactVersion">
    /// The only protocol version to allow (for version probes), or null for OpenSSL's default versions.
    /// </param>
    /// <param name="legacy">
    /// Whether to also allow TLS 1.0 and 1.1 and weak algorithms, for servers that offer nothing else; ignored with
    /// <paramref name="exactVersion"/>.
    /// </param>
    /// <returns>The context, which the caller owns and must dispose.</returns>
    /// <exception cref="OpenSslException">OpenSSL could not create the context.</exception>
    /// <exception cref="NotSupportedException">
    /// This OpenSSL build cannot negotiate <paramref name="exactVersion"/>.
    /// </exception>
    internal static SslCtxHandle CreateClientContext(int? exactVersion, bool legacy = false)
    {
        var ctx = LibSsl.SSL_CTX_new(LibSsl.TLS_client_method());
        if (ctx.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to create TLS context");
        }

        // CertCheck performs its own chain analysis, so the handshake must not abort on verification errors.
        LibSsl.SSL_CTX_set_verify(ctx, LibSsl.SSL_VERIFY_NONE, 0);
        // Also connect to servers without RFC 5746 secure renegotiation, and accept a peer that closes the connection
        // without close_notify.
        LibSsl.SSL_CTX_set_options(ctx, LibSsl.SSL_OP_LEGACY_SERVER_CONNECT | LibSsl.SSL_OP_IGNORE_UNEXPECTED_EOF);

        if (legacy && exactVersion is null)
        {
            // Allow TLS 1.0/1.1 and weak algorithms so certificates of outdated servers can still be inspected.
            LibSsl.SSL_CTX_set_security_level(ctx, 0);
            LibSsl.SSL_CTX_set_cipher_list(ctx, "ALL:@SECLEVEL=0");
            LibSsl.SSL_CTX_ctrl(ctx, LibSsl.SSL_CTRL_SET_MIN_PROTO_VERSION, new CLong(LibSsl.TLS1_VERSION), 0);
        }

        if (exactVersion is { } version)
        {
            if (version < LibSsl.TLS1_2_VERSION)
            {
                // OpenSSL 3 disables TLS 1.0 and 1.1 above security level 0, because they rely on SHA-1 and MD5.
                LibSsl.SSL_CTX_set_security_level(ctx, 0);
                LibSsl.SSL_CTX_set_cipher_list(ctx, "ALL:@SECLEVEL=0");
            }

            if (LibSsl.SSL_CTX_ctrl(ctx, LibSsl.SSL_CTRL_SET_MIN_PROTO_VERSION, new CLong(version), 0).Value != 1 ||
                LibSsl.SSL_CTX_ctrl(ctx, LibSsl.SSL_CTRL_SET_MAX_PROTO_VERSION, new CLong(version), 0).Value != 1)
            {
                ctx.Dispose();
                LibCrypto.ERR_clear_error();
                throw new NotSupportedException("This OpenSSL build cannot negotiate that protocol version.");
            }
        }

        LibCrypto.ERR_clear_error();
        return ctx;
    }

    /// <summary>
    /// Connects, runs the STARTTLS exchange when asked (its failures are thrown as <see cref="TlsScanException"/>),
    /// then the TLS handshake (whose failure is returned in <see cref="HandshakeOutcome.Error"/>). With
    /// <paramref name="collect"/>, an OCSP response is requested, and the served certificates and any stapled response
    /// are kept.
    /// </summary>
    private static HandshakeOutcome Handshake(IPAddress[] addresses, int port, string? serverName, int? exactVersion,
        TimeSpan timeout, bool collect, StartTlsProtocol startTls, CancellationToken cancellationToken, bool legacy = false)
    {
        using var ctx = CreateClientContext(exactVersion, legacy);
        using var socket = Connect(addresses, port, timeout, cancellationToken, out var address,
            startTls == StartTlsProtocol.Smtp ? TlsFailureKind.NoGreeting : TlsFailureKind.HandshakeFailed);

        // Closing the socket unblocks a pending receive, so cancellation takes effect immediately.
        using var cancelRegistration = cancellationToken.Register(socket.Dispose);
        var banner = startTls == StartTlsProtocol.Smtp ? SmtpStartTls.Negotiate(socket, cancellationToken) : null;

        using var session = new TlsSession(ctx, socket, isServer: false, serverName, requestOcsp: collect);
        var stopwatch = Stopwatch.StartNew();
        string? error = null;
        var failure = HandshakeFailure.None;
        try
        {
            session.Handshake(cancellationToken);
        }
        catch (TlsHandshakeException ex) when (!cancellationToken.IsCancellationRequested)
        {
            error = DescribeHandshakeError(ex);
            failure = ex.TimedOut ? HandshakeFailure.TimedOut
                : ex.OpenSslErrors.Count == 0 ? HandshakeFailure.ConnectionClosed
                : HandshakeFailure.Refused;
        }
        catch (Exception ex) when (ex is TlsHandshakeException or ObjectDisposedException && cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }

        stopwatch.Stop();
        var certificates = new List<OsslCertificate>();
        if (collect)
        {
            var chain = LibSsl.SSL_get_peer_cert_chain(session.Ssl);
            if (chain != 0)
            {
                var count = LibCrypto.OPENSSL_sk_num(chain);
                for (var i = 0; i < count; i++)
                {
                    certificates.Add(OsslCertificate.FromBorrowed(LibCrypto.OPENSSL_sk_value(chain, i)));
                }
            }
        }

        string? protocol = null, cipher = null;
        byte[]? stapled = null;
        if (error is null)
        {
            protocol = MemoryBio.PtrToString(LibSsl.SSL_get_version(session.Ssl));
            var currentCipher = LibSsl.SSL_get_current_cipher(session.Ssl);
            cipher = currentCipher == 0 ? null : MemoryBio.PtrToString(LibSsl.SSL_CIPHER_get_name(currentCipher));
            if (collect)
            {
                nint response = 0;
                unsafe
                {
                    // The response buffer belongs to the SSL object, so it is copied.
                    var length = LibSsl.SSL_ctrl(session.Ssl, LibSsl.SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP, new CLong(0), (nint)(&response));
                    if (length.Value > 0 && response != 0)
                    {
                        stapled = new ReadOnlySpan<byte>((void*)response, checked((int)length.Value)).ToArray();
                    }
                }
            }

            session.TryShutdown();
        }

        LibCrypto.ERR_clear_error();
        return new HandshakeOutcome(certificates, protocol, cipher, stapled, stopwatch.Elapsed, address.ToString(), error, failure, legacy, banner);
    }

    /// <summary>The note of a version probe that the server didn't answer in time.</summary>
    private const string NoAnswerNote = "The server did not answer in time";

    /// <summary>
    /// Tests whether the server accepts one protocol version, with a handshake limited to that version. Only a refusal
    /// counts as not supported: a version the local OpenSSL build can't negotiate, a server that doesn't answer within
    /// <paramref name="timeout"/> (per step) or <paramref name="overall"/> (in total), or a failure to connect, is
    /// reported as not tested.
    /// </summary>
    private static ProtocolSupport Probe(IPAddress[] addresses, int port, string? serverName, string name, int version,
        TimeSpan timeout, TimeSpan? overall, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (overall is { } limit)
        {
            deadline.CancelAfter(limit);
        }

        try
        {
            // Probes always start TLS straight away (no STARTTLS exchange).
            var outcome = Handshake(addresses, port, serverName, version, timeout, collect: false, StartTlsProtocol.None, deadline.Token);
            if (outcome.Error is null)
            {
                return new ProtocolSupport(name, ProtocolState.Supported, outcome.Cipher);
            }

            var localLimitation = outcome.Error.Contains("no protocols available", StringComparison.OrdinalIgnoreCase) ||
                                  outcome.Error.Contains("no ciphers available", StringComparison.OrdinalIgnoreCase);
            if (localLimitation)
            {
                return new ProtocolSupport(name, ProtocolState.NotTested, "Not available in the local OpenSSL build");
            }

            if (outcome.Error.Contains("key too small", StringComparison.OrdinalIgnoreCase) ||
                outcome.Error.Contains("legacy sigalg", StringComparison.OrdinalIgnoreCase))
            {
                // The server accepted the version; OpenSSL then turned down its key or signature.
                return new ProtocolSupport(name, ProtocolState.NotTested, outcome.Error);
            }

            return outcome.Failure switch
            {
                HandshakeFailure.TimedOut => new ProtocolSupport(name, ProtocolState.NotTested, NoAnswerNote),
                // Some servers (e.g. IIS) refuse a disabled version by resetting the connection instead of with an alert.
                HandshakeFailure.ConnectionClosed => new ProtocolSupport(name, ProtocolState.NotSupported, "The server closed the connection"),
                _ => new ProtocolSupport(name, ProtocolState.NotSupported, null),
            };
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new ProtocolSupport(name, ProtocolState.NotTested, NoAnswerNote);
        }
        catch (NotSupportedException)
        {
            return new ProtocolSupport(name, ProtocolState.NotTested, "Not available in the local OpenSSL build");
        }
        catch (TlsScanException ex)
        {
            return new ProtocolSupport(name, ProtocolState.NotTested, ex.Message);
        }
    }

    /// <summary>
    /// Returns whether a handshake error means the server and OpenSSL's defaults share no protocol version, cipher or
    /// acceptable key, so a retry with legacy settings may succeed.
    /// </summary>
    private static bool IsProtocolOrCipherMismatch(string error) =>
        error.Contains("unsupported protocol", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("protocol version", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("no protocols available", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("handshake failure", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("no shared cipher", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("insufficient security", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("legacy sigalg", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("dh key too small", StringComparison.OrdinalIgnoreCase) ||
        error.Contains("ee key too small", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Describes a handshake failure, adding a hint for errors that usually mean the port doesn't speak TLS or the
    /// server doesn't recognize the SNI name.
    /// </summary>
    /// <param name="ex">The handshake failure.</param>
    /// <returns>The error message, with the hint when one applies.</returns>
    internal static string DescribeHandshakeError(TlsHandshakeException ex)
    {
        var text = ex.Message;
        if (text.Contains("wrong version number", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("packet length too long", StringComparison.OrdinalIgnoreCase))
        {
            return text + " — the port does not appear to speak TLS (is it plain HTTP, or does it need STARTTLS?).";
        }

        if (text.Contains("unrecognized name", StringComparison.OrdinalIgnoreCase))
        {
            return text + " — the server does not recognize the requested host name (SNI).";
        }

        return text;
    }

    /// <summary>
    /// Builds the connection-level findings: legacy settings, an incomplete handshake, protocol versions and OCSP
    /// stapling.
    /// </summary>
    private static List<Finding> BuildConnectionFindings(HandshakeOutcome main, List<ProtocolSupport> protocols, RevocationReport? revocation)
    {
        var findings = new List<Finding>();
        if (main.UsedLegacySettings)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.LegacyOnly, "Server requires an outdated protocol or cipher",
                $"A connection was only possible after enabling legacy settings (negotiated {main.Protocol ?? "an old protocol"}" +
                $"{(main.Cipher is null ? string.Empty : ", " + main.Cipher)}). Modern browsers and clients will refuse to connect. " +
                "Enable TLS 1.2 or TLS 1.3 with modern ciphers on the server."));
        }

        if (main.Error is not null)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.HandshakeIncomplete, "TLS handshake did not complete",
                $"The server sent its certificates but the handshake then failed: {main.Error}"));
        }

        var supported = protocols.Where(p => p.State == ProtocolState.Supported).Select(p => p.Name).ToList();
        foreach (var legacy in supported.Where(p => p is "TLS 1.0" or "TLS 1.1"))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DeprecatedProtocol, $"{legacy} is enabled",
                $"{legacy} is deprecated (RFC 8996) and should be disabled on the server."));
        }

        if (protocols.Count > 0)
        {
            var modern = supported.Where(p => p is "TLS 1.2" or "TLS 1.3").ToList();
            if (protocols.Where(p => p.Name is "TLS 1.2" or "TLS 1.3").All(p => p.State == ProtocolState.NotSupported))
            {
                findings.Add(new Finding(Severity.Error, FindingCode.NoModernProtocol, "Neither TLS 1.2 nor TLS 1.3 is supported",
                    "Modern clients require TLS 1.2 or newer."));
            }
            else if (modern.Count > 0 && !main.UsedLegacySettings)
            {
                findings.Add(new Finding(Severity.Ok, FindingCode.ModernProtocolSupported, $"Supports {string.Join(" and ", modern)}",
                    "The server accepts modern TLS protocol versions."));
            }

            if (protocols.Any(p => p.Name == "TLS 1.3" && p.State == ProtocolState.NotSupported))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.Tls13NotSupported, "TLS 1.3 is not supported",
                    "TLS 1.3 is faster and more secure; consider enabling it."));
            }
        }

        if (main.Error is null)
        {
            var staple = revocation?.StapledResponse;
            if (!main.OcspStapled)
            {
                findings.Add(new Finding(Severity.Info, FindingCode.OcspNotStapled, "No OCSP response stapled",
                    "Optional. Stapling saves clients a separate revocation lookup."));
            }
            else if (staple is null || staple.IsDefinitive)
            {
                var detail = staple is null
                    ? "The server includes an OCSP response in the handshake. It could not be validated because the issuing CA certificate is missing."
                    : $"The server includes a valid OCSP response signed for this certificate: {staple.Message}.";
                findings.Add(new Finding(Severity.Ok, FindingCode.OcspStapled, "OCSP stapling is enabled", detail));
            }
            else
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.OcspStapleInvalid, "The stapled OCSP response is not valid",
                    $"{staple.Message}. Clients such as Firefox may refuse the connection. Check the server's OCSP stapling " +
                    "configuration; it may be unable to reach the CA's OCSP responder to refresh the response."));
            }
        }

        return findings;
    }

    /// <summary>How a handshake failed, which decides what a protocol version probe can conclude from it.</summary>
    private enum HandshakeFailure
    {
        /// <summary>The handshake completed.</summary>
        None,
        /// <summary>OpenSSL reported an error: an alert from the server, or an answer OpenSSL doesn't accept.</summary>
        Refused,
        /// <summary>The connection was closed or reset without an alert.</summary>
        ConnectionClosed,
        /// <summary>The server didn't answer in time.</summary>
        TimedOut,
    }

    /// <summary>
    /// What one connection and handshake produced. The caller owns <see cref="Certificates"/> and must dispose them.
    /// </summary>
    private sealed record HandshakeOutcome(
        List<OsslCertificate> Certificates,
        string? Protocol,
        string? Cipher,
        byte[]? StapledResponse,
        TimeSpan Duration,
        string? RemoteAddress,
        string? Error,
        HandshakeFailure Failure,
        bool UsedLegacySettings,
        string? SmtpBanner)
    {
        /// <summary>Gets a value indicating whether the server stapled an OCSP response.</summary>
        public bool OcspStapled => StapledResponse is not null;
    }
}
