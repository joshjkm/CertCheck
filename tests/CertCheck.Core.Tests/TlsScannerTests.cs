using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="TlsScanner"/>: parsing scan targets and scanning TLS servers directly.</summary>
public class TlsScannerTests
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>
    /// Scans <paramref name="target"/> with a 5-second timeout, sending <paramref name="sni"/> as the server name when
    /// given and probing protocol versions only when <paramref name="probe"/> is true.
    /// </summary>
    private static Task<TlsScanResult> ScanAsync(string target, bool probe = false, string? sni = null) =>
        new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest
        {
            Target = target,
            ProbeProtocolVersions = probe,
            ServerNameOverride = sni,
            Timeout = TimeSpan.FromSeconds(5),
        }, TestContext.Current.CancellationToken);

    /// <summary>
    /// Verifies that targets given as host names, host and port, URLs, IPv4 or IPv6 addresses or internationalized
    /// names are parsed into a normalized host and a port, 443 by default.
    /// </summary>
    [Theory]
    [InlineData("example.com", "example.com", 443)]
    [InlineData("Example.COM:8443", "example.com", 8443)]
    [InlineData("https://www.example.com/some/path?q=1", "www.example.com", 443)]
    [InlineData("https://www.example.com:9443/", "www.example.com", 9443)]
    [InlineData("www.example.com/path", "www.example.com", 443)]
    [InlineData("10.0.0.5:636", "10.0.0.5", 636)]
    [InlineData("[2001:db8::1]:8443", "2001:db8::1", 8443)]
    [InlineData("2001:db8::1", "2001:db8::1", 443)]
    [InlineData("https://[2001:db8::1]:8443/", "2001:db8::1", 8443)]
    [InlineData("https://Example.com./", "example.com", 443)]
    [InlineData("example.com.:8443", "example.com", 8443)]
    [InlineData("Bücher.example:8443", "xn--bcher-kva.example", 8443)]
    [InlineData("https://bücher.example/", "xn--bcher-kva.example", 443)]
    [InlineData("_sip.example.com", "_sip.example.com", 443)]
    [InlineData("example.com/login?next=https://other.example/", "example.com", 443)]
    [InlineData("example.com:8443?next=https://other.example/", "example.com", 8443)]
    public void ParseTarget_UnderstandsCommonFormats(string input, string host, int port) =>
        Assert.Equal((host, port), TlsScanner.ParseTarget(input));

    /// <summary>
    /// Verifies that empty input, invalid ports, invalid host names and malformed or shorthand IP addresses throw
    /// <see cref="TlsScanException"/>.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("example.com:0")]
    [InlineData("example.com:99999")]
    [InlineData("example.com:abc")]
    [InlineData("not a host!")]
    [InlineData("host:443:80")]
    [InlineData("2001:db8::zz")]
    [InlineData("12345")]
    [InlineData("192.168.1")]
    [InlineData("010.0.0.1")]
    [InlineData("192.168.001.010:8443")]
    public void ParseTarget_RejectsInvalidInput(string input) =>
        Assert.Throws<TlsScanException>(() => TlsScanner.ParseTarget(input));

    /// <summary>Verifies that the error for an invalid target says what is wrong with it.</summary>
    [Theory]
    [InlineData("host:443:80", "more than one port")]
    [InlineData("not a host!", "aren't allowed")]
    [InlineData("2001:db8::zz", "not a valid IPv6 address")]
    [InlineData("192.168.1", "not a valid IP address")]
    [InlineData("010.0.0.1", "not a valid IP address")]
    public void ParseTarget_ExplainsWhatIsWrong(string input, string expected) =>
        Assert.Contains(expected, Assert.Throws<TlsScanException>(() => TlsScanner.ParseTarget(input)).Message);

    /// <summary>
    /// Verifies that a correctly configured server passes every check, with its chain, connection details and supported
    /// protocols reported.
    /// </summary>
    [Fact]
    public async Task CorrectlyConfiguredServer_PassesAllChecks()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);

        var result = await ScanAsync(server.Target, probe: true);

        Assert.Equal(2, result.ServedCertificates.Count);
        Assert.Equal(Pki.Leaf.Sha256, result.ServedCertificates[0].Sha256Fingerprint);
        Assert.True(result.Analysis.IsComplete);
        Assert.True(result.Analysis.IsTrusted);
        Assert.True(result.Analysis.OpenSslVerified);
        Assert.Contains(result.Analysis.Findings, f => f.Code == FindingCode.HostnameMatch);
        Assert.DoesNotContain(result.AllFindings, f => f.Severity == Severity.Error);
        Assert.StartsWith("TLSv1.", result.Protocol);
        Assert.False(string.IsNullOrEmpty(result.Cipher));
        Assert.Equal("127.0.0.1", result.RemoteAddress);
        Assert.Contains(result.Protocols, p => p is { Name: "TLS 1.3", State: ProtocolState.Supported });
        Assert.Contains(result.Protocols, p => p is { Name: "TLS 1.2", State: ProtocolState.Supported });
        Assert.Contains(result.ConnectionFindings, f => f.Code == FindingCode.ModernProtocolSupported);
    }

    /// <summary>
    /// Verifies that a server that doesn't send its intermediate is an error, with the AIA URL the intermediate can be
    /// downloaded from.
    /// </summary>
    [Fact]
    public async Task ServerMissingIntermediate_IsAnError()
    {
        using var server = new TestTlsServer(Pki.Leaf, []);

        var result = await ScanAsync(server.Target);

        Assert.Single(result.ServedCertificates);
        var missing = Assert.Single(result.Analysis.Findings, f => f.Code == FindingCode.MissingIntermediate);
        Assert.Equal(Severity.Error, missing.Severity);
        Assert.Contains("does not send", missing.Title);
        Assert.Equal(["http://aia.test.invalid/issuing.crt"], result.Analysis.Missing!.CaIssuerUrls);
    }

    /// <summary>
    /// Verifies that a server that sends the root, with its chain out of order, is reported for both while the chain is
    /// still trusted.
    /// </summary>
    [Fact]
    public async Task ServerSendingRootAndWrongOrder_IsReported()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Root, Pki.Intermediate]);

        var result = await ScanAsync(server.Target);

        Assert.Equal(3, result.ServedCertificates.Count);
        Assert.Contains(result.Analysis.Findings, f => f.Code == FindingCode.OrderIncorrect);
        Assert.Contains(result.Analysis.Findings, f => f.Code == FindingCode.RootIncluded);
        Assert.True(result.Analysis.IsTrusted);
    }

    /// <summary>Verifies that the certificate is checked against the server name sent in SNI.</summary>
    [Fact]
    public async Task HostNameMismatch_IsDetectedUsingSni()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);

        var good = await ScanAsync(server.Target, sni: "www.example.test");
        var bad = await ScanAsync(server.Target, sni: "intranet.example.org");

        Assert.Equal("www.example.test", good.ServerName);
        Assert.Contains(good.Analysis.Findings, f => f.Code == FindingCode.HostnameMatch);
        Assert.Contains(bad.Analysis.Findings, f => f.Code == FindingCode.HostnameMismatch && f.Severity == Severity.Error);
    }

    /// <summary>
    /// Verifies that an internationalized server name is trimmed, then sent and matched in its punycode form.
    /// </summary>
    [Fact]
    public async Task InternationalisedServerName_IsSentAndMatchedAsPunycode()
    {
        var idnLeaf = TestPki.Leaf(Pki.Intermediate, "xn--mnchen-3ya.de", ["xn--mnchen-3ya.de"], rsa: false);
        using var server = new TestTlsServer(idnLeaf, [Pki.Intermediate]);

        var result = await ScanAsync(server.Target, sni: " münchen.de. ");

        Assert.Equal("xn--mnchen-3ya.de", result.ServerName);
        Assert.Contains(result.Analysis.Findings, f => f.Code == FindingCode.HostnameMatch);
        Assert.DoesNotContain(result.Analysis.Findings, f => f.Code == FindingCode.HostnameMismatch);
    }

    /// <summary>Verifies that a server limited to TLS 1.2 is reported as not supporting TLS 1.3.</summary>
    [Fact]
    public async Task Tls12OnlyServer_ReportsMissingTls13()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate], maxVersion: Interop.LibSsl.TLS1_2_VERSION);

        var result = await ScanAsync(server.Target, probe: true);

        Assert.Equal("TLSv1.2", result.Protocol);
        Assert.Contains(result.Protocols, p => p is { Name: "TLS 1.3", State: ProtocolState.NotSupported });
        Assert.Contains(result.ConnectionFindings, f => f.Code == FindingCode.Tls13NotSupported);
    }

    /// <summary>
    /// Verifies that a server that supports only TLS 1.0 is still inspected, with an error for supporting only legacy
    /// protocols.
    /// </summary>
    [Fact]
    public async Task LegacyOnlyServer_IsStillInspectedAndFlagged()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate],
            minVersion: Interop.LibSsl.TLS1_VERSION, maxVersion: Interop.LibSsl.TLS1_VERSION);

        var result = await ScanAsync(server.Target);

        Assert.Equal("TLSv1", result.Protocol);
        Assert.Equal(2, result.ServedCertificates.Count);
        Assert.Contains(result.ConnectionFindings, f => f.Code == FindingCode.LegacyOnly && f.Severity == Severity.Error);
    }

    /// <summary>
    /// Verifies that scanning a closed port throws <see cref="TlsScanException"/> saying that the connection failed.
    /// </summary>
    [Fact]
    public async Task ClosedPort_ThrowsFriendlyError()
    {
        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(ClosedPort.Target()));

        Assert.Contains("failed", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Verifies that the closed ports the tests use refuse connections and, on Windows, can't be taken by another test's
    /// server on any loopback address. (Linux lets another socket bind the port, but refuses connections at once.)
    /// </summary>
    [Fact]
    public async Task ClosedPort_StaysClosed()
    {
        var port = ClosedPort.Next();

        if (OperatingSystem.IsWindows())
        {
            foreach (var address in new[] { "127.0.0.1", "127.0.0.2" })
            {
                using var other = new TcpListener(IPAddress.Parse(address), port);
                Assert.Throws<SocketException>(other.Start);
            }
        }

        using var client = new TcpClient();
        var ex = await Assert.ThrowsAsync<SocketException>(() => client.ConnectAsync(IPAddress.Loopback, port, TestContext.Current.CancellationToken).AsTask());
        Assert.Equal(SocketError.ConnectionRefused, ex.SocketErrorCode);
    }

    /// <summary>Verifies that scanning a closed port fails with the connect failed kind.</summary>
    [Fact]
    public async Task ScanAsync_ClosedPort_FailsWithConnectFailedKind()
    {
        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(ClosedPort.Target()));

        Assert.Equal(TlsFailureKind.ConnectFailed, ex.Kind);
    }

    /// <summary>Verifies that scanning a server that doesn't speak TLS fails with the handshake failed kind.</summary>
    [Fact]
    public async Task ScanAsync_PlainTcpServer_FailsWithHandshakeFailedKind()
    {
        using var server = new PlainTcpServer();

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server.Target));

        Assert.Equal(TlsFailureKind.HandshakeFailed, ex.Kind);
    }

    /// <summary>
    /// Verifies that when the legacy retry can't connect, the first connection's handshake error is reported, not that the
    /// connection failed: the port is open.
    /// </summary>
    [Fact]
    public async Task LegacyRetry_ThatCannotConnect_KeepsTheHandshakeError()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var target = $"127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}";
        ServerThread.Start("One handshake_failure alert", () =>
        {
            using var client = listener.AcceptTcpClient();
            listener.Stop();
            var stream = client.GetStream();
            _ = stream.Read(new byte[8192]);
            stream.Write([0x15, 3, 3, 0, 2, 2, 40]);
            client.Client.Shutdown(SocketShutdown.Send);

            // Wait for the client to close: closing first with data unread would reset the connection.
            _ = stream.Read(new byte[8192]);
        });

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(target));

        Assert.Equal(TlsFailureKind.HandshakeFailed, ex.Kind);
        Assert.Contains("handshake failure", ex.Message);
    }

    /// <summary>
    /// Verifies that an address whose socket can't be created, e.g. IPv6 where the system has none, counts as one that
    /// can't be connected to: the next address is tried, and without one the scan fails as such.
    /// </summary>
    [Fact]
    public void Connect_AddressFamilyNotSupported_TriesTheNextAddress()
    {
        static Socket NoIpv6(AddressFamily family) => family == AddressFamily.InterNetworkV6
            ? throw new SocketException((int)SocketError.AddressFamilyNotSupported)
            : new Socket(family, SocketType.Stream, ProtocolType.Tcp);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var timeout = TimeSpan.FromSeconds(10);
        var ct = TestContext.Current.CancellationToken;

        using var socket = TlsScanner.Connect([IPAddress.IPv6Loopback, IPAddress.Loopback], port, timeout, ct, out var connectedTo, createSocket: NoIpv6);
        var ex = Assert.Throws<TlsScanException>(() => TlsScanner.Connect([IPAddress.IPv6Loopback], port, timeout, ct, out _, createSocket: NoIpv6));

        Assert.Equal(IPAddress.Loopback, connectedTo);
        Assert.Equal(TlsFailureKind.ConnectFailed, ex.Kind);
    }

    /// <summary>Verifies that an invalid target fails with the other kind.</summary>
    [Fact]
    public async Task ScanAsync_InvalidTarget_KindIsOther()
    {
        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(""));

        Assert.Equal(TlsFailureKind.Other, ex.Kind);
    }

    /// <summary>Verifies that the error for a plain HTTP port says that it doesn't speak TLS.</summary>
    [Fact]
    public async Task PlainHttpPort_IsExplained()
    {
        using var server = new PlainTcpServer();

        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync(server.Target));

        Assert.Contains("TLS", ex.Message);
    }

    /// <summary>Verifies that cancelling stops a stalled handshake promptly, without waiting for the timeout.</summary>
    [Fact]
    public async Task Cancellation_StopsAStalledHandshakePromptly()
    {
        // A server that accepts the TCP connection but never answers the TLS ClientHello.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        var started = System.Diagnostics.Stopwatch.StartNew();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new TlsScanner(Pki.TrustStore()).ScanAsync(
            new TlsScanRequest { Target = $"127.0.0.1:{port}", ProbeProtocolVersions = false, Timeout = TimeSpan.FromSeconds(30) }, cts.Token));

        Assert.True(started.Elapsed < TimeSpan.FromSeconds(10), $"Cancellation took {started.Elapsed}");
    }

    /// <summary>
    /// Verifies that a host name that doesn't resolve throws <see cref="TlsScanException"/> saying so.
    /// </summary>
    [Fact]
    public async Task UnresolvableHost_ThrowsFriendlyError()
    {
        var ex = await Assert.ThrowsAsync<TlsScanException>(() => ScanAsync("no-such-host.invalid"));

        Assert.Contains("resolve", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Verifies that version probes the server doesn't answer are "not tested", not "not supported", and that the
    /// version the scan itself negotiated counts as supported.
    /// </summary>
    [Fact]
    public async Task UnansweredProbes_AreNotTested_AndTheNegotiatedVersionIsSupported()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var proxy = new FirstConnectionOnlyProxy(server.Port, closeOthers: false);

        var result = await new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest { Target = proxy.Target, Timeout = TimeSpan.FromSeconds(1) },
            TestContext.Current.CancellationToken);

        Assert.Equal("TLSv1.3", result.Protocol);
        Assert.Equal(ProtocolState.Supported, result.Protocols.Single(p => p.Name == "TLS 1.3").State);
        Assert.All(result.Protocols.Where(p => p.Name != "TLS 1.3"), p => Assert.Equal(ProtocolState.NotTested, p.State));
        Assert.Equal("The server did not answer in time", result.Protocols.Single(p => p.Name == "TLS 1.2").Note);
        Assert.DoesNotContain(result.ConnectionFindings, f => f.Code is FindingCode.NoModernProtocol or FindingCode.Tls13NotSupported);
    }

    /// <summary>
    /// Verifies that a probe the server answers by closing the connection, as IIS does for a disabled version, is "not
    /// supported", with a note saying so.
    /// </summary>
    [Fact]
    public async Task ProbesClosedByTheServer_AreNotSupported_WithANote()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var proxy = new FirstConnectionOnlyProxy(server.Port, closeOthers: true);

        var result = await ScanAsync(proxy.Target, probe: true);

        var tls12 = result.Protocols.Single(p => p.Name == "TLS 1.2");
        Assert.Equal(ProtocolState.NotSupported, tls12.State);
        Assert.Equal("The server closed the connection", tls12.Note);
        Assert.DoesNotContain(result.ConnectionFindings, f => f.Code == FindingCode.NoModernProtocol);
    }

    /// <summary>
    /// Verifies that a server that keeps sending a few bytes, so no single read times out, can't hold a scan open past
    /// its overall deadline, which is set by default.
    /// </summary>
    [Fact]
    public async Task TricklingServer_IsStoppedByTheOverallDeadline()
    {
        Assert.NotNull(new TlsScanRequest { Target = "example.com" }.OverallTimeout);
        using var server = new TricklingServer(TricklingServer.TlsRecordStart);

        var scan = new TlsScanner(Pki.TrustStore()).ScanAsync(new TlsScanRequest
        {
            Target = server.Target,
            Timeout = TimeSpan.FromSeconds(5),
            OverallTimeout = TimeSpan.FromSeconds(1),
        }, TestContext.Current.CancellationToken);

        var error = await Assert.ThrowsAsync<TlsScanException>(() => scan.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken));
        Assert.Contains("overall deadline of 1 seconds", error.Message);
    }
}
