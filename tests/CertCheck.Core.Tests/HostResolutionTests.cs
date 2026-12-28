using System.Net;
using System.Net.Sockets;
using System.Text;
using CertCheck.Core.Dns;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests that every connection CertCheck makes resolves host names with its own DNS client, not the operating
/// system's.
/// </summary>
public sealed class HostResolutionTests : IDisposable
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The DNS server with the test host names, which the operating system's resolver doesn't know.</summary>
    private readonly TestDnsServer _dns = new(new TestZone()
        .A("www.example.test", "127.0.0.1")
        .Aaaa("www.example.test", "::1")
        .A("intranet.corp.test", "127.0.0.1")
        .Aaaa("v6only.example.test", "::1"));

    /// <summary>Stops the test DNS server.</summary>
    public void Dispose() => _dns.Dispose();

    /// <summary>Creates a resolver that queries the test DNS server.</summary>
    private async Task<IDnsResolver> Resolver() =>
        await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);

    /// <summary>
    /// Verifies that host names are normalized and resolved with the given resolver, IPv4 addresses before IPv6, with
    /// one query per record type.
    /// </summary>
    [Fact]
    public async Task ResolveHost_UsesTheResolverAndPrefersIpv4()
    {
        var resolver = await Resolver();
        Assert.Equal([IPAddress.Loopback, IPAddress.IPv6Loopback], await resolver.ResolveHostAsync("WWW.example.test.", Ct, searchSuffixes: []));
        Assert.Equal([IPAddress.IPv6Loopback], await resolver.ResolveHostAsync("v6only.example.test", Ct, searchSuffixes: []));
        Assert.Equal(1, _dns.QueryCount("www.example.test", DnsRecordType.A));
    }

    /// <summary>
    /// Verifies that IP addresses, bracketed IPv6 addresses, localhost and names under localhost resolve without DNS
    /// queries.
    /// </summary>
    [Fact]
    public async Task ResolveHost_AddressesAndLocalhostDontNeedDns()
    {
        var resolver = await Resolver();
        Assert.Equal([IPAddress.Parse("192.0.2.1")], await resolver.ResolveHostAsync("192.0.2.1", Ct));
        Assert.Equal([IPAddress.Parse("2001:db8::1")], await resolver.ResolveHostAsync("[2001:db8::1]", Ct));
        Assert.Equal([IPAddress.Loopback, IPAddress.IPv6Loopback], await resolver.ResolveHostAsync("localhost", Ct));
        Assert.Equal([IPAddress.Loopback, IPAddress.IPv6Loopback], await resolver.ResolveHostAsync("app.localhost", Ct));
        Assert.Empty(_dns.Queries);
    }

    /// <summary>
    /// Verifies that a name without dots is tried with each search suffix in turn, while a name with dots is used as it
    /// is.
    /// </summary>
    [Fact]
    public async Task ResolveHost_TriesSearchSuffixesForShortNames()
    {
        var resolver = await Resolver();
        Assert.Equal([IPAddress.Loopback], await resolver.ResolveHostAsync("intranet", Ct, searchSuffixes: ["other.test", "corp.test"]));
        Assert.Equal(1, _dns.QueryCount("intranet.other.test", DnsRecordType.A));
        Assert.Equal(1, _dns.QueryCount("intranet.corp.test", DnsRecordType.A));
        Assert.Equal(0, _dns.QueryCount("intranet", DnsRecordType.A));

        // Names with dots are used as they are.
        await Assert.ThrowsAsync<HostResolutionException>(() => resolver.ResolveHostAsync("intranet.missing", Ct, searchSuffixes: ["corp.test"]));
        Assert.Equal(0, _dns.QueryCount("intranet.missing.corp.test", DnsRecordType.A));
    }

    /// <summary>
    /// Verifies that a failed resolution throws <see cref="HostResolutionException"/> naming the host, the response
    /// code and the DNS server, or saying why the name is invalid.
    /// </summary>
    [Fact]
    public async Task ResolveHost_ExplainsFailures()
    {
        var resolver = await Resolver();
        var missing = await Assert.ThrowsAsync<HostResolutionException>(() => resolver.ResolveHostAsync("nothing.example.test", Ct, searchSuffixes: []));
        Assert.Equal("nothing.example.test", missing.Host);
        Assert.StartsWith("Could not resolve nothing.example.test: NXDOMAIN", missing.Message);
        Assert.Contains(_dns.Address, missing.Reason);

        var invalid = await Assert.ThrowsAsync<HostResolutionException>(() => resolver.ResolveHostAsync("bad name", Ct));
        Assert.Contains("aren't allowed", invalid.Reason);
    }

    /// <summary>
    /// Verifies that the system resolver picks up changed DNS servers after its refresh interval, and gives a network
    /// error when none are configured.
    /// </summary>
    [Fact]
    public async Task SystemResolver_FollowsConfigurationChanges()
    {
        using var other = new TestDnsServer(new TestZone().A("www.example.test", "192.0.2.99"));
        var time = new ManualTime();
        IReadOnlyList<IPEndPoint> servers = [new(IPAddress.Loopback, _dns.Port)];
        var resolver = new SystemDnsResolver(new DnsResolverOptions { Timeout = TimeSpan.FromSeconds(2) }, () => servers, time);

        Assert.Equal("127.0.0.1", (await resolver.QueryAsync("www.example.test", DnsRecordType.A, Ct)).Answers[0].Data);
        Assert.Equal($"System resolver (127.0.0.1:{_dns.Port})", resolver.ServerDescription);

        // A VPN connects: picked up after the refresh interval.
        servers = [new(IPAddress.Loopback, other.Port)];
        Assert.Equal("127.0.0.1", (await resolver.QueryAsync("www.example.test", DnsRecordType.A, Ct)).Answers[0].Data);
        time.Advance(SystemDnsResolver.RefreshInterval);
        Assert.Equal("192.0.2.99", (await resolver.QueryAsync("www.example.test", DnsRecordType.A, Ct)).Answers[0].Data);

        servers = [];
        time.Advance(SystemDnsResolver.RefreshInterval);
        var none = await resolver.QueryAsync("www.example.test", DnsRecordType.A, Ct);
        Assert.Equal(DnsResponseStatus.NetworkError, none.Status);
        Assert.Contains("No DNS servers are configured", none.Error);
    }

    /// <summary>
    /// Verifies that the HTTP handler resolves host names with CertCheck's resolver, and a name that doesn't resolve
    /// fails the request.
    /// </summary>
    [Fact]
    public async Task HttpHandler_ResolvesWithTheInternalClient()
    {
        using var server = new TestHttpServer().Map("/", TestHttpResponse.Ok("resolved internally"));
        using var client = new HttpClient(DnsHttpHandler.Create(await Resolver()));

        // www.example.test only exists in the test DNS server, so this works only if HttpClient asks it.
        Assert.Equal("resolved internally", await client.GetStringAsync(server.Url("www.example.test"), Ct));
        Assert.True(_dns.QueryCount("www.example.test", DnsRecordType.A) > 0);

        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(server.Url("nothing.example.test"), Ct));
        Assert.Contains("Could not resolve nothing.example.test", error.Message);
    }

    /// <summary>Verifies that the HTTP handler connects to the next address when one refuses the connection.</summary>
    [Fact]
    public async Task HttpHandler_TriesTheNextAddressWhenOneRefuses()
    {
        // The first address refuses the connection (the server listens on 127.0.0.1 only); the second one works.
        using var server = new TestHttpServer().Map("/", TestHttpResponse.Ok("second address"));
        _dns.Zone.A("dual.example.test", "127.0.0.2").A("dual.example.test", "127.0.0.1");
        using var client = new HttpClient(DnsHttpHandler.Create(await Resolver()));
        Assert.Equal("second address", await client.GetStringAsync(server.Url("dual.example.test"), Ct));
    }

    /// <summary>
    /// Verifies that the HTTP handler uses the system proxy with the user's default credentials, decompresses responses
    /// and connects through its own callback.
    /// </summary>
    [Fact]
    public void HttpHandler_AnswersProxyChallengesWithTheUsersCredentials()
    {
        // An authenticating proxy (407 Negotiate / NTLM) is only answered when DefaultProxyCredentials is set. The
        // handler is used for AIA downloads, OCSP / CRL requests, Mozilla's root list and CCADB's CAA identifiers.
        using var handler = DnsHttpHandler.Create();

        Assert.True(handler.UseProxy);
        Assert.Null(handler.Proxy);
        Assert.Same(CredentialCache.DefaultCredentials, handler.DefaultProxyCredentials);
        Assert.Equal(DecompressionMethods.All, handler.AutomaticDecompression);
        Assert.NotNull(handler.ConnectCallback);
    }

    /// <summary>
    /// Verifies that AIA certificate downloads and CRL requests resolve host names with CertCheck's resolver.
    /// </summary>
    [Fact]
    public async Task AiaDownloads_AndRevocationRequests_UseTheInternalClient()
    {
        using var server = new TestHttpServer()
            .Map("/issuing.crt", new TestHttpResponse(200, "OK", [new("Content-Type", "application/x-pem-file")], Pki.Intermediate.CertPem))
            .Map("/issuing.crl", new TestHttpResponse(200, "OK", [new("Content-Type", "application/pkix-crl")], "crl-bytes"));
        var resolver = await Resolver();

        using var downloader = new HttpAiaDownloader(resolver: resolver);
        var certificate = await downloader.DownloadAsync(new Uri(server.Url("www.example.test", "/issuing.crt")), Ct);
        Assert.Equal(Pki.Intermediate.CertPem, Encoding.UTF8.GetString(certificate));

        using var transport = new HttpRevocationTransport(resolver);
        var crl = await transport.GetCrlAsync(new Uri(server.Url("www.example.test", "/issuing.crl")), Ct);
        Assert.Equal("crl-bytes", Encoding.UTF8.GetString(crl));

        await Assert.ThrowsAsync<HttpRequestException>(() => downloader.DownloadAsync(new Uri(server.Url("nothing.example.test", "/issuing.crt")), Ct));
    }

    /// <summary>
    /// Verifies that the TLS scanner resolves its target with CertCheck's resolver, and a name that doesn't resolve
    /// throws <see cref="TlsScanException"/>.
    /// </summary>
    [Fact]
    public async Task TlsScanner_ResolvesTargetsWithTheInternalClient()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var scanner = new TlsScanner(Pki.TrustStore(), resolver: await Resolver());

        var result = await scanner.ScanAsync(new TlsScanRequest
        {
            Target = $"www.example.test:{server.Port}",
            ProbeProtocolVersions = false,
            Timeout = TimeSpan.FromSeconds(5),
        }, Ct);
        Assert.Equal("www.example.test", result.Host);
        Assert.Equal("127.0.0.1", result.RemoteAddress);
        Assert.Contains(result.Analysis.Findings, f => f.Code == FindingCode.HostnameMatch);

        var error = await Assert.ThrowsAsync<TlsScanException>(() => scanner.ScanAsync(new TlsScanRequest
        {
            Target = $"nothing.example.test:{server.Port}",
            ProbeProtocolVersions = false,
        }, Ct));
        Assert.StartsWith("Could not resolve nothing.example.test: NXDOMAIN", error.Message);
    }

    /// <summary>Verifies that the system's DNS search suffixes are returned as normalized domain names.</summary>
    [Fact]
    public void SystemSearchSuffixes_AreCleanDomainNames() =>
        Assert.All(HostResolution.SystemSearchSuffixes(), s => Assert.Equal(DnsNames.Normalize(s), s));

    /// <summary>
    /// Verifies that every name of a resolv.conf search list is used, in order, and that the last of several search and
    /// domain lines wins.
    /// </summary>
    [Theory]
    [InlineData("nameserver 192.0.2.1\nsearch Corp.example.test eu.example.test.\texample.test\n", "corp.example.test,eu.example.test,example.test")]
    [InlineData("search a.test b.test\r\nsearch c.test d.test\r\n", "c.test,d.test")]
    [InlineData("search a.test b.test\ndomain c.test\n", "c.test")]
    [InlineData("domain c.test\nsearch a.test b.test", "a.test,b.test")]
    [InlineData("# search a.test\n;domain b.test\nsearch\noptions ndots:1\n", "")]
    public void SystemSearchSuffixes_ReadsTheWholeSearchList(string resolvConf, string expected)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, resolvConf);

            // The computer's own DNS domain comes last, when it has one.
            var own = HostResolution.SystemSearchSuffixes(Path.Combine(path, "missing"));
            var suffixes = expected.Split(',', StringSplitOptions.RemoveEmptyEntries);
            Assert.Equal(suffixes.Union(own), HostResolution.SystemSearchSuffixes(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// Verifies that an address whose family this computer has no sockets for is skipped like one that doesn't answer,
    /// and named in the error when no address is left.
    /// </summary>
    [Fact]
    public async Task Connect_AddressFamilyNotSupported_TriesTheNextAddress()
    {
        static Socket WithoutIpv6(AddressFamily family) => family == AddressFamily.InterNetworkV6
            ? throw new SocketException((int)SocketError.AddressFamilyNotSupported)
            : new Socket(family, SocketType.Stream, ProtocolType.Tcp);
        var timeout = TimeSpan.FromSeconds(5);

        using var socket = await HostResolution.ConnectAsync([IPAddress.IPv6Loopback, IPAddress.Loopback], "www.example.test", _dns.Port, timeout, WithoutIpv6, Ct);
        Assert.Equal(IPAddress.Loopback, ((IPEndPoint)socket.RemoteEndPoint!).Address);

        var error = await Assert.ThrowsAsync<SocketException>(() =>
            HostResolution.ConnectAsync([IPAddress.IPv6Loopback, IPAddress.IPv6Any], "www.example.test", _dns.Port, timeout, WithoutIpv6, Ct));
        Assert.StartsWith("Could not connect to www.example.test", error.Message);
    }

    /// <summary>A clock whose timestamp moves only when advanced.</summary>
    private sealed class ManualTime : TimeProvider
    {
        private long _ticks = 1;

        /// <inheritdoc />
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        /// <inheritdoc />
        public override long GetTimestamp() => _ticks;

        /// <summary>Moves the timestamp forward by <paramref name="by"/>.</summary>
        public void Advance(TimeSpan by) => _ticks += by.Ticks;
    }
}
