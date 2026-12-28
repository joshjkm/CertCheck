using System.Globalization;
using System.Net;
using System.Text;
using CertCheck.Core.Dns;
using CertCheck.Core.Http;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="RedirectChecker"/> and <see cref="HttpProbe"/>: following HTTP redirects and checking each hop.
/// </summary>
public sealed class RedirectCheckerTests : IDisposable
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// The DNS server for the tests: www.example.test, example.test and other.example.test resolve to 127.0.0.1; the
    /// test PKI leaf is valid for the first two only.
    /// </summary>
    private readonly TestDnsServer _dns = new(new TestZone()
        .A("www.example.test", "127.0.0.1")
        .A("example.test", "127.0.0.1")
        .A("other.example.test", "127.0.0.1"));

    /// <summary>Stops the test DNS server.</summary>
    public void Dispose() => _dns.Dispose();

    /// <summary>Creates a resolver that queries the test DNS server.</summary>
    private async Task<IDnsResolver> Resolver() =>
        await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);

    /// <summary>
    /// Creates a redirect checker that resolves with the test DNS server and trusts <paramref name="trust"/>, by
    /// default the test PKI's trust store.
    /// </summary>
    private async Task<RedirectChecker> Checker(InMemoryTrustStore? trust = null) => new(await Resolver(), trust ?? Pki.TrustStore());

    /// <summary>
    /// Verifies that the probe reads the status, headers and body over plain HTTP and TLS, sends the request target and
    /// Host header as given, and truncates the body at the limit.
    /// </summary>
    [Fact]
    public async Task Probe_ReadsStatusHeadersAndBody_OverPlainHttpAndTls()
    {
        using var plain = new TestHttpServer().Map("/page", new TestHttpResponse(200, "OK", [new("X-Test", "yes")], "hello world", Chunked: true));
        using var tls = new TestHttpServer(Pki.Leaf, [Pki.Intermediate]).Map("/", TestHttpResponse.Ok("secure"));
        var probe = new HttpProbe(await Resolver(), Pki.TrustStore());

        var response = await probe.SendAsync(new HttpProbeRequest { Url = new Uri(plain.Url("www.example.test", "/page?x=1")), MaxBodyBytes = 1024 }, Ct);
        Assert.Equal(200, response.StatusCode);
        Assert.Equal("OK", response.ReasonPhrase);
        Assert.Equal("HTTP/1.1", response.HttpVersion);
        Assert.Equal("yes", response.Header("x-test"));
        Assert.Equal("hello world", Encoding.UTF8.GetString(response.Body!));
        Assert.Equal(IPAddress.Loopback, response.RemoteAddress);
        Assert.Null(response.Tls);
        var sent = Assert.Single(plain.Requests);
        Assert.Equal("/page?x=1", sent.Target);
        Assert.Equal($"www.example.test:{plain.Port}", sent.Host);

        var secure = await probe.SendAsync(new HttpProbeRequest { Url = new Uri(tls.Url("www.example.test")), MaxBodyBytes = 1024 }, Ct);
        Assert.Equal("secure", Encoding.UTF8.GetString(secure.Body!));
        Assert.NotNull(secure.Tls);
        Assert.StartsWith("TLSv1.", secure.Tls.Protocol);
        Assert.Equal(2, secure.Tls.ServedCertificates.Count);
        Assert.True(secure.Tls.CertificateValid);

        var truncated = await probe.SendAsync(new HttpProbeRequest { Url = new Uri(plain.Url("www.example.test", "/page")), MaxBodyBytes = 5 }, Ct);
        Assert.Equal("hello", Encoding.UTF8.GetString(truncated.Body!));
    }

    /// <summary>
    /// Verifies that a name that doesn't resolve and a failed TLS handshake throw <see cref="HttpProbeException"/>
    /// saying why.
    /// </summary>
    [Fact]
    public async Task Probe_ReportsResolutionAndConnectionFailures()
    {
        var probe = new HttpProbe(await Resolver(), Pki.TrustStore());
        var unresolved = await Assert.ThrowsAsync<HttpProbeException>(() => probe.SendAsync(new HttpProbeRequest { Url = new Uri("http://missing.example.test/") }, Ct));
        Assert.Contains("Could not resolve missing.example.test", unresolved.Message);
        Assert.Contains("NXDOMAIN", unresolved.Message);

        using var plainServer = new TestHttpServer();
        var notTls = await Assert.ThrowsAsync<HttpProbeException>(() => probe.SendAsync(
            new HttpProbeRequest { Url = new Uri($"https://www.example.test:{plainServer.Port}/") }, Ct));
        Assert.Contains("TLS handshake with www.example.test failed", notTls.Message);
    }

    /// <summary>
    /// Verifies that a permanent redirect from HTTP to the expected HTTPS URL, with HSTS and a valid certificate, gives
    /// only positive findings and appears in the text report.
    /// </summary>
    [Fact]
    public async Task HttpToHttpsRedirect_IsValidated()
    {
        using var https = new TestHttpServer(Pki.Leaf, [Pki.Intermediate])
            .Map("/new", TestHttpResponse.Ok(headers: new KeyValuePair<string, string>("Strict-Transport-Security", "max-age=31536000")));
        using var http = new TestHttpServer().Map("/old", TestHttpResponse.Redirect(301, https.Url("www.example.test", "/new")));
        var checker = await Checker();

        var result = await checker.CheckAsync(new RedirectCheckRequest
        {
            Url = http.Url("example.test", "/old"),
            ExpectedUrl = https.Url("www.example.test", "/new"),
        }, Ct);

        Assert.Equal(2, result.Hops.Count);
        Assert.Equal(1, result.RedirectCount);
        Assert.Equal(301, result.Hops[0].Response!.StatusCode);
        Assert.Equal(https.Url("www.example.test", "/new"), result.Hops[0].Location);
        Assert.Equal(200, result.FinalStatus);
        Assert.True(result.Hops[1].Tls!.CertificateValid);

        var all = result.AllFindings.ToList();
        Assert.DoesNotContain(all, f => f.Severity >= Severity.Warning);
        Assert.Contains(all, f => f.Code == FindingCode.RedirectPermanent);
        Assert.Contains(all, f => f.Code == FindingCode.RedirectToHttps);
        Assert.Contains(all, f => f.Code == FindingCode.RedirectExpectedMatch);
        Assert.Contains(all, f => f.Code == FindingCode.HstsEnabled);
        Assert.Contains(all, f => f.Code == FindingCode.HttpsCertificateValid);
        Assert.Contains("1. GET http://example.test", RedirectChecker.ToText(result));
    }

    /// <summary>
    /// Verifies that "connect to" sends every request to the given address with the original Host header, without
    /// querying DNS for the host.
    /// </summary>
    [Fact]
    public async Task ConnectTo_BypassesDnsForTheRequestedHostOnly()
    {
        using var http = new TestHttpServer().Map("/", TestHttpResponse.Redirect(302, "/landing")).Map("/landing", TestHttpResponse.Ok());
        var checker = await Checker();

        // new-site.example.test isn't in DNS at all; "connect to" sends the requests to the test server anyway.
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = http.Url("new-site.example.test"), ConnectTo = "127.0.0.1" }, Ct);

        Assert.Equal(2, result.Hops.Count);
        Assert.All(result.Hops, h => Assert.True(h.UsedConnectTo));
        Assert.All(http.Requests, r => Assert.Equal($"new-site.example.test:{http.Port}", r.Host));
        Assert.Equal("/landing", result.FinalUrl.AbsolutePath);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.RedirectConnectTo);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.RedirectTemporary && f.Severity == Severity.Info);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.RedirectInsecureDestination && f.Severity == Severity.Warning);
        Assert.Equal(0, _dns.QueryCount("new-site.example.test", DnsRecordType.A));
    }

    /// <summary>
    /// Verifies that "connect to" accepts a host name, and throws <see cref="RedirectCheckException"/> for an address
    /// with a port or a name that doesn't resolve.
    /// </summary>
    [Fact]
    public async Task ConnectTo_AcceptsAHostNameButNotAPort()
    {
        using var http = new TestHttpServer().Map("/", TestHttpResponse.Ok());
        var checker = await Checker();
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = http.Url("site.example.test"), ConnectTo = "other.example.test" }, Ct);
        Assert.Equal(200, result.FinalStatus);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.RedirectMissing);

        await Assert.ThrowsAsync<RedirectCheckException>(() => checker.CheckAsync(new RedirectCheckRequest { Url = http.Url(), ConnectTo = "127.0.0.1:8080" }, Ct));
        await Assert.ThrowsAsync<RedirectCheckException>(() => checker.CheckAsync(new RedirectCheckRequest { Url = http.Url(), ConnectTo = "nowhere.example.test" }, Ct));
    }

    /// <summary>
    /// Verifies that certificate problems, here a name mismatch and a missing intermediate, are reported as errors on
    /// the hop.
    /// </summary>
    [Fact]
    public async Task CertificateProblems_AreReportedForTheHop()
    {
        // Missing intermediate, and other.example.test isn't on the certificate.
        using var https = new TestHttpServer(Pki.Leaf).Map("/", TestHttpResponse.Ok());
        var checker = await Checker();
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = https.Url("other.example.test") }, Ct);

        var hop = Assert.Single(result.Hops);
        Assert.False(hop.Tls!.CertificateValid);
        Assert.Equal(Severity.Error, hop.Severity);
        Assert.Contains(hop.Findings, f => f.Code == FindingCode.HostnameMismatch && f.Title.EndsWith("(other.example.test)", StringComparison.Ordinal));
        Assert.Contains(hop.Findings, f => f.Code == FindingCode.MissingIntermediate);
        Assert.DoesNotContain(hop.Findings, f => f.Code == FindingCode.HttpsCertificateValid);
    }

    /// <summary>
    /// Verifies that a redirect loop, a redirect without a Location header, a downgrade from HTTPS to HTTP, an error at
    /// the destination and an unexpected destination are each reported.
    /// </summary>
    [Fact]
    public async Task Downgrade_Loop_MissingLocation_AndErrors_AreReported()
    {
        using var http = new TestHttpServer()
            .Map("/a", TestHttpResponse.Redirect(301, "/b"))
            .Map("/b", TestHttpResponse.Redirect(301, "/a"))
            .Map("/nolocation", new TestHttpResponse(302, "Found", []))
            .Map("/gone", TestHttpResponse.Redirect(308, "/missing"));
        using var https = new TestHttpServer(Pki.Leaf, [Pki.Intermediate]).Map("/", TestHttpResponse.Redirect(301, http.Url("www.example.test", "/gone")));
        var checker = await Checker();

        var loop = await checker.CheckAsync(new RedirectCheckRequest { Url = http.Url("www.example.test", "/a") }, Ct);
        Assert.Contains(loop.Findings, f => f.Code == FindingCode.RedirectLoop);
        Assert.Equal(2, loop.Hops.Count);

        var noLocation = await checker.CheckAsync(new RedirectCheckRequest { Url = http.Url("www.example.test", "/nolocation") }, Ct);
        Assert.Contains(noLocation.AllFindings, f => f.Code == FindingCode.RedirectNoLocation && f.Severity == Severity.Error);

        var downgrade = await checker.CheckAsync(new RedirectCheckRequest
        {
            Url = https.Url("www.example.test"),
            ExpectedUrl = "www.example.test/elsewhere",
        }, Ct);
        Assert.Equal(3, downgrade.Hops.Count);
        Assert.Contains(downgrade.Findings, f => f.Code == FindingCode.RedirectDowngrade);
        Assert.Contains(downgrade.Findings, f => f.Code == FindingCode.RedirectDestinationError && f.Title.Contains("404"));
        var mismatch = Assert.Single(downgrade.Findings, f => f.Code == FindingCode.RedirectExpectedMismatch);
        Assert.Contains("www.example.test/elsewhere", mismatch.Detail);
    }

    /// <summary>
    /// Verifies that following stops after the maximum number of redirects, reporting too many redirects and a long
    /// chain.
    /// </summary>
    [Fact]
    public async Task TooManyRedirects_StopAtTheLimit()
    {
        using var http = new TestHttpServer();
        http.Routes["*"] = r => TestHttpResponse.Redirect(302, "/r" + (int.Parse(r.Target.Length > 2 ? r.Target[2..] : "0", CultureInfo.InvariantCulture) + 1));
        var checker = await Checker();
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = http.Url("www.example.test", "/r0"), MaxRedirects = 3 }, Ct);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.RedirectTooMany);
        Assert.Equal(4, result.Hops.Count);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.RedirectLongChain);
    }

    /// <summary>Verifies that a server that never answers is reported as a failed request that timed out.</summary>
    [Fact]
    public async Task Timeout_IsReportedAsAFailedRequest()
    {
        using var http = new TestHttpServer { Hang = true };
        var checker = await Checker();
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = http.Url("www.example.test"), Timeout = TimeSpan.FromMilliseconds(500) }, Ct);
        var hop = Assert.Single(result.Hops);
        Assert.Contains("Timed out", hop.Error);
        Assert.Contains(hop.Findings, f => f.Code == FindingCode.HttpRequestFailed);
    }

    /// <summary>
    /// Verifies that a URL without a scheme gets http://, and the host is lowercased with a root path added.
    /// </summary>
    [Theory]
    [InlineData("example.com/path", "http://example.com/path")]
    [InlineData("https://Example.com", "https://example.com/")]
    public void ParseUrl_AddsSchemeAndNormalizes(string input, string expected) => Assert.Equal(expected, RedirectChecker.ParseUrl(input).ToString());

    /// <summary>
    /// Verifies that empty input, a scheme other than HTTP or HTTPS and a URL without a host throw
    /// <see cref="RedirectCheckException"/>.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("ftp://example.com/")]
    [InlineData("http://")]
    public void ParseUrl_RejectsInvalidUrls(string input) => Assert.Throws<RedirectCheckException>(() => RedirectChecker.ParseUrl(input));

    /// <summary>
    /// Verifies that URL comparison ignores the fragment, the host's letter case and a missing root slash, but not the
    /// path's letter case or, unless told to, the scheme.
    /// </summary>
    [Fact]
    public void SameUrl_IgnoresFragmentAndTrailingRootSlash()
    {
        Assert.True(RedirectChecker.SameUrl(new Uri("https://www.example.com"), new Uri("https://WWW.example.com/#top")));
        Assert.False(RedirectChecker.SameUrl(new Uri("https://www.example.com/a"), new Uri("https://www.example.com/A")));
        Assert.False(RedirectChecker.SameUrl(new Uri("https://www.example.com/"), new Uri("http://www.example.com/")));
        Assert.True(RedirectChecker.SameUrl(new Uri("https://www.example.com/"), new Uri("http://www.example.com/"), compareScheme: false));
    }

    /// <summary>
    /// Verifies that "://" inside the path, query or fragment is not taken for the URL's own scheme.
    /// </summary>
    [Theory]
    [InlineData("example.com/login?next=https://other.example/", "http://example.com/login?next=https://other.example/")]
    [InlineData("example.com?next=https://other.example/", "http://example.com/?next=https://other.example/")]
    [InlineData("example.com:8080/https://other.example/", "http://example.com:8080/https://other.example/")]
    public void ParseUrl_SchemeInsideTheQueryOrPath_StillAddsAScheme(string input, string expected) =>
        Assert.Equal(expected, RedirectChecker.ParseUrl(input).AbsoluteUri);

    /// <summary>
    /// Verifies that an expected URL without a scheme is compared without scheme and port, also when its query contains
    /// a URL.
    /// </summary>
    [Fact]
    public async Task ExpectedUrl_WithoutSchemeButUrlInTheQuery_ComparesHostPathAndQuery()
    {
        using var http = new TestHttpServer().Map("/login", TestHttpResponse.Ok());
        var checker = await Checker();
        var result = await checker.CheckAsync(new RedirectCheckRequest
        {
            Url = http.Url("www.example.test", "/login?next=https://other.example/"),
            ExpectedUrl = "www.example.test/login?next=https://other.example/",
        }, Ct);

        Assert.Contains(result.Findings, f => f.Code == FindingCode.RedirectExpectedMatch);
        Assert.DoesNotContain(result.Findings, f => f.Code == FindingCode.RedirectExpectedMismatch);
    }

    /// <summary>
    /// Verifies that a Location header with raw non-ASCII characters is read as UTF-8, as browsers do, or as Latin-1
    /// when it is not valid UTF-8, and that the redirect is followed to the right path.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Location_WithRawNonAsciiCharacters_IsFollowed(bool utf8)
    {
        // The test server writes headers as Latin-1, so each character here is one byte on the wire.
        var location = utf8 ? Encoding.Latin1.GetString(Encoding.UTF8.GetBytes("/münchen")) : "/münchen";
        using var http = new TestHttpServer().Map("/start", TestHttpResponse.Redirect(301, location)).Map("/m%C3%BCnchen", TestHttpResponse.Ok());
        var checker = await Checker();
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = http.Url("www.example.test", "/start") }, Ct);

        Assert.Equal("/münchen", result.Hops[0].Location);
        Assert.Equal("/m%C3%BCnchen", http.Requests.Last().Target);
        Assert.Equal(200, result.FinalStatus);
    }

    /// <summary>
    /// Verifies that HSTS counts as enabled only with one valid max-age above zero: max-age=0 turns it off, and browsers
    /// ignore a header whose max-age is missing, repeated or not a number.
    /// </summary>
    [Theory]
    [InlineData("max-age=31536000; includeSubDomains; preload", FindingCode.HstsEnabled, Severity.Ok)]
    [InlineData("includeSubDomains; MAX-AGE = \"600\"", FindingCode.HstsEnabled, Severity.Ok)]
    [InlineData("max-age=99999999999999999999999", FindingCode.HstsEnabled, Severity.Ok)]
    [InlineData("max-age=0", FindingCode.HstsDisabled, Severity.Info)]
    [InlineData("max-age=\"0\"; includeSubDomains", FindingCode.HstsDisabled, Severity.Info)]
    [InlineData("includeSubDomains", FindingCode.HstsInvalid, Severity.Warning)]
    [InlineData("max-age=", FindingCode.HstsInvalid, Severity.Warning)]
    [InlineData("max-age=-1", FindingCode.HstsInvalid, Severity.Warning)]
    [InlineData("max-age=1 year", FindingCode.HstsInvalid, Severity.Warning)]
    [InlineData("max-age=600; max-age=0", FindingCode.HstsInvalid, Severity.Warning)]
    [InlineData("", FindingCode.HstsInvalid, Severity.Warning)]
    public async Task Hsts_IsJudgedByItsMaxAge(string header, FindingCode code, Severity severity)
    {
        using var https = new TestHttpServer(Pki.Leaf, [Pki.Intermediate])
            .Map("/", TestHttpResponse.Ok(headers: new KeyValuePair<string, string>("Strict-Transport-Security", header)));
        var checker = await Checker();
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = https.Url("www.example.test") }, Ct);

        var finding = Assert.Single(result.Findings, f => f.Code is FindingCode.HstsEnabled or FindingCode.HstsDisabled or FindingCode.HstsInvalid or FindingCode.HstsMissing);
        Assert.Equal(code, finding.Code);
        Assert.Equal(severity, finding.Severity);
    }

    /// <summary>
    /// Verifies that the certificate finding doesn't call a chain trusted when its root is only in Mozilla's list and not
    /// trusted on this computer.
    /// </summary>
    [Fact]
    public async Task CertificateValid_RootNotTrustedHere_DoesNotClaimATrustedChain()
    {
        using var https = new TestHttpServer(Pki.Leaf, [Pki.Intermediate]).Map("/", TestHttpResponse.Ok());
        using var store = InMemoryTrustStore.Empty;
        store.UsePublicRoots(TestBundles.List(Pki.Root));
        var checker = await Checker(store);
        var result = await checker.CheckAsync(new RedirectCheckRequest { Url = https.Url("www.example.test") }, Ct);

        var findings = Assert.Single(result.Hops).Findings;
        Assert.Contains(findings, f => f.Code == FindingCode.RootNotTrusted && f.Severity == Severity.Warning);
        var valid = Assert.Single(findings, f => f.Code == FindingCode.HttpsCertificateValid);
        Assert.DoesNotContain("trusted and complete", valid.Detail);
        Assert.Contains("not trusted on this computer", valid.Detail);
    }

    /// <summary>Sends a request to a server that answers with exactly <paramref name="response"/>.</summary>
    private async Task<HttpProbeResult> ProbeRaw(string response)
    {
        using var server = new FixedResponseServer(Encoding.Latin1.GetBytes(response));
        return await new HttpProbe(await Resolver(), Pki.TrustStore()).SendAsync(
            new HttpProbeRequest { Url = new Uri($"http://www.example.test:{server.Port}/"), MaxBodyBytes = 1024 }, Ct);
    }

    /// <summary>
    /// Verifies that lines ending in a bare LF are read like those ending in CRLF, in the headers, after an interim
    /// response and around chunks, as browsers do (RFC 9112 §2.2).
    /// </summary>
    [Theory]
    [InlineData("HTTP/1.1 301 Moved\nLocation: /new\nContent-Length: 4\n\nbody")]
    [InlineData("HTTP/1.1 301 Moved\r\nLocation: /new\nContent-Length: 4\n\r\nbody")]
    [InlineData("HTTP/1.1 301 Moved\nLocation: /new\r\n\nbody")]
    [InlineData("HTTP/1.1 100 Continue\n\nHTTP/1.1 301 Moved\nLocation: /new\n\nbody")]
    [InlineData("HTTP/1.1 301 Moved\nLocation: /new\nTransfer-Encoding: chunked\n\n2\nbo\n2\ndy\n0\n\n")]
    public async Task Probe_LinesEndingInABareLf_AreRead(string response)
    {
        var result = await ProbeRaw(response);

        Assert.Equal((301, "Moved"), (result.StatusCode, result.ReasonPhrase));
        Assert.Equal("/new", result.Header("Location"));
        Assert.Equal("body", Encoding.ASCII.GetString(result.Body!));
    }

    /// <summary>
    /// Verifies that interim responses are skipped up to a limit, so a server can't send them for ever.
    /// </summary>
    [Fact]
    public async Task Probe_InterimResponses_AreLimited()
    {
        static string Interim(int count) =>
            string.Concat(Enumerable.Repeat($"HTTP/1.1 103 Early Hints\r\nX-Hint: {new string('x', 5_000)}\r\n\r\n", count)) + "HTTP/1.1 200 OK\r\n\r\nbody";

        var result = await ProbeRaw(Interim(20));
        var error = await Assert.ThrowsAsync<HttpProbeException>(() => ProbeRaw(Interim(21)));

        Assert.Equal((200, "body"), (result.StatusCode, Encoding.ASCII.GetString(result.Body!)));
        Assert.Contains("more than 20 interim (1xx) responses", error.Message);
        Assert.Equal(IPAddress.Loopback, error.RemoteAddress);
    }

    /// <summary>Verifies that the body starts right after the first blank line, even if it has blank lines itself.</summary>
    [Fact]
    public async Task Probe_BlankLinesInTheBody_StayInTheBody()
    {
        var result = await ProbeRaw("HTTP/1.1 200 OK\r\nX-Test: yes\r\n\r\n\n\none\n\ntwo\r\n\r\n");

        Assert.Equal("yes", result.Header("X-Test"));
        Assert.Equal("\n\none\n\ntwo\r\n\r\n", Encoding.ASCII.GetString(result.Body!));
    }

    /// <summary>
    /// Verifies that an answer that isn't HTTP, or whose headers are too large, is reported with the address it came from.
    /// </summary>
    [Theory]
    [InlineData(false, "did not answer with HTTP")]
    [InlineData(true, "larger than 64 KB")]
    public async Task Probe_UnusableAnswer_KeepsTheAddress(bool tooLarge, string message)
    {
        var error = await Assert.ThrowsAsync<HttpProbeException>(() => ProbeRaw(tooLarge ? "HTTP/1.1 200 OK\r\nX: " + new string('x', 70_000) : "SSH-2.0-test\r\n\r\n"));

        Assert.Contains(message, error.Message);
        Assert.Equal(IPAddress.Loopback, error.RemoteAddress);
    }

    /// <summary>
    /// Verifies that a response that never ends is stopped by the overall deadline: headers that trickle in, and 1xx
    /// responses without a final one.
    /// </summary>
    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nX-Slow: ")]
    [InlineData("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n")]
    public async Task Probe_ResponseThatNeverEnds_IsStoppedByTheOverallDeadline(string start)
    {
        using var server = new TricklingServer(Encoding.ASCII.GetBytes(start));
        var probe = new HttpProbe(await Resolver(), Pki.TrustStore());

        var request = probe.SendAsync(new HttpProbeRequest
        {
            Url = new Uri($"http://www.example.test:{server.Port}/"),
            Timeout = TimeSpan.FromSeconds(5),
            OverallTimeout = TimeSpan.FromSeconds(1),
        }, Ct);

        var error = await Assert.ThrowsAsync<HttpProbeException>(() => request.WaitAsync(TimeSpan.FromSeconds(20), Ct));
        Assert.Contains("within 1 seconds", error.Message);
        Assert.Equal(IPAddress.Loopback, error.RemoteAddress);
    }
}
