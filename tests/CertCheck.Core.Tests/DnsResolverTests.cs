using System.Net;
using System.Text;
using CertCheck.Core.Dns;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="DnsClientResolver"/>, <see cref="DnsServerAddress"/>, <see cref="DnsNames"/> and
/// <see cref="DnsLookup"/>.
/// </summary>
public sealed class DnsResolverTests
{
    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Creates a resolver that queries <paramref name="server"/> with a 2-second timeout and otherwise
    /// <paramref name="options"/>.
    /// </summary>
    private static Task<IDnsResolver> Resolver(TestDnsServer server, DnsResolverOptions? options = null) =>
        DnsClientResolver.CreateAsync((options ?? new DnsResolverOptions()) with { Server = server.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);

    /// <summary>
    /// Verifies that IPv4 and IPv6 server addresses, with or without a port and surrounding spaces, are parsed with
    /// port 53 by default.
    /// </summary>
    [Theory]
    [InlineData("8.8.8.8", "8.8.8.8", 53)]
    [InlineData(" 1.1.1.1:5353 ", "1.1.1.1", 5353)]
    [InlineData("2001:4860:4860::8888", "2001:4860:4860::8888", 53)]
    [InlineData("[2001:4860:4860::8888]:5300", "2001:4860:4860::8888", 5300)]
    public void ServerAddress_ParsesAddresses(string text, string address, int port)
    {
        var server = DnsServerAddress.Parse(text);
        Assert.False(server.IsSystem);
        Assert.Equal(IPAddress.Parse(address), server.EndPoint!.Address);
        Assert.Equal(port, server.EndPoint.Port);
    }

    /// <summary>
    /// Verifies that a server host name is parsed in lowercase without its trailing dot, with port 53 by default.
    /// </summary>
    [Theory]
    [InlineData("dns.google", "dns.google", 53)]
    [InlineData("NS1.Example.COM.:5353", "ns1.example.com", 5353)]
    public void ServerAddress_ParsesHostNames(string text, string host, int port)
    {
        var server = DnsServerAddress.Parse(text);
        Assert.Equal(host, server.HostName);
        Assert.Equal(port, server.Port);
    }

    /// <summary>Verifies that empty, blank, null and "System" input all mean the system resolver.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    [InlineData("System")]
    public void ServerAddress_EmptyMeansSystemResolver(string? text) => Assert.True(DnsServerAddress.Parse(text).IsSystem);

    /// <summary>
    /// Verifies that incomplete or out-of-range addresses, invalid ports, URLs and invalid host names throw
    /// <see cref="DnsInputException"/>.
    /// </summary>
    [Theory]
    [InlineData("8.8")]
    [InlineData("010.8.8.8")]
    [InlineData("8.8.8.8:0")]
    [InlineData("8.8.8.8:70000")]
    [InlineData("https://dns.google/dns-query")]
    [InlineData("[2001:db8::1")]
    [InlineData("bad name!")]
    [InlineData("999.1.1.1")]
    public void ServerAddress_RejectsInvalidInput(string text) => Assert.Throws<DnsInputException>(() => DnsServerAddress.Parse(text));

    /// <summary>
    /// Verifies that IPv4 addresses are accepted only in full dotted-decimal form, without leading zeros or hex, while
    /// IPv6 addresses are accepted.
    /// </summary>
    [Theory]
    [InlineData("192.0.2.1", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("2001:db8::1", true)]
    [InlineData("192.0.2", false)]
    [InlineData("12345", false)]
    [InlineData("010.0.0.1", false)]
    [InlineData("192.168.001.010", false)]
    [InlineData("0x0a.0.0.1", false)]
    public void TryParseAddress_AcceptsOnlyFullDecimalIpv4(string text, bool expected) =>
        Assert.Equal(expected, DnsServerAddress.TryParseAddress(text, out _));

    /// <summary>
    /// Verifies that a server's text is canonical: the default port omitted, IPv6 in lowercase and brackets, host names
    /// in lowercase.
    /// </summary>
    [Fact]
    public void ServerAddress_TextIsCanonical()
    {
        Assert.Equal("8.8.8.8", DnsServerAddress.Parse("8.8.8.8:53").Text);
        Assert.Equal("[2001:db8::1]:5353", DnsServerAddress.Parse("[2001:DB8::1]:5353").Text);
        Assert.Equal("dns.google", DnsServerAddress.Parse("DNS.Google").Text);
    }

    /// <summary>
    /// Verifies that names are normalized to lowercase without a trailing dot, with internationalized names converted
    /// to punycode.
    /// </summary>
    [Theory]
    [InlineData("Example.COM.", "example.com")]
    [InlineData("_dmarc.example.com", "_dmarc.example.com")]
    [InlineData("bücher.example", "xn--bcher-kva.example")]
    public void Normalize_ProducesWireNames(string input, string expected) => Assert.Equal(expected, DnsNames.Normalize(input));

    /// <summary>
    /// Verifies that empty names, empty labels and names with spaces throw <see cref="DnsInputException"/>.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("a..b")]
    [InlineData("has space.com")]
    public void Normalize_RejectsInvalidNames(string input) => Assert.Throws<DnsInputException>(() => DnsNames.Normalize(input));

    /// <summary>
    /// Verifies that reverse lookup names are built under in-addr.arpa for IPv4 and ip6.arpa, nibble by nibble, for
    /// IPv6.
    /// </summary>
    [Fact]
    public void ReverseName_ForIpv4AndIpv6()
    {
        Assert.Equal("10.2.0.192.in-addr.arpa", DnsNames.ReverseName(IPAddress.Parse("192.0.2.10")));
        Assert.Equal("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            DnsNames.ReverseName(IPAddress.Parse("2001:db8::1")));
    }

    /// <summary>
    /// Verifies that queries to the chosen server return A, MX and TXT records with their decoded data, and address
    /// resolution returns both IPv4 and IPv6.
    /// </summary>
    [Fact]
    public async Task Query_ReturnsRecordsFromTheChosenServer()
    {
        using var server = new TestDnsServer(new TestZone()
            .A("www.example.test", "192.0.2.10")
            .Aaaa("www.example.test", "2001:db8::10")
            .Mx("example.test", 10, "mail.example.test")
            .TxtStrings("example.test", "v=spf1 ", "mx -all"));
        var resolver = await Resolver(server);

        var a = await resolver.QueryAsync("www.example.test", DnsRecordType.A, Ct);
        Assert.Equal(DnsResponseStatus.NoError, a.Status);
        Assert.Equal("NOERROR", a.StatusText);
        Assert.True(a.Authoritative);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), Assert.Single(a.Answers).Address);
        Assert.Equal("www.example.test", a.Answers[0].Name);
        Assert.Equal("192.0.2.10", a.Answers[0].Data);
        Assert.Equal(server.Address, a.Server);

        var mx = Assert.Single((await resolver.QueryAsync("example.test", DnsRecordType.MX, Ct)).Answers);
        Assert.Equal(10, mx.Preference);
        Assert.Equal("mail.example.test", mx.Target);
        Assert.Equal("10 mail.example.test.", mx.Data);

        var txt = Assert.Single((await resolver.QueryAsync("example.test", DnsRecordType.TXT, Ct)).Answers);
        Assert.Equal("v=spf1 mx -all", txt.Text);
        Assert.Equal(["v=spf1 ", "mx -all"], txt.TextStrings);
        Assert.Equal("\"v=spf1 \" \"mx -all\"", txt.Data);

        var addresses = await resolver.ResolveAddressesAsync("www.example.test", Ct);
        Assert.Equal([IPAddress.Parse("192.0.2.10"), IPAddress.Parse("2001:db8::10")], addresses.Addresses);
    }

    /// <summary>
    /// Verifies that long TXT text with multi-byte characters is stored as strings of at most 255 bytes, as the test
    /// zone splits it, and read back whole.
    /// </summary>
    [Fact]
    public async Task Query_LongNonAsciiTxt_IsSplitByBytesAndReadBackWhole()
    {
        var text = "v=DKIM1; n=" + new string('é', 200);
        using var server = new TestDnsServer(new TestZone().Txt("example.test", text));
        var resolver = await Resolver(server);

        var txt = Assert.Single((await resolver.QueryAsync("example.test", DnsRecordType.TXT, Ct)).Answers);

        Assert.Equal(text, txt.Text);
        Assert.Equal(2, txt.TextStrings!.Count);
        Assert.All(txt.TextStrings, part => Assert.True(Encoding.UTF8.GetByteCount(part) <= 255));
    }

    /// <summary>
    /// Verifies that CNAME chains are followed and reported, a missing name is NXDOMAIN and a name without the type is
    /// NOERROR with no answers.
    /// </summary>
    [Fact]
    public async Task Query_FollowsAliasesAndReportsMissingNames()
    {
        using var server = new TestDnsServer(new TestZone()
            .Cname("www.example.test", "edge.cdn.test")
            .A("edge.cdn.test", "192.0.2.20"));
        var resolver = await Resolver(server);

        var a = await resolver.QueryAsync("www.example.test", DnsRecordType.A, Ct);
        Assert.Equal("edge.cdn.test", Assert.Single(a.AliasChain).Target);
        Assert.Equal(IPAddress.Parse("192.0.2.20"), Assert.Single(a.AnswersOf(DnsRecordType.A)).Address);

        var missing = await resolver.QueryAsync("nothing.example.test", DnsRecordType.A, Ct);
        Assert.Equal(DnsResponseStatus.NameError, missing.Status);
        Assert.Equal("NXDOMAIN", missing.StatusText);

        var noData = await resolver.QueryAsync("edge.cdn.test", DnsRecordType.MX, Ct);
        Assert.Equal(DnsResponseStatus.NoError, noData.Status);
        Assert.Empty(noData.Answers);
    }

    /// <summary>
    /// Verifies that SERVFAIL, REFUSED and an unanswered query are reported as statuses, the timeout saying there was
    /// no response.
    /// </summary>
    [Fact]
    public async Task Query_ReportsRefusedServerFailureAndTimeouts()
    {
        using var server = new TestDnsServer(new TestZone().Fail("broken.example.test", 2));
        var resolver = await Resolver(server);
        Assert.Equal(DnsResponseStatus.ServerFailure, (await resolver.QueryAsync("broken.example.test", DnsRecordType.A, Ct)).Status);

        server.Refuse = true;
        Assert.Equal(DnsResponseStatus.Refused, (await resolver.QueryAsync("anything.test", DnsRecordType.A, Ct)).Status);

        server.Silent = true;
        var timeout = await (await DnsClientResolver.CreateAsync(new DnsResolverOptions
        {
            Server = server.Address,
            Timeout = TimeSpan.FromMilliseconds(300),
            Retries = 0,
        }, Ct)).QueryAsync("anything.test", DnsRecordType.A, Ct);
        Assert.Equal(DnsResponseStatus.Timeout, timeout.Status);
        Assert.False(timeout.Responded);
        Assert.Contains("No response from 127.0.0.1", timeout.Error);
    }

    /// <summary>
    /// Verifies that cancelling a query while waiting for the answer throws <see cref="OperationCanceledException"/>
    /// instead of reporting a failure.
    /// </summary>
    [Fact]
    public async Task Query_CancelledWhileWaiting_IsACancellation_NotAFailure()
    {
        using var server = new TestDnsServer(new TestZone()) { Silent = true };
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions
        {
            Server = server.Address,
            Timeout = TimeSpan.FromSeconds(10),
            Retries = 0,
        }, Ct);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        cancel.CancelAfter(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => resolver.QueryAsync("anything.test", DnsRecordType.A, cancel.Token));
    }

    /// <summary>
    /// Verifies that a truncated UDP answer is retried over TCP, and that the resolver can be set to use TCP only.
    /// </summary>
    [Fact]
    public async Task Query_RetriesTruncatedAnswersOverTcp_AndCanUseTcpOnly()
    {
        using var server = new TestDnsServer(new TestZone().A("big.example.test", "192.0.2.30")) { TruncateUdp = true };
        var resolver = await Resolver(server);
        var response = await resolver.QueryAsync("big.example.test", DnsRecordType.A, Ct);
        Assert.Single(response.Answers);
        Assert.Contains(server.Queries, q => q.Transport == "udp");
        Assert.Contains(server.Queries, q => q.Transport == "tcp");

        server.TruncateUdp = false;
        server.Queries.Clear();
        var tcpOnly = await Resolver(server, new DnsResolverOptions { UseTcpOnly = true });
        Assert.Single((await tcpOnly.QueryAsync("big.example.test", DnsRecordType.A, Ct)).Answers);
        Assert.All(server.Queries, q => Assert.Equal("tcp", q.Transport));
    }

    /// <summary>
    /// Verifies that a UDP answer cut off in the middle of a record, with the truncated flag set, is retried over TCP.
    /// </summary>
    [Fact]
    public async Task Query_RetriesAnswersCutOffMidRecordOverTcp()
    {
        using var server = new TestDnsServer(new TestZone().A("big.example.test", "192.0.2.30")) { CutUdpAt = 55 };

        var response = await (await Resolver(server)).QueryAsync("big.example.test", DnsRecordType.A, Ct);

        Assert.True(response.Responded, response.Describe());
        Assert.Single(response.Answers);
        Assert.Contains(server.Queries, q => q.Transport == "tcp");
    }

    /// <summary>
    /// Verifies that the recursion desired flag is sent by default and not when recursion is turned off.
    /// </summary>
    [Fact]
    public async Task Query_SendsRecursionFlagAsConfigured()
    {
        using var server = new TestDnsServer(new TestZone().A("www.example.test", "192.0.2.10"));
        Assert.True((await (await Resolver(server)).QueryAsync("www.example.test", DnsRecordType.A, Ct)).RecursionDesired);
        Assert.False((await (await Resolver(server, new DnsResolverOptions { Recursion = false })).QueryAsync("www.example.test", DnsRecordType.A, Ct)).RecursionDesired);
    }

    /// <summary>
    /// Verifies that without a server the system resolver is used, when the machine has DNS servers configured.
    /// </summary>
    [Fact]
    public async Task CreateAsync_WithoutServer_UsesTheSystemResolver()
    {
        var servers = DnsClientResolver.SystemServers();
        Assert.SkipWhen(servers.Count == 0, "No DNS servers configured on this machine.");
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions(), Ct);
        Assert.StartsWith("System resolver (", resolver.ServerDescription);
    }

    /// <summary>
    /// Verifies that a lookup from a pasted URL explains each type's answers, reports the types whose answers differ on
    /// the comparison server and formats the text report.
    /// </summary>
    [Fact]
    public async Task Lookup_ExplainsAnswersAndComparesServers()
    {
        using var primary = new TestDnsServer(new TestZone()
            .A("www.example.test", "192.0.2.10")
            .Mx("www.example.test", 10, "mail.example.test"));
        using var other = new TestDnsServer(new TestZone()
            .A("www.example.test", "192.0.2.99")
            .Mx("www.example.test", 10, "mail.example.test"));
        var result = await DnsLookup.RunAsync(await Resolver(primary), new DnsLookupRequest
        {
            Name = "https://WWW.example.test/path",
            Types = [DnsRecordType.A, DnsRecordType.MX, DnsRecordType.TXT],
        }, await Resolver(other), cancellationToken: Ct);

        Assert.Equal("www.example.test", result.QueryName);
        Assert.Equal(3, result.Responses.Count);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnsAnswer && f.Title == "A: 1 record");
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnsNoRecords && f.Title == "TXT: no records");
        var differ = Assert.Single(result.Findings, f => f.Code == FindingCode.DnsAnswersDiffer);
        Assert.Contains("192.0.2.10", differ.Detail);
        Assert.Contains("192.0.2.99", differ.Detail);
        Assert.DoesNotContain("MX:", differ.Detail);

        var text = DnsLookup.ToText(result);
        Assert.Contains(";; ANSWER SECTION:", text);
        Assert.Contains("www.example.test.", text);
        Assert.Contains("IN A      192.0.2.10", text);
    }

    /// <summary>Verifies that looking up an IP address becomes a PTR lookup of its reverse name.</summary>
    [Fact]
    public async Task Lookup_IpAddressBecomesReverseLookup()
    {
        using var server = new TestDnsServer(new TestZone().Ptr("10.2.0.192.in-addr.arpa", "www.example.test"));
        var result = await DnsLookup.RunAsync(await Resolver(server), new DnsLookupRequest { Name = "192.0.2.10", Types = [DnsRecordType.A] }, cancellationToken: Ct);
        Assert.Equal("10.2.0.192.in-addr.arpa", result.QueryName);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), result.ReverseOf);
        Assert.Equal(DnsRecordType.PTR, Assert.Single(result.Responses).QueryType);
        Assert.Equal("www.example.test", result.Responses[0].Answers[0].Target);
    }

    /// <summary>
    /// Verifies that an IP address, alone or in a pasted URL or e-mail address, becomes a reverse name, and a host name
    /// or e-mail domain is extracted in lowercase.
    /// </summary>
    [Theory]
    [InlineData("192.0.2.10", "10.2.0.192.in-addr.arpa", "192.0.2.10")]
    [InlineData("https://192.0.2.10/", "10.2.0.192.in-addr.arpa", "192.0.2.10")]
    [InlineData("http://192.0.2.10:8080/path", "10.2.0.192.in-addr.arpa", "192.0.2.10")]
    [InlineData("https://[2001:db8::1]/", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", "2001:db8::1")]
    [InlineData("postmaster@[192.0.2.10]", "10.2.0.192.in-addr.arpa", "192.0.2.10")]
    [InlineData("https://WWW.example.test/path", "www.example.test", null)]
    [InlineData("someone@Example.TEST", "example.test", null)]
    public void Lookup_ParseName_PastedUrlOrAddressWithAnIp_IsAReverseLookup(string input, string name, string? reverseOf)
    {
        var (parsed, address) = DnsLookup.ParseName(input);

        Assert.Equal(name, parsed);
        Assert.Equal(reverseOf, address?.ToString());
    }

    /// <summary>
    /// Verifies that a lookup without recursion reports whether the server answered authoritatively, warning when it
    /// didn't.
    /// </summary>
    [Fact]
    public async Task Lookup_WithoutRecursion_ReportsWhetherTheServerIsAuthoritative()
    {
        using var server = new TestDnsServer(new TestZone().A("www.example.test", "192.0.2.10"));
        var options = new DnsResolverOptions { Recursion = false };
        var request = new DnsLookupRequest { Name = "www.example.test", Types = [DnsRecordType.A] };

        var result = await DnsLookup.RunAsync(await Resolver(server, options), request, recursionRequested: false, cancellationToken: Ct);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnsAuthoritative);

        server.Authoritative = false;
        result = await DnsLookup.RunAsync(await Resolver(server, options), request, recursionRequested: false, cancellationToken: Ct);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnsNotAuthoritative && f.Severity == Severity.Warning);
    }

    /// <summary>
    /// Verifies that CAA answers are decoded into flags, tag and value, with flag 128 marking a property critical.
    /// </summary>
    [Fact]
    public async Task Caa_RecordsCarryFlagsTagAndValue()
    {
        using var server = new TestDnsServer(new TestZone()
            .Caa("example.test", 0, "issue", "letsencrypt.org")
            .Caa("example.test", 128, "tbs", "x"));
        var response = await (await Resolver(server)).QueryAsync("example.test", DnsRecordType.CAA, Ct);

        var caa = response.AnswersOf(DnsRecordType.CAA).Select(r => r.Caa).ToList();
        Assert.Equal(2, caa.Count);
        Assert.Contains(new CaaProperty(0, "issue", "letsencrypt.org"), caa);
        Assert.Contains(new CaaProperty(128, "tbs", "x"), caa);
        Assert.False(caa.Single(c => c!.Tag == "issue")!.IsCritical);
        Assert.True(caa.Single(c => c!.Tag == "tbs")!.IsCritical);
    }

    /// <summary>Verifies that a CAA value with parameters is kept verbatim, and CAA records have no TXT text.</summary>
    [Fact]
    public async Task Caa_ValueWithParameters_KeptVerbatim()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.example; accounturi=https://ca.example/acct/1"));
        var record = Assert.Single((await (await Resolver(server)).QueryAsync("example.test", DnsRecordType.CAA, Ct)).Answers);
        Assert.Equal("ca.example; accounturi=https://ca.example/acct/1", record.Caa!.Value);
        Assert.Null(record.Text);
    }

    /// <summary>
    /// Creates a resolver that queries <paramref name="servers"/> in order, like the DNS servers configured on this
    /// computer.
    /// </summary>
    private static DnsClientResolver SystemResolver(params TestDnsServer[] servers) =>
        new(servers.Select(s => new IPEndPoint(IPAddress.Loopback, s.Port)).ToList(), new DnsResolverOptions { Timeout = TimeSpan.FromSeconds(1) }, "System", isSystem: true);

    /// <summary>Verifies that NXDOMAIN from the first system server is the answer: the next one isn't asked.</summary>
    [Fact]
    public async Task SystemServers_NameNotFound_IsFinal()
    {
        using var first = new TestDnsServer();
        using var second = new TestDnsServer(new TestZone().A("internal.example.test", "192.0.2.99"));

        var response = await SystemResolver(first, second).QueryAsync("internal.example.test", DnsRecordType.A, Ct);

        Assert.Equal(DnsResponseStatus.NameError, response.Status);
        Assert.Empty(second.Queries);
    }

    /// <summary>Verifies that the next system server is asked when the first refuses or doesn't answer.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SystemServers_RefusedOrSilent_AsksTheNextServer(bool refuse)
    {
        using var first = new TestDnsServer { Refuse = refuse, Silent = !refuse };
        using var second = new TestDnsServer(new TestZone().A("www.example.test", "192.0.2.1"));

        var response = await SystemResolver(first, second).QueryAsync("www.example.test", DnsRecordType.A, Ct);

        Assert.Equal(DnsResponseStatus.NoError, response.Status);
        Assert.Equal(second.Address, response.Server);
    }

    /// <summary>Verifies that a server's error is reported when the next system server doesn't answer.</summary>
    [Fact]
    public async Task SystemServers_RefusedThenSilent_ReportsTheRefusal()
    {
        using var first = new TestDnsServer { Refuse = true };
        using var second = new TestDnsServer { Silent = true };

        var response = await SystemResolver(first, second).QueryAsync("www.example.test", DnsRecordType.A, Ct);

        Assert.Equal(DnsResponseStatus.Refused, response.Status);
        Assert.Equal(first.Address, response.Server);
    }

    /// <summary>Verifies that when no system server answers, the error names all of them.</summary>
    [Fact]
    public async Task SystemServers_AllSilent_NamesEveryServer()
    {
        using var first = new TestDnsServer { Silent = true };
        using var second = new TestDnsServer { Silent = true };

        var response = await SystemResolver(first, second).QueryAsync("www.example.test", DnsRecordType.A, Ct);

        Assert.Equal(DnsResponseStatus.Timeout, response.Status);
        Assert.Contains(first.Address, response.Error);
        Assert.Contains(second.Address, response.Error);
    }

    /// <summary>
    /// Verifies that a response with a malformed record is reported as a failed query rather than thrown.
    /// </summary>
    [Theory]
    [InlineData(DnsRecordType.TXT, new byte[] { 200, 65, 66 })] // The string's length is past the end of the record.
    [InlineData(DnsRecordType.A, new byte[] { 1, 2, 3 })] // An IPv4 address has four bytes.
    [InlineData(DnsRecordType.CAA, new byte[] { 0, 50, 105 })] // The tag's length is past the end of the record.
    public async Task MalformedRecord_IsAFailedQuery(DnsRecordType type, byte[] rdata)
    {
        using var server = new TestDnsServer(new TestZone().Add("example.test", type, rdata));

        var response = await (await Resolver(server)).QueryAsync("example.test", type, Ct);

        Assert.Equal(DnsResponseStatus.NetworkError, response.Status);
        Assert.Contains("malformed", response.Error);
        Assert.Contains(server.Address, response.Error);
    }

    /// <summary>
    /// Verifies that a name whose alias leads to a missing name is reported as a broken alias: the name itself exists.
    /// </summary>
    [Fact]
    public async Task Lookup_DanglingAlias_NamesTheMissingTarget()
    {
        using var server = new TestDnsServer(new TestZone().Cname("www.example.test", "gone.cdn.test"));

        var result = await DnsLookup.RunAsync(await Resolver(server), new DnsLookupRequest { Name = "www.example.test", Types = DnsLookup.CommonTypes }, cancellationToken: Ct);

        var finding = Assert.Single(result.Findings, f => f.Code == FindingCode.DnsNameNotFound);
        Assert.Equal((Severity.Warning, "www.example.test is an alias for gone.cdn.test, which does not exist (NXDOMAIN)"), (finding.Severity, finding.Title));
        Assert.DoesNotContain("no records of any type", finding.Detail);
    }

    /// <summary>
    /// Verifies that a lookup reports one finding for a name that doesn't exist, and an error when the server refuses.
    /// </summary>
    [Fact]
    public async Task Lookup_ReportsMissingNamesAndRefusals()
    {
        using var server = new TestDnsServer();
        var result = await DnsLookup.RunAsync(await Resolver(server), new DnsLookupRequest { Name = "missing.example.test", Types = DnsLookup.CommonTypes }, cancellationToken: Ct);
        Assert.Single(result.Findings, f => f.Code == FindingCode.DnsNameNotFound);

        server.Refuse = true;
        result = await DnsLookup.RunAsync(await Resolver(server), new DnsLookupRequest { Name = "missing.example.test", Types = [DnsRecordType.A] }, cancellationToken: Ct);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnsRefused && f.Severity == Severity.Error);
    }
}
