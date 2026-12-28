using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests.Dnssec;

/// <summary>
/// Tests <see cref="ZoneServerCheck"/>, which checks each authoritative name server of a zone, and its use by
/// <see cref="DnssecChecker"/>.
/// </summary>
public sealed class ZoneServerCheckTests
{
    /// <summary>The validation time, inside the test zones' signature validity.</summary>
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);
    /// <summary>The zone whose servers are checked.</summary>
    private static readonly DnsName Zone = DnsName.Parse("example.test");

    /// <summary>Gets the test's cancellation token.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Creates the standard network with example.test served by ns1 and ns2, both delegated by the parent unless
    /// <paramref name="parentKnowsNs2"/> is false, and unsigned when <paramref name="signed"/> is false.
    /// </summary>
    private static TestDnssecNetwork Network(bool parentKnowsNs2 = true, bool signed = true)
    {
        var network = TestDnssecNetwork.Standard();
        if (!signed)
        {
            network.Zone("example.test").Keys.Clear();
        }

        network.Zone("example.test").Add("@ 3600 IN NS ns2.example.test.");
        if (parentKnowsNs2)
        {
            network.Zone("test").Add("example.test. 3600 IN NS ns2.example.test.");
        }

        return network;
    }

    /// <summary>Returns the key tags of example.test's KSKs, which its DS records name.</summary>
    private static int[] DsTags(TestDnssecNetwork network) => network.Zone("example.test").Keys.Where(k => k.IsKsk).Select(k => k.KeyTag).ToArray();

    /// <summary>Checks the name servers of example.test, reached through <paramref name="servers"/>.</summary>
    private static Task<ZoneServerReport> Check(TestAuthoritativeServers servers, TestDnssecNetwork network, bool signed = true, TimeSpan? timeout = null) =>
        new ZoneServerCheck(new DnsWireClient(timeout ?? TimeSpan.FromSeconds(2), udpAttempts: 1), servers.Endpoint)
            .CheckAsync(Zone, servers.Source(timeout), signed, signed ? DsTags(network) : [], Now, Ct);

    /// <summary>
    /// Returns the one finding with <paramref name="code"/>, failing the test unless there is exactly one.
    /// </summary>
    private static Finding Single(ZoneServerReport report, FindingCode code) => Assert.Single(report.AllFindings, f => f.Code == code);

    /// <summary>Verifies that healthy servers answer over UDP and TCP with valid, matching data.</summary>
    [Fact]
    public async Task HealthyServers_HaveNoProblems()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();

        var report = await Check(servers, network);

        Assert.Equal(["ns1.example.test", "ns2.example.test"], report.Servers.Select(s => s.NameServer.ToString()).Order());
        Assert.All(report.Servers, s =>
        {
            Assert.True(s.Udp && s.Tcp && s.Authoritative);
            Assert.Equal(SignatureState.Valid, s.Signatures);
            Assert.Equal(2026112501u, s.SoaSerial);
            Assert.Equal(2, s.KeyTags.Count);
            Assert.NotNull(s.SignaturesExpire);
        });
        Assert.Equal(report.ParentNameServers.Order(), report.ZoneNameServers.Order());
        Assert.DoesNotContain(report.AllFindings, f => f.Severity >= Severity.Warning);
        Assert.Equal(Severity.Info, Single(report, FindingCode.DnssecNoIpv6NameServer).Severity);
    }

    /// <summary>Verifies that a stale secondary with expired signatures is an error, and its serial reported.</summary>
    [Fact]
    public async Task StaleSecondaryWithExpiredSignatures_IsAnError()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var stale = network.Zone("example.test").Clone();
        stale.SetSerial(2026100101);
        stale.Inception = Now.AddDays(-60);
        stale.Expiration = Now.AddDays(-30);
        stale.Sign(stale.ChildDs);
        servers.Serve("ns2.example.test", stale);

        var report = await Check(servers, network);

        var error = Single(report, FindingCode.DnssecServerBadSignatures);
        Assert.Equal(Severity.Error, error.Severity);
        Assert.StartsWith("ns2.example.test (", error.Title);
        Assert.Contains("expired", error.Title);
        Assert.Contains("2026100101", Single(report, FindingCode.DnssecSerialMismatch).Detail);
        Assert.Equal(SignatureState.Valid, report.Servers.Single(s => s.NameServer.ToString() == "ns1.example.test").Signatures);
    }

    /// <summary>Verifies that a server without the key the DS names is an error, and the key sets differ.</summary>
    [Fact]
    public async Task ServerWithoutTheDsKey_IsAnError_AndKeySetsDiffer()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var other = network.Zone("example.test").Clone();
        other.Keys.Clear();
        other.Keys.AddRange([TestKey.Ecdsa(true), TestKey.Ecdsa(false)]);
        other.Sign(other.ChildDs);
        servers.Serve("ns2.example.test", other);

        var report = await Check(servers, network);

        Assert.Equal(Severity.Error, Single(report, FindingCode.DnssecServerKeyMismatch).Severity);
        Assert.Equal(Severity.Warning, Single(report, FindingCode.DnssecKeySetMismatch).Severity);
    }

    /// <summary>Verifies that a server that serves no signatures is reported.</summary>
    [Fact]
    public async Task ServerWithoutSignatures_IsAnError()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var unsigned = network.Zone("example.test").Clone();
        unsigned.Signed.RemoveAll(r => r.Type is RrType.RRSIG);
        servers.Serve("ns2.example.test", unsigned);

        var report = await Check(servers, network);

        Assert.StartsWith("ns2.example.test", Single(report, FindingCode.DnssecServerNoSignatures).Title);
    }

    /// <summary>Returns the result for ns2.example.test.</summary>
    private static ServerResult Ns2(ZoneServerReport report) => report.Servers.Single(s => s.NameServer.ToString() == "ns2.example.test");

    /// <summary>Verifies that a server without a signature over its DNSKEY set is an error.</summary>
    [Fact]
    public async Task ServerWithoutSignaturesOverItsKeys_IsAnError()
    {
        // The SOA is signed, the DNSKEY set isn't.
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var copy = network.Zone("example.test").Clone();
        copy.Signed.RemoveAll(r => r.Type == RrType.RRSIG && r.Owner == Zone && r.AsRrsig().TypeCovered == RrType.DNSKEY);
        servers.Serve("ns2.example.test", copy);

        var report = await Check(servers, network);

        var error = Single(report, FindingCode.DnssecServerNoSignatures);
        Assert.Equal(Severity.Error, error.Severity);
        Assert.StartsWith("ns2.example.test", error.Title);
        Assert.Contains("DNSKEY", error.Title);
        Assert.NotEqual(SignatureState.Valid, Ns2(report).Signatures);
    }

    /// <summary>Verifies that a leftover signature from another key is fine next to a valid one.</summary>
    [Fact]
    public async Task LeftoverSignatureFromAnotherKey_NextToAValidOne_IsFine()
    {
        // One valid signature per RRset is enough; the other names a key that isn't published (any more).
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var copy = network.Zone("example.test").Clone();
        copy.Signed.Add(copy.SignRrset(copy.Signed.Where(r => r.Owner == Zone && r.Type == RrType.SOA).ToList(), TestKey.Ecdsa(false)));
        servers.Serve("ns2.example.test", copy);

        var report = await Check(servers, network);

        Assert.DoesNotContain(report.AllFindings, f => f.Code == FindingCode.DnssecServerBadSignatures);
        Assert.All(report.Servers, s => Assert.Equal(SignatureState.Valid, s.Signatures));
    }

    /// <summary>Verifies that signatures with an unsupported algorithm aren't valid, but aren't an error.</summary>
    [Fact]
    public async Task SignaturesWithAnUnsupportedAlgorithm_AreNotValid()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var copy = network.Zone("example.test").Clone();
        for (var i = 0; i < copy.Signed.Count; i++)
        {
            if (copy.Signed[i] is { Type: RrType.RRSIG } sig && sig.Owner == Zone)
            {
                var rdata = sig.Rdata.ToArray();
                rdata[2] = 253; // PRIVATEDNS
                copy.Signed[i] = new WireRecord(sig.Owner, sig.Type, sig.Class, sig.Ttl, rdata);
            }
        }

        servers.Serve("ns2.example.test", copy);

        var report = await Check(servers, network);

        Assert.Equal(SignatureState.UnsupportedAlgorithm, Ns2(report).Signatures);
        Assert.Equal(Severity.Info, Single(report, FindingCode.DnssecUnsupportedAlgorithm).Severity);
        Assert.DoesNotContain(report.AllFindings, f => f.Severity == Severity.Error);
    }

    /// <summary>
    /// Makes ns2 add <paramref name="extra"/> to the answer section of its answers to <paramref name="type"/> queries.
    /// </summary>
    private static void AddToNs2Answers(TestAuthoritativeServers servers, int type, WireRecord extra)
    {
        var server = servers.Server("ns2.example.test");
        var answer = server.Handler!;
        server.Handler = q =>
        {
            var m = answer(q);
            return m is null || q.QuestionType != type ? m : new DnsMessage
            {
                Id = m.Id, IsResponse = true, Authoritative = m.Authoritative, Rcode = m.Rcode, QuestionName = m.QuestionName, QuestionType = m.QuestionType,
                Answer = [.. m.Answer, extra], Authority = m.Authority, Additional = m.Additional, HasEdns = true, DnssecOk = m.DnssecOk,
            };
        };
    }

    /// <summary>Verifies that a malformed RRSIG in a server's answer is skipped.</summary>
    [Fact]
    public async Task MalformedSignature_IsSkipped()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        AddToNs2Answers(servers, RrType.SOA, new WireRecord(Zone, RrType.RRSIG, 1, 300, new byte[5]));

        var report = await Check(servers, network);

        Assert.Equal(SignatureState.Valid, Ns2(report).Signatures);
        Assert.DoesNotContain(report.AllFindings, f => f.Severity >= Severity.Warning);
    }

    /// <summary>Verifies that a malformed DNSKEY in a server's answer is skipped.</summary>
    [Fact]
    public async Task MalformedKey_IsSkipped()
    {
        // The DNSKEY set then isn't the one that was signed.
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        AddToNs2Answers(servers, RrType.DNSKEY, new WireRecord(Zone, RrType.DNSKEY, 1, 300, new byte[2]));

        var report = await Check(servers, network);

        Assert.Equal(2, Ns2(report).KeyTags.Count);
        Assert.Equal(SignatureState.BadSignature, Ns2(report).Signatures);
    }

    /// <summary>Verifies that a lost DNSKEY query is asked again.</summary>
    [Fact]
    public async Task LostDnskeyQuery_IsAskedAgain()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var server = servers.Server("ns2.example.test");
        var answer = server.Handler!;
        var dnskeyQueries = 0;
        server.Handler = q => q.QuestionType == RrType.DNSKEY && Interlocked.Increment(ref dnskeyQueries) == 1 ? null : answer(q);

        var report = await Check(servers, network, timeout: TimeSpan.FromMilliseconds(500));

        Assert.Equal(SignatureState.Valid, Ns2(report).Signatures);
        Assert.DoesNotContain(report.AllFindings, f => f.Severity >= Severity.Warning);
    }

    /// <summary>Verifies that an unanswered DNSKEY query is a warning, not a signature error.</summary>
    [Fact]
    public async Task UnansweredDnskeyQuery_Warns_InsteadOfBadSignatures()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var server = servers.Server("ns2.example.test");
        var answer = server.Handler!;
        server.Handler = q => q.QuestionType == RrType.DNSKEY ? null : answer(q);

        var report = await Check(servers, network, timeout: TimeSpan.FromMilliseconds(500));

        var warning = Single(report, FindingCode.DnssecServerUnreachable);
        Assert.Equal(Severity.Warning, warning.Severity);
        Assert.StartsWith("ns2.example.test", warning.Title);
        Assert.Contains("DNSKEY", warning.Title);
        Assert.DoesNotContain(report.AllFindings, f => f.Severity == Severity.Error);
    }

    /// <summary>Verifies that a server that refuses the zone's queries is a lame server error.</summary>
    [Fact]
    public async Task LameServer_IsAnError()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        servers.Server("ns2.example.test").Refuse = true;
        servers.Server("ns2.example.test").Handler = null;

        var report = await Check(servers, network);

        var lame = Single(report, FindingCode.DnssecLameServer);
        Assert.Equal(Severity.Error, lame.Severity);
        Assert.Contains("REFUSED", lame.Detail);
    }

    /// <summary>Verifies that a server that doesn't answer over TCP gets a warning.</summary>
    [Fact]
    public async Task ServerWithoutTcp_Warns()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        servers.Server("ns2.example.test").NoTcp = true;

        var report = await Check(servers, network, timeout: TimeSpan.FromMilliseconds(500));

        Assert.Equal(Severity.Warning, Single(report, FindingCode.DnssecServerNoTcp).Severity);
    }

    /// <summary>Verifies that a server that doesn't answer at all gets a warning, not an error.</summary>
    [Fact]
    public async Task ServerThatDoesntAnswer_Warns()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        servers.Server("ns2.example.test").Silent = true;

        var report = await Check(servers, network, timeout: TimeSpan.FromMilliseconds(500));

        Assert.Contains(report.AllFindings, f => f.Code == FindingCode.DnssecServerUnreachable && f.Severity == Severity.Warning && f.Title.StartsWith("ns2", StringComparison.Ordinal));
        Assert.DoesNotContain(report.AllFindings, f => f.Severity == Severity.Error);
    }

    /// <summary>Verifies that the parent and the zone listing different name servers is a warning.</summary>
    [Fact]
    public async Task ParentAndZoneListDifferentServers_Warns()
    {
        var network = Network(parentKnowsNs2: false);
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();

        var report = await Check(servers, network);

        Assert.Equal(["ns1.example.test"], report.ParentNameServers.Select(n => n.ToString()));
        Assert.Equal(2, report.ZoneNameServers.Count);
        Assert.Equal(2, report.Servers.Count);
        Assert.Equal(Severity.Warning, Single(report, FindingCode.DnssecNsMismatch).Severity);
    }

    /// <summary>Verifies that an unsigned zone gets no signature findings, but its serials are compared.</summary>
    [Fact]
    public async Task UnsignedZone_NoSignatureFindings_ButSerialsCompared()
    {
        var network = Network(signed: false);
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var old = network.Zone("example.test").Clone();
        old.SetSerial(1);
        old.Sign(old.ChildDs);
        servers.Serve("ns2.example.test", old);

        var report = await Check(servers, network, signed: false);

        Assert.All(report.Servers, s => Assert.Null(s.Signatures));
        var serials = Single(report, FindingCode.DnssecSerialMismatch);
        Assert.Equal(Severity.Info, serials.Severity);
        Assert.Contains("(the SOA refresh time, 2 hours)", serials.Detail);
        Assert.DoesNotContain(report.AllFindings, f => f.Code is FindingCode.DnssecServerNoSignatures or FindingCode.DnssecServerBadSignatures);
    }

    /// <summary>Verifies that the checker adds the servers and their findings to the result and the report.</summary>
    [Fact]
    public async Task Checker_WithServerChecks_AddsTheServersAndTheirFindings()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var stale = network.Zone("example.test").Clone();
        stale.Expiration = Now.AddDays(-1);
        stale.Inception = Now.AddDays(-30);
        stale.Sign(stale.ChildDs);
        servers.Serve("ns2.example.test", stale);
        var checker = new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(network), _ => servers.Source(), network.Anchors, serverEndpoint: servers.Endpoint);

        var result = await checker.CheckAsync(new DnssecRequest { Name = "www.example.test", CheckServers = true, Now = Now }, Ct);

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.Equal(Zone, result.Servers!.Zone);
        Assert.Equal(2, result.Servers.Servers.Count);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnssecServerBadSignatures && f.Severity == Severity.Error);
        Assert.Contains("== Name servers of example.test ==", DnssecReport.ToText(result));
        Assert.Contains("ns1.example.test (192.0.2.", DnssecReport.ToText(result));
    }

    /// <summary>Verifies that the checker checks the servers of an unsigned zone too.</summary>
    [Fact]
    public async Task Checker_UnsignedZone_StillChecksItsServers()
    {
        var network = Network(parentKnowsNs2: false, signed: false);
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        var checker = new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(network), _ => servers.Source(), network.Anchors, serverEndpoint: servers.Endpoint);

        var result = await checker.CheckAsync(new DnssecRequest { Name = "www.example.test", CheckServers = true, Now = Now }, Ct);

        Assert.Equal(DnssecStatus.Insecure, result.Status);
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnssecNsMismatch);
    }

    /// <summary>Verifies that when no server answers, the only finding is that the network seems blocked.</summary>
    [Fact]
    public async Task NothingAnswers_TheNetworkIsBlocked()
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        foreach (var server in servers.Servers.Values)
        {
            server.Silent = true;
        }

        var report = await Check(servers, network, timeout: TimeSpan.FromMilliseconds(300));

        Assert.Equal(Severity.Warning, Assert.Single(report.AllFindings).Severity);
        Assert.Equal(FindingCode.DnssecOutboundBlocked, report.Findings[0].Code);
        Assert.Empty(report.Servers);
    }

    /// <summary>
    /// Verifies that a zone whose servers are all down or all refuse is reported server by server, not as a network that
    /// blocks DNS: the root and the top-level domain did answer.
    /// </summary>
    [Theory]
    [InlineData(true, FindingCode.DnssecServerUnreachable)]
    [InlineData(false, FindingCode.DnssecLameServer)]
    public async Task Checker_NoServerOfTheZoneWorks_ReportsTheServers(bool silent, FindingCode expected)
    {
        var network = Network();
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        network.Failures[DnsName.Parse("www.example.test")] = 2;
        foreach (var name in new[] { "ns1.example.test", "ns2.example.test" })
        {
            servers.Server(name).Silent = silent;
            servers.Server(name).Handler = q => new DnsMessage
            {
                Id = q.Id, IsResponse = true, Rcode = 5, QuestionName = q.QuestionName, QuestionType = q.QuestionType, HasEdns = true,
            };
        }

        var checker = new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(network), _ => servers.Source(TimeSpan.FromMilliseconds(300)), network.Anchors,
            serverEndpoint: servers.Endpoint);

        var result = await checker.CheckAsync(new DnssecRequest { Name = "www.example.test", CheckServers = true, Now = Now, Timeout = TimeSpan.FromMilliseconds(300) }, Ct);

        Assert.Equal(DnssecStatus.Indeterminate, result.Status);
        Assert.DoesNotContain(result.Findings, f => f.Code == FindingCode.DnssecOutboundBlocked);
        Assert.Equal(Zone, result.Servers!.Zone);
        Assert.Equal(2, result.Servers.Servers.Count);
        Assert.All(result.Servers.Servers, s => Assert.Equal(expected, Assert.Single(s.Findings).Code));
        Assert.Contains(result.Findings, f => f.Title == "None of example.test's name servers answers for it");
    }
}
