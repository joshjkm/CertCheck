using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests.Dnssec;

/// <summary>
/// Tests the DNSSEC data sources, <see cref="ResolverSource"/> and <see cref="AuthoritativeSource"/>, and
/// <see cref="DnssecChecker"/>'s fallback from one to the other.
/// </summary>
public sealed class DnssecSourceTests
{
    /// <summary>The validation time, inside the test zones' signature validity.</summary>
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);

    /// <summary>Gets the test's cancellation token.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Verifies that validation through a resolver is secure, with RD, CD and DO set on every query.</summary>
    [Fact]
    public async Task ResolverSource_OverUdp_IsSecure()
    {
        var network = TestDnssecNetwork.Standard(TestDenialKind.Nsec3).SignAll();
        using var server = new TestDnsServer { Handler = q => network.Answer(q.QuestionName, q.QuestionType, q.RecursionDesired, q.Id) };
        var source = new ResolverSource(new DnsWireClient(TimeSpan.FromSeconds(2)), [new IPEndPoint(IPAddress.Loopback, server.Port)], "test resolver");

        var result = await new DnssecValidator(source, network.Anchors).ValidateAsync(DnsName.Parse("www.example.test"), RrType.A, Now, Ct);

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.All(server.Received, r => Assert.True(r.Query.RecursionDesired && r.Query.CheckingDisabled && r.Query.DnssecOk));
    }

    /// <summary>Returns the loopback endpoint of <paramref name="server"/>.</summary>
    private static IPEndPoint Loopback(TestDnsServer server) => new(IPAddress.Loopback, server.Port);

    /// <summary>
    /// Returns a loopback port nothing listens on: a query to it fails at once (port unreachable), unlike a lost
    /// packet.
    /// </summary>
    private static IPEndPoint ClosedPort()
    {
        using var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return (IPEndPoint)probe.Client.LocalEndPoint!;
    }

    /// <summary>
    /// Creates a server that answers from <paramref name="network"/>, except the queries <paramref name="drop"/> picks;
    /// it gets each query with its number, counting from 1.
    /// </summary>
    private static TestDnsServer Server(TestDnssecNetwork network, Func<DnsMessage, int, bool>? drop = null)
    {
        var count = 0;
        return new TestDnsServer
        {
            Handler = q => drop?.Invoke(q, Interlocked.Increment(ref count)) == true ? null : network.Answer(q.QuestionName, q.QuestionType, q.RecursionDesired, q.Id),
        };
    }

    /// <summary>
    /// Creates a resolver source for <paramref name="servers"/> that pauses only 50 ms before asking again.
    /// </summary>
    private static ResolverSource Source(TimeSpan timeout, params IPEndPoint[] servers) =>
        new(new DnsWireClient(timeout), servers, "test resolver") { RetryDelay = TimeSpan.FromMilliseconds(50) };

    /// <summary>
    /// Counts the queries <paramref name="server"/> received for <paramref name="name"/> and <paramref name="type"/>.
    /// </summary>
    private static int Count(TestDnsServer server, string name, int type) =>
        server.Received.Count(r => r.Query.QuestionName == DnsName.Parse(name) && r.Query.QuestionType == type);

    /// <summary>Verifies that a query lost on both UDP tries is asked again after a pause.</summary>
    [Fact]
    public async Task ResolverSource_LostQuery_IsAskedAgainAfterAPause()
    {
        // A burst of lost packets on the way to the DS of test: both UDP tries of the first round go unanswered.
        var network = TestDnssecNetwork.Standard().SignAll();
        var dropped = 0;
        using var server = Server(network, (q, _) => q.QuestionName == DnsName.Parse("test") && q.QuestionType == RrType.DS && Interlocked.Increment(ref dropped) <= 2);
        var source = Source(TimeSpan.FromSeconds(1), Loopback(server));

        var result = await new DnssecValidator(source, network.Anchors).ValidateAsync(DnsName.Parse("www.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal(3, Count(server, "test", RrType.DS)); // Two tries, then one more after the pause.
    }

    /// <summary>Verifies that a lost query is asked again even when the next server fails at once.</summary>
    [Fact]
    public async Task ResolverSource_LostQuery_IsAskedAgain_WhenAnotherServerFailsDifferently()
    {
        // Like dns.google on a network without IPv6: its IPv4 address loses the packets, the IPv6 one after it fails at
        // once.
        var network = TestDnssecNetwork.Standard().SignAll();
        var dropped = 0;
        using var server = Server(network, (q, _) => q.QuestionType == RrType.MX && Interlocked.Increment(ref dropped) <= 2);
        var source = Source(TimeSpan.FromSeconds(1), Loopback(server), ClosedPort());
        Assert.True((await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct)).Responded);

        var response = await source.QueryAsync(DnsName.Parse("example.test"), RrType.MX, Ct);

        Assert.True(response.Responded, response.Error);
        Assert.Equal(3, Count(server, "example.test", RrType.MX));
    }

    /// <summary>Verifies that a SERVFAIL is reported, and a silent next server isn't asked again.</summary>
    [Fact]
    public async Task ResolverSource_ServfailFromOneServer_IsReported_WhenTheNextDoesntAnswer()
    {
        // The zone's servers fail TLSA queries, and the second DNS server is down: the SERVFAIL is the answer, and the
        // server that never answered isn't asked again.
        var network = TestDnssecNetwork.Standard().SignAll();
        network.Failures[DnsName.Parse("_25._tcp.mail.example.test")] = 2;
        using var first = Server(network);
        using var dead = new TestDnsServer { Handler = _ => null };
        var source = Source(TimeSpan.FromMilliseconds(300), Loopback(first), Loopback(dead));
        Assert.True((await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct)).Responded);

        var response = await source.QueryAsync(DnsName.Parse("_25._tcp.mail.example.test"), RrType.TLSA, Ct);

        Assert.Equal(2, response.Rcode);
        Assert.Equal(2, Count(dead, "_25._tcp.mail.example.test", RrType.TLSA));
    }

    /// <summary>Verifies that a REFUSED from one server doesn't get a silent next server asked again.</summary>
    [Fact]
    public async Task ResolverSource_ARefusingServer_DoesntGetASilentOneAskedAgain()
    {
        // The first server refuses this client (it answers, but isn't usable), the second is down.
        using var refusing = new TestDnsServer { Refuse = true };
        using var dead = new TestDnsServer { Handler = _ => null };
        var source = Source(TimeSpan.FromMilliseconds(300), Loopback(refusing), Loopback(dead));

        var response = await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct);

        Assert.Equal(5, response.Rcode);
        Assert.Equal(2, dead.Received.Count);
    }

    /// <summary>Verifies that a query whose answer over TCP timed out isn't asked again.</summary>
    [Fact]
    public async Task ResolverSource_TcpTimeout_IsNotAskedAgain()
    {
        // The answer doesn't fit in UDP, and this network drops DNS over TCP: asking again can't help.
        var network = TestDnssecNetwork.Standard().SignAll();
        using var server = Server(network);
        var source = Source(TimeSpan.FromMilliseconds(300), Loopback(server));
        Assert.True((await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct)).Responded);
        server.TruncateUdp = true;
        server.StallTcp = true;

        var response = await source.QueryAsync(DnsName.Parse("example.test"), RrType.MX, Ct);

        Assert.False(response.Responded);
        Assert.StartsWith("No response from 127.0.0.1", response.Error);
        Assert.Contains("over TCP", response.Error);
        Assert.Single(server.Received, r => r.Transport == "udp" && r.Query.QuestionType == RrType.MX);
    }

    /// <summary>Verifies that a lost query isn't asked again when the check has no time left for it.</summary>
    [Fact]
    public async Task ResolverSource_NoTimeLeftInTheCheck_IsNotAskedAgain()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        using var server = Server(network, (q, _) => q.QuestionType == RrType.MX);
        var source = Source(TimeSpan.FromMilliseconds(200), Loopback(server));
        Assert.True((await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct)).Responded);

        var response = await source.QueryAsync(DnsName.Parse("example.test"), RrType.MX, TimeSpan.FromMilliseconds(500), Ct);

        Assert.False(response.Responded);
        Assert.Equal(2, Count(server, "example.test", RrType.MX));
    }

    /// <summary>Verifies that with AssumeAnswering a lost first query is asked again.</summary>
    [Fact]
    public async Task ResolverSource_AssumingTheServerAnswers_AsksTheFirstQueryAgain()
    {
        // The Email page: the same server just answered the page's other lookups, so a lost first query is asked again.
        var network = TestDnssecNetwork.Standard().SignAll();
        using var server = Server(network, (_, n) => n <= 2);
        var source = Source(TimeSpan.FromSeconds(1), Loopback(server));
        source.AssumeAnswering = true;

        var response = await source.QueryAsync(DnsName.Parse("example.test"), RrType.MX, Ct);

        Assert.True(response.Responded, response.Error);
        Assert.Equal(3, server.Received.Count);
    }

    /// <summary>Verifies that with AssumeAnswering a server that didn't answer the retry isn't asked again.</summary>
    [Fact]
    public async Task ResolverSource_AssumingTheServerAnswers_StopsAskingAgainOnceItDidnt()
    {
        using var server = new TestDnsServer { Handler = _ => null };
        var source = Source(TimeSpan.FromMilliseconds(200), Loopback(server));
        source.AssumeAnswering = true;

        await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct);
        await source.QueryAsync(DnsName.Parse("example.test"), RrType.MX, Ct);

        Assert.Equal(3, Count(server, "www.example.test", RrType.A)); // Two tries, and one more.
        Assert.Equal(2, Count(server, "example.test", RrType.MX)); // It didn't answer that either: no more.
    }

    /// <summary>Verifies that a server that never answered isn't asked again, so it's reported at once.</summary>
    [Fact]
    public async Task ResolverSource_ThatNeverAnswered_IsNotAskedAgain()
    {
        // A blocked or wrong server: reported (and the DNSSEC page falls back) without waiting for a second round.
        using var server = new TestDnsServer { Silent = true };
        var source = new ResolverSource(new DnsWireClient(TimeSpan.FromMilliseconds(200)), [new IPEndPoint(IPAddress.Loopback, server.Port)], "test resolver")
        {
            RetryDelay = TimeSpan.FromSeconds(30),
        };

        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        var response = await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct);

        Assert.False(response.Responded);
        Assert.StartsWith("No response", response.Error);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(10), $"took {stopwatch.Elapsed}");
    }

    /// <summary>Verifies that a source created for an address and port asks that server and is named by it.</summary>
    [Fact]
    public async Task ResolverSource_CreateForAnAddress()
    {
        var source = await ResolverSource.CreateAsync(new DnsResolverOptions { Server = "192.0.2.53:5353" }, Ct);

        Assert.Equal("192.0.2.53:5353", source.Description);
        Assert.Equal(new IPEndPoint(IPAddress.Parse("192.0.2.53"), 5353), Assert.Single(source.Servers));
    }

    /// <summary>Verifies that the authoritative source walks down from the root with RD off, and validates.</summary>
    [Theory]
    [InlineData(TestDenialKind.Nsec)]
    [InlineData(TestDenialKind.Nsec3)]
    public async Task AuthoritativeSource_WalksFromTheRoot(TestDenialKind denial)
    {
        var network = TestDnssecNetwork.Standard(denial).SignAll();
        using var servers = new TestAuthoritativeServers(network);
        var source = servers.Source();

        var result = await new DnssecValidator(source, network.Anchors).ValidateAsync(DnsName.Parse("www.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.True(source.Answered > 0);
        Assert.Equal([DnsName.Parse("ns1.example.test")], source.NameServersOf(DnsName.Parse("example.test")));
        Assert.All(servers.Servers.Values.SelectMany(s => s.Received), r => Assert.False(r.Query.RecursionDesired));
        Assert.Contains(servers.Server("ns1.root-servers.test").Received, r => r.Query.QuestionName == DnsName.Parse("test") && r.Query.QuestionType == RrType.DS);
        Assert.Contains(servers.Server("ns1.test").Received, r => r.Query.QuestionName == DnsName.Parse("example.test") && r.Query.QuestionType == RrType.DS);
    }

    /// <summary>Verifies that a missing name is a secure NXDOMAIN, and an unsigned zone insecure.</summary>
    [Fact]
    public async Task AuthoritativeSource_NameErrorAndUnsignedZone()
    {
        var network = TestDnssecNetwork.Standard();
        network.Add(new TestSignedZone("plain.test")).Add("www 300 IN A 192.0.2.60");
        network.SignAll();
        using var servers = new TestAuthoritativeServers(network);
        var validator = new DnssecValidator(servers.Source(), network.Anchors);

        var missing = await validator.ValidateAsync(DnsName.Parse("nope.example.test"), RrType.A, Now, Ct);
        var plain = await validator.ValidateAsync(DnsName.Parse("www.plain.test"), RrType.A, Now, Ct);

        Assert.True(missing.Status == DnssecStatus.Secure, missing.Reason);
        Assert.Equal(3, missing.Rcode);
        Assert.True(plain.Status == DnssecStatus.Insecure, plain.Reason);
    }

    /// <summary>Verifies that the authoritative source follows a CNAME into another zone.</summary>
    [Fact]
    public async Task AuthoritativeSource_FollowsACnameIntoAnotherZone()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("alias 300 IN CNAME www.other.test.");
        network.Add(new TestSignedZone("other.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false))).Add("www 300 IN A 192.0.2.50");
        network.SignAll();
        using var servers = new TestAuthoritativeServers(network);

        var result = await new DnssecValidator(servers.Source(), network.Anchors).ValidateAsync(DnsName.Parse("alias.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal([RrType.CNAME, RrType.A], result.Answer.Select(a => a.Type));
    }

    /// <summary>
    /// Verifies that a chain of aliases across zones is followed as far as the validator goes: secure up to there, and
    /// indeterminate, not bogus, when it is longer.
    /// </summary>
    [Theory]
    [InlineData(12, DnssecStatus.Secure)]
    [InlineData(15, DnssecStatus.Secure)]
    [InlineData(20, DnssecStatus.Indeterminate)]
    public async Task AuthoritativeSource_FollowsALongAliasChain(int aliases, DnssecStatus expected)
    {
        var network = TestDnssecNetwork.Standard();
        network.Add(new TestSignedZone("other.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        string[] zones = ["example.test", "other.test"];
        for (var i = 0; i < aliases; i++)
        {
            network.Zone(zones[i % 2]).Add($"c{i} 300 IN CNAME c{i + 1}.{zones[(i + 1) % 2]}.");
        }

        network.Zone(zones[aliases % 2]).Add($"c{aliases} 300 IN A 192.0.2.50");
        network.SignAll();
        using var servers = new TestAuthoritativeServers(network);

        var result = await new DnssecValidator(servers.Source(), network.Anchors).ValidateAsync(DnsName.Parse("c0.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == expected, $"{result.Status}: {result.Reason}");
    }

    /// <summary>Verifies that a wildcard CNAME is followed into another zone, keeping its proof.</summary>
    [Fact]
    public async Task AuthoritativeSource_FollowsAWildcardCnameIntoAnotherZone_KeepingItsProof()
    {
        // The NSEC that proves foo.example.test doesn't exist (so the CNAME came from the wildcard) comes with the
        // first answer.
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("* 300 IN CNAME www.other.test.");
        network.Add(new TestSignedZone("other.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false))).Add("www 300 IN A 192.0.2.50");
        network.SignAll();
        using var servers = new TestAuthoritativeServers(network);

        var result = await new DnssecValidator(servers.Source(), network.Anchors).ValidateAsync(DnsName.Parse("foo.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal([RrType.CNAME, RrType.A], result.Answer.Select(a => a.Type));
    }

    /// <summary>
    /// Verifies that an alias whose target's name servers don't answer is indeterminate, not bogus, and that the reason
    /// names the target.
    /// </summary>
    [Fact]
    public async Task AuthoritativeSource_CnameTargetThatDoesntAnswer_IsIndeterminate()
    {
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Add("alias 300 IN CNAME www.other.test.");
        network.Add(new TestSignedZone("other.test")).Add("www 300 IN A 192.0.2.50");
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        servers.Server("ns1.other.test").Silent = true;
        var source = servers.Source(TimeSpan.FromMilliseconds(400));

        var result = await new DnssecValidator(source, network.Anchors).ValidateAsync(DnsName.Parse("alias.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == DnssecStatus.Indeterminate, $"{result.Status}: {result.Reason}");
        Assert.Contains("www.other.test", result.Reason);
        Assert.True(source.Answered > 0);
    }

    /// <summary>
    /// Verifies that a CNAME in an unsigned zone, asked for itself, is insecure even when its target's name servers don't
    /// answer.
    /// </summary>
    [Fact]
    public async Task AuthoritativeSource_CnameQuery_DoesntDependOnTheTarget()
    {
        var network = TestDnssecNetwork.Standard();
        network.Add(new TestSignedZone("plain.test")).Add("alias 300 IN CNAME www.other.test.");
        network.Add(new TestSignedZone("other.test")).Add("www 300 IN A 192.0.2.50");
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        servers.Server("ns1.other.test").Silent = true;

        var result = await new DnssecValidator(servers.Source(TimeSpan.FromMilliseconds(400)), network.Anchors)
            .ValidateAsync(DnsName.Parse("alias.plain.test"), RrType.CNAME, Now, Ct);

        Assert.True(result.Status == DnssecStatus.Insecure, $"{result.Status}: {result.Reason}");
    }

    /// <summary>
    /// Creates an unsigned zone with www, served only by <paramref name="nameServer"/>, a name in another zone.
    /// </summary>
    private static TestSignedZone ServedBy(string apex, string nameServer)
    {
        var zone = new TestSignedZone(apex);
        zone.Data.RemoveAll(r => r.Type == RrType.NS);
        return zone.Add($"@ 3600 IN NS {nameServer}.").Add("www 300 IN A 192.0.2.80");
    }

    /// <summary>Verifies that a name server only reachable through its own zone gives no answer.</summary>
    [Fact]
    public async Task AuthoritativeSource_NameServerInsideItsZoneWithoutGlue_IsNoAnswer()
    {
        // ns1.example.test's address is only in example.test, which can't be reached without it.
        var network = TestDnssecNetwork.Standard().SignAll();
        using var servers = new TestAuthoritativeServers(network);
        var ns1 = DnsName.Parse("ns1.example.test");
        var address = network.ServerAddresses[ns1];
        network.ServerAddresses.Remove(ns1);
        var source = servers.Source();

        var response = await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct).WaitAsync(TimeSpan.FromSeconds(15), Ct);

        Assert.False(response.Responded);
        Assert.Contains("no name server address", response.Error);

        // The failure isn't kept: with the glue back, the zone is reached.
        network.ServerAddresses[ns1] = address;
        Assert.Contains((await source.QueryAsync(DnsName.Parse("www.example.test"), RrType.A, Ct)).Answer, r => r.Type == RrType.A);
    }

    /// <summary>Verifies that glueless delegations to each other give no answer instead of a deadlock.</summary>
    [Fact]
    public async Task AuthoritativeSource_GluelessDelegationsToEachOther_AreNoAnswer()
    {
        // a.test's name server is in b.test and b.test's in a.test, without glue: neither address can be found, and the
        // lookups (started by two queries at once) must not wait for each other forever.
        var network = TestDnssecNetwork.Standard();
        network.Add(ServedBy("a.test", "ns1.b.test"));
        network.Add(ServedBy("b.test", "ns1.a.test"));
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        network.ServerAddresses.Remove(DnsName.Parse("ns1.a.test"));
        network.ServerAddresses.Remove(DnsName.Parse("ns1.b.test"));
        var source = servers.Source();

        var responses = await Task.WhenAll(
                source.QueryAsync(DnsName.Parse("www.a.test"), RrType.A, Ct),
                source.QueryAsync(DnsName.Parse("www.b.test"), RrType.A, Ct))
            .WaitAsync(TimeSpan.FromSeconds(15), Ct);

        Assert.All(responses, r => Assert.False(r.Responded));
    }

    /// <summary>Verifies that looking up a glueless name server's address stops when cancelled.</summary>
    [Fact]
    public async Task AuthoritativeSource_LookingUpANameServerAddress_StopsWhenCancelled()
    {
        // slow.test's name server has no glue, and the server of the zone that has its address doesn't answer.
        var network = TestDnssecNetwork.Standard();
        network.Add(new TestSignedZone("lame.test"));
        network.Add(ServedBy("slow.test", "ns1.slow.lame.test"));
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        network.ServerAddresses.Remove(DnsName.Parse("ns1.slow.lame.test"));
        servers.Server("ns1.lame.test").Silent = true;
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        var query = servers.Source(TimeSpan.FromSeconds(30)).QueryAsync(DnsName.Parse("www.slow.test"), RrType.A, cancel.Token);
        cancel.CancelAfter(TimeSpan.FromMilliseconds(500));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => query.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    /// <summary>Verifies that the checker falls back to the zones' servers if the resolver strips signatures.</summary>
    [Fact]
    public async Task Checker_FallsBackToTheAuthoritativeServers_WhenTheResolverStripsSignatures()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        using var servers = new TestAuthoritativeServers(network);
        var stripping = TestDnssecNetwork.Standard();
        stripping.Zones.Clear();
        stripping.Zones.AddRange(network.Zones);
        stripping.StripSignatures = true;
        var checker = new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(stripping), _ => servers.Source(), network.Anchors);

        var result = await checker.CheckAsync(new DnssecRequest { Name = "www.example.test", Now = Now }, Ct);

        Assert.True(result.Status == DnssecStatus.Secure, result.Reason);
        Assert.Equal("the zones' authoritative name servers (queried directly, from the root down)", result.Source);
        Assert.Contains(result.Findings, f => f.Title.StartsWith("Checked through the zones' own name servers", StringComparison.Ordinal));
        Assert.Contains(result.Findings, f => f.Code == FindingCode.DnssecNoSignatures);
    }

    /// <summary>Verifies that unreachable authoritative servers give one warning and no error.</summary>
    [Fact]
    public async Task Checker_AuthoritativeServersUnreachable_SaysSoOnce()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        using var servers = new TestAuthoritativeServers(network);
        foreach (var server in servers.Servers.Values)
        {
            server.Silent = true;
        }

        network.StripSignatures = true;
        var checker = new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(network), _ => servers.Source(TimeSpan.FromMilliseconds(300)), network.Anchors);

        var result = await checker.CheckAsync(new DnssecRequest { Name = "www.example.test", Now = Now }, Ct);

        Assert.Equal(DnssecStatus.Indeterminate, result.Status);
        Assert.Equal("test resolver", result.Source);
        Assert.Equal(Severity.Warning, Assert.Single(result.Findings, f => f.Code == FindingCode.DnssecOutboundBlocked).Severity);
        Assert.DoesNotContain(result.Findings, f => f.Severity == Severity.Error);
    }

    /// <summary>Verifies that the checker doesn't fall back when the resolver's result isn't indeterminate.</summary>
    [Fact]
    public async Task Checker_NoFallbackForAnAnswerThatIsntIndeterminate()
    {
        var network = TestDnssecNetwork.Standard().SignAll();
        var used = false;
        var checker = new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(network), _ =>
        {
            used = true;
            return new AuthoritativeSource(new DnsWireClient(TimeSpan.FromSeconds(1)));
        }, network.Anchors);

        var result = await checker.CheckAsync(new DnssecRequest { Name = "https://www.example.test/path", Now = Now }, Ct);

        Assert.Equal(DnssecStatus.Secure, result.Status);
        Assert.False(used);
    }

    /// <summary>Verifies that an invalid name throws a DnsInputException.</summary>
    [Fact]
    public async Task Checker_InvalidName_Throws()
    {
        var checker = new DnssecChecker((_, _) => Task.FromResult<IDnssecSource>(new TestDnssecNetwork()));

        await Assert.ThrowsAsync<DnsInputException>(() => checker.CheckAsync(new DnssecRequest { Name = "bad name!" }, Ct));
    }

    /// <summary>
    /// Verifies that the walk skips a lame server, one that answers without authority, records or a referral down, and
    /// asks the zone's next one; with only lame servers there is no answer, rather than a proof that is missing.
    /// </summary>
    [Theory]
    [InlineData(true, false, false, DnssecStatus.Secure)]
    [InlineData(true, true, false, DnssecStatus.Secure)]
    [InlineData(false, false, false, DnssecStatus.Insecure)]
    [InlineData(true, false, true, DnssecStatus.Indeterminate)]
    public async Task AuthoritativeSource_LameServer_IsSkipped(bool signed, bool upwardReferral, bool allLame, DnssecStatus expected)
    {
        var network = TestDnssecNetwork.Standard();
        if (!signed)
        {
            network.Zone("example.test").Keys.Clear();
        }

        network.Zone("example.test").Add("@ 3600 IN NS ns2.example.test.");
        network.Zone("test").Add("example.test. 3600 IN NS ns2.example.test.");
        using var servers = new TestAuthoritativeServers(network);
        network.SignAll();
        List<WireRecord> referral = upwardReferral ? [new WireRecord(DnsName.Root, RrType.NS, 1, 3600, DnsName.Parse("ns.root.test").ToWire())] : [];
        foreach (var server in allLame ? new[] { "ns1.example.test", "ns2.example.test" } : ["ns1.example.test"])
        {
            servers.Server(server).Handler = q => new DnsMessage
            {
                Id = q.Id, IsResponse = true, QuestionName = q.QuestionName, QuestionType = q.QuestionType, Authority = referral, HasEdns = true,
            };
        }

        var result = await new DnssecValidator(servers.Source(), network.Anchors).ValidateAsync(DnsName.Parse("www.example.test"), RrType.A, Now, Ct);

        Assert.True(result.Status == expected, $"{result.Status}: {result.Reason}");
        if (allLame)
        {
            Assert.Contains("isn't authoritative for example.test (lame delegation)", result.Reason);
        }
    }
}
