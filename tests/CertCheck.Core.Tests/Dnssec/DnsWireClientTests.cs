using System.Net;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests.Dnssec;

/// <summary>
/// Tests <see cref="DnsMessage"/> encoding and decoding, and <see cref="DnsWireClient"/> against a
/// <see cref="TestDnsServer"/>.
/// </summary>
public sealed class DnsWireClientTests
{
    /// <summary>Gets the test's cancellation token.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Returns the loopback endpoint of <paramref name="server"/>.</summary>
    private static IPEndPoint EndPoint(TestDnsServer server) => new(IPAddress.Loopback, server.Port);

    /// <summary>
    /// Builds a response to <paramref name="query"/> that echoes its ID, question and flags, with AA set when recursion
    /// wasn't asked for.
    /// </summary>
    private static DnsMessage Reply(DnsMessage query, IReadOnlyList<WireRecord>? answer = null, int rcode = 0, IReadOnlyList<WireRecord>? authority = null) => new()
    {
        Id = query.Id,
        IsResponse = true,
        Authoritative = !query.RecursionDesired,
        RecursionDesired = query.RecursionDesired,
        RecursionAvailable = true,
        CheckingDisabled = query.CheckingDisabled,
        Rcode = rcode,
        QuestionName = query.QuestionName,
        QuestionType = query.QuestionType,
        Answer = answer ?? [],
        Authority = authority ?? [],
        HasEdns = true,
        DnssecOk = query.DnssecOk,
    };

    // ---- Message encoding ----

    /// <summary>Verifies that a message with EDNS, DNSSEC flags and an extended RCODE survives a round trip.</summary>
    [Fact]
    public void Message_RoundTrips_WithEdnsAndExtendedRcode()
    {
        var records = ZoneText.Parse("""
            example.net. 3600 IN MX 10 Mail.Example.NET.
            example.net. 3600 IN RRSIG MX 13 2 3600 ( 20100909100439 20100812100439 55648 example.net. qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw== )
            0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example. NSEC3 1 1 12 aabbccdd ( 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS SOA NSEC3PARAM RRSIG )
            """);
        var message = new DnsMessage
        {
            Id = 4242,
            IsResponse = true,
            Authoritative = true,
            AuthenticData = true,
            CheckingDisabled = true,
            Rcode = 16, // BADVERS needs the extended bits.
            QuestionName = DnsName.Parse("example.net"),
            QuestionType = RrType.MX,
            Answer = records.Take(2).ToList(),
            Authority = records.Skip(2).ToList(),
            HasEdns = true,
            EdnsUdpSize = 1232,
            DnssecOk = true,
        };

        var decoded = DnsMessage.Decode(DnsMessage.Encode(message));

        Assert.Equal(4242, decoded.Id);
        Assert.True(decoded.IsResponse && decoded.Authoritative && decoded.AuthenticData && decoded.CheckingDisabled && decoded.DnssecOk);
        Assert.Equal(16, decoded.Rcode);
        Assert.Equal(1232, decoded.EdnsUdpSize);
        Assert.Equal(records.Select(r => r.ToString()), decoded.Answer.Concat(decoded.Authority).Select(r => r.ToString()));
        Assert.Empty(decoded.Additional);
        Assert.Equal(records[0].Rdata, decoded.Answer[0].Rdata);
    }

    /// <summary>Verifies that compressed names are expanded in record owners and inside record data.</summary>
    [Fact]
    public void Message_CompressedNames_AreExpanded_InOwnersAndRecordData()
    {
        // Question example.com MX; answer owner is a pointer to the question name; the MX exchange is "mail" + pointer.
        byte[] message =
        [
            0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
            7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0, 0, 15, 0, 1,
            0xC0, 12, 0, 15, 0, 1, 0, 0, 0x0E, 0x10, 0, 9, 0, 10, 4, (byte)'m', (byte)'a', (byte)'i', (byte)'l', 0xC0, 12,
        ];

        var decoded = DnsMessage.Decode(message);

        var mx = Assert.Single(decoded.Answer);
        Assert.Equal("example.com. 3600 IN MX 10 mail.example.com.", mx.ToString());
        Assert.Equal([0, 10, 4, 109, 97, 105, 108, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0], mx.Rdata);
    }

    /// <summary>Verifies that decoding a malformed message throws a FormatException.</summary>
    [Theory]
    [InlineData(new byte[] { 0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1 })] // Pointer to itself.
    [InlineData(new byte[] { 0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 20, 0, 1, 0, 1, 0, 0, 0, 0, 0 })] // Forward pointer.
    [InlineData(new byte[] { 0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1 })] // Answer missing.
    [InlineData(new byte[] { 0, 1, 0x81 })] // Shorter than the header.
    [InlineData(new byte[] { 0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 5, (byte)'a' })] // Label runs past the end.
    public void Message_Malformed_Throws(byte[] data) => Assert.Throws<FormatException>(() => DnsMessage.Decode(data));

    // ---- The client ----

    /// <summary>Verifies that a query is sent over UDP with EDNS and the given flags, and returns its answer.</summary>
    [Fact]
    public async Task Query_SendsTheRequestedFlags_AndReturnsTheRecords()
    {
        var records = ZoneText.Parse("www.example.test. 300 IN A 192.0.2.10");
        using var server = new TestDnsServer { Handler = q => Reply(q, records) };
        var client = new DnsWireClient(TimeSpan.FromSeconds(2));

        var response = await client.QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("www.example.test"), RrType.A, Recursion: false, CheckingDisabled: true), Ct);

        Assert.True(response.Responded, response.Error);
        Assert.False(response.OverTcp);
        Assert.Equal("NOERROR", response.StatusText);
        Assert.Equal("www.example.test. 300 IN A 192.0.2.10", Assert.Single(response.Answer).ToString());
        var (transport, query) = Assert.Single(server.Received);
        Assert.Equal("udp", transport);
        Assert.True(query.HasEdns && query.DnssecOk && query.CheckingDisabled);
        Assert.False(query.RecursionDesired);
        Assert.Equal(DnsMessage.DefaultUdpSize, query.EdnsUdpSize);
    }

    /// <summary>Verifies that a query whose UDP answer is truncated is repeated over TCP.</summary>
    [Fact]
    public async Task Query_TruncatedOverUdp_IsRepeatedOverTcp()
    {
        var big = Enumerable.Range(0, 60).Select(i => ZoneText.Parse($"big.example.test. 300 IN TXT \"record number {i} with some padding to make the answer large\"")[0]).ToList();
        using var server = new TestDnsServer { Handler = q => Reply(q, big) };

        var response = await new DnsWireClient(TimeSpan.FromSeconds(2)).QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("big.example.test"), RrType.TXT), Ct);

        Assert.True(response.OverTcp);
        Assert.Equal(60, response.Answer.Count);
        Assert.Equal(["udp", "tcp"], server.Received.Select(r => r.Transport));
    }

    /// <summary>
    /// Verifies that a UDP answer cut off in the middle of a record or of the question, with the truncated flag set, is
    /// repeated over TCP like one cut between records.
    /// </summary>
    [Theory]
    [InlineData(60)]
    [InlineData(20)]
    public async Task Query_CutOffMidRecord_IsRepeatedOverTcp(int length)
    {
        using var server = new TestDnsServer { Handler = q => Reply(q, ZoneText.Parse("a.example.test. 300 IN TXT \"some text that is cut off\"")), CutUdpAt = length };

        var response = await new DnsWireClient(TimeSpan.FromSeconds(1)).QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.TXT), Ct);

        Assert.True(response.Responded, response.Error);
        Assert.Single(response.Answer);
        Assert.Equal(["udp", "tcp"], server.Received.Select(r => r.Transport));
    }

    /// <summary>
    /// Verifies that a cut-off UDP datagram with another message ID is ignored, not taken for a truncated answer.
    /// </summary>
    [Fact]
    public async Task Query_CutOffWithAnotherId_IsIgnored()
    {
        using var server = new TestDnsServer
        {
            Handler = q => Reply(new DnsMessage { Id = q.Id ^ 1, QuestionName = q.QuestionName, QuestionType = q.QuestionType }, ZoneText.Parse("a.example.test. 300 IN A 192.0.2.1")),
            CutUdpAt = 40,
        };

        var response = await new DnsWireClient(TimeSpan.FromMilliseconds(300), udpAttempts: 1)
            .QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), Ct);

        Assert.True(response.TimedOut);
        Assert.DoesNotContain(server.Queries, q => q.Transport == "tcp");
    }

    /// <summary>Verifies that a TCP-only query goes over TCP without trying UDP.</summary>
    [Fact]
    public async Task Query_TcpOnly()
    {
        using var server = new TestDnsServer { Handler = q => Reply(q, ZoneText.Parse("a.example.test. 300 IN A 192.0.2.1")) };

        var response = await new DnsWireClient(TimeSpan.FromSeconds(2)).QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), Ct, tcpOnly: true);

        Assert.True(response.OverTcp && response.Responded);
        Assert.Equal(["tcp"], server.Received.Select(r => r.Transport));
    }

    /// <summary>Verifies that a truncated answer that TCP can't replace is an error, not a timeout.</summary>
    [Fact]
    public async Task Query_TruncatedAndNoTcp_IsAnError()
    {
        using var server = new TestDnsServer { Handler = q => Reply(q, ZoneText.Parse("a.example.test. 300 IN A 192.0.2.1")), TruncateUdp = true, NoTcp = true };

        var response = await new DnsWireClient(TimeSpan.FromMilliseconds(500)).QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), Ct);

        Assert.False(response.Responded);
        Assert.True(response.OverTcp);
        Assert.NotNull(response.Error);
        Assert.False(response.TimedOut);
    }

    /// <summary>Verifies that an unanswered query times out after its UDP tries, without trying TCP.</summary>
    [Fact]
    public async Task Query_NoAnswer_TimesOutWithoutTcp()
    {
        using var server = new TestDnsServer { Handler = _ => null };
        var started = DateTime.UtcNow;

        var response = await new DnsWireClient(TimeSpan.FromMilliseconds(300), udpAttempts: 2).QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), Ct);

        Assert.False(response.Responded);
        Assert.True(response.TimedOut);
        Assert.StartsWith("No response from 127.0.0.1", response.Error);
        Assert.Equal(-1, response.Rcode);
        Assert.Equal(2, server.Queries.Count(q => q.Transport == "udp"));
        Assert.DoesNotContain(server.Queries, q => q.Transport == "tcp");
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(3));
    }

    /// <summary>Verifies that a response with another message ID or question is ignored.</summary>
    [Fact]
    public async Task Query_AnswerWithAnotherIdOrQuestion_IsIgnored()
    {
        using var server = new TestDnsServer { Handler = q => Reply(new DnsMessage { Id = q.Id ^ 1, QuestionName = q.QuestionName, QuestionType = q.QuestionType }) };
        using var other = new TestDnsServer { Handler = q => Reply(new DnsMessage { Id = q.Id, QuestionName = DnsName.Parse("other.test"), QuestionType = q.QuestionType }) };
        var client = new DnsWireClient(TimeSpan.FromMilliseconds(300), udpAttempts: 1);

        Assert.False((await client.QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), Ct)).Responded);
        Assert.False((await client.QueryAsync(EndPoint(other), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), Ct)).Responded);
    }

    /// <summary>Verifies that an error response code is reported with its name.</summary>
    [Fact]
    public async Task Query_ErrorCodes_AreReported()
    {
        using var server = new TestDnsServer { Handler = q => Reply(q, rcode: 2) };

        var response = await new DnsWireClient(TimeSpan.FromSeconds(2)).QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), Ct);

        Assert.Equal(2, response.Rcode);
        Assert.Equal("SERVFAIL", response.StatusText);
    }

    /// <summary>Verifies that cancelling a query throws an OperationCanceledException.</summary>
    [Fact]
    public async Task Query_Cancelled_Throws()
    {
        using var server = new TestDnsServer { Silent = true };
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new DnsWireClient(TimeSpan.FromSeconds(10)).QueryAsync(EndPoint(server), new WireQuery(DnsName.Parse("a.example.test"), RrType.A), cancel.Token));
    }
}
