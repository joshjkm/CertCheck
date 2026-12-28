using CertCheck.Core.Dns;

namespace CertCheck.Core.Tests;

/// <summary>Tests for how <see cref="DnsLookup"/> compares the answers of two servers.</summary>
public sealed class DnsLookupComparisonTests
{
    /// <summary>Looks up the types that <paramref name="primary"/> answers on both fake resolvers.</summary>
    private static async Task<IReadOnlyList<Finding>> Compare((DnsRecordType Type, string? Data)[] primary, (DnsRecordType Type, string? Data)[] other)
    {
        var request = new DnsLookupRequest { Name = "example.test", Types = primary.Select(p => p.Type).ToList() };
        var result = await DnsLookup.RunAsync(new FakeResolver("primary", primary), request, new FakeResolver("other", other),
            cancellationToken: TestContext.Current.CancellationToken);
        return result.Findings;
    }

    /// <summary>
    /// Verifies that case is ignored in host names only: a DKIM or DNSSEC key that differs in case is another key.
    /// </summary>
    [Theory]
    [InlineData(DnsRecordType.TXT, "\"v=DKIM1; p=MIIBabc\"", "\"v=DKIM1; p=MIIBABC\"", false)]
    [InlineData(DnsRecordType.DNSKEY, "257 3 13 mdsswUyr3DPW", "257 3 13 MDSSWUyr3DPW", false)]
    [InlineData(DnsRecordType.MX, "10 mail.example.test.", "10 MAIL.Example.test.", true)]
    [InlineData(DnsRecordType.SOA, "ns1.example.test. admin.example.test. 1 2 3 4 5", "NS1.example.test. admin.example.test. 1 2 3 4 5", true)]
    [InlineData(DnsRecordType.CNAME, "www.example.test.", "WWW.example.test.", true)]
    public async Task Case_IsIgnoredInHostNamesOnly(DnsRecordType type, string primary, string other, bool same)
    {
        var findings = await Compare([(type, primary)], [(type, other)]);

        Assert.Equal(same, findings.Any(f => f.Code == FindingCode.DnsAnswersMatch));
        Assert.Equal(!same, findings.Any(f => f.Code == FindingCode.DnsAnswersDiffer && f.Detail.Contains(primary) && f.Detail.Contains(other)));
    }

    /// <summary>Verifies that record types the comparison server didn't answer are named, and the others compared.</summary>
    [Fact]
    public async Task UnansweredTypes_AreReported()
    {
        var findings = await Compare([(DnsRecordType.A, "192.0.2.1"), (DnsRecordType.MX, "10 mail.example.test.")],
            [(DnsRecordType.A, "192.0.2.1"), (DnsRecordType.MX, null)]);

        var unanswered = Assert.Single(findings, f => f.Code == FindingCode.DnsNoResponse);
        Assert.Equal(Severity.Warning, unanswered.Severity);
        Assert.Equal("No answer from other for MX", unanswered.Title);
        Assert.Contains("both servers returned", Assert.Single(findings, f => f.Code == FindingCode.DnsAnswersMatch).Detail);
    }

    /// <summary>Verifies that a comparison server that answers nothing is reported and nothing is said to match.</summary>
    [Fact]
    public async Task SilentServer_IsReported()
    {
        var findings = await Compare([(DnsRecordType.A, "192.0.2.1")], [(DnsRecordType.A, null)]);

        Assert.Equal("No answer from other", Assert.Single(findings, f => f.Code == FindingCode.DnsNoResponse).Title);
        Assert.DoesNotContain(findings, f => f.Code is FindingCode.DnsAnswersMatch or FindingCode.DnsAnswersDiffer);
    }

    /// <summary>A resolver with one fixed record per type; null data means the query times out.</summary>
    /// <param name="server">The server's description.</param>
    /// <param name="records">The record data by type.</param>
    private sealed class FakeResolver(string server, (DnsRecordType Type, string? Data)[] records) : IDnsResolver
    {
        /// <inheritdoc />
        public string ServerDescription => server;

        /// <inheritdoc />
        public Task<DnsResponse> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken = default)
        {
            var data = records.Single(r => r.Type == type).Data;
            return Task.FromResult(new DnsResponse
            {
                QueryName = name,
                QueryType = type,
                Server = server,
                Status = data is null ? DnsResponseStatus.Timeout : DnsResponseStatus.NoError,
                StatusText = data is null ? "timed out" : "NOERROR",
                Error = data is null ? "The query timed out" : null,
                RecursionAvailable = true,
                Answers = data is null ? [] : [new DnsRecord(name, type, 300, data)],
            });
        }
    }
}
