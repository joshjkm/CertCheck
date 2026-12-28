using System.Text;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="CaaChecker"/>: finding the CAA set that applies to each certificate name (RFC 8659) and whether
/// it allows the issuing CA.
/// </summary>
public sealed class CaaCheckerTests
{
    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// The test certificates: a public hierarchy, whose issuing CA is in the CCADB list with "ca.test" and
    /// "ca-alias.test", and a private one.
    /// </summary>
    private static class Pki
    {
        /// <summary>The public root.</summary>
        public static readonly TestCert PublicRoot = TestPki.Root("CertCheck CAA Public Root");
        /// <summary>The public issuing CA, listed in CCADB by <see cref="Identifiers"/>.</summary>
        public static readonly TestCert PublicIssuer = TestPki.Intermediate(PublicRoot, "CertCheck CAA Issuing CA");
        /// <summary>A public issuing CA that isn't in the CCADB list.</summary>
        public static readonly TestCert UnlistedIssuer = TestPki.Intermediate(PublicRoot, "CertCheck CAA Unlisted CA");
        /// <summary>The private root, which isn't in the public root list.</summary>
        public static readonly TestCert PrivateRoot = TestPki.Root("CertCheck CAA Private Root");
        /// <summary>The private issuing CA.</summary>
        public static readonly TestCert PrivateIssuer = TestPki.Intermediate(PrivateRoot, "CertCheck CAA Private CA");
    }

    /// <summary>
    /// Builds a CCADB CAA identifier list with one entry: the public issuing CA, recognizing
    /// <paramref name="domains"/>.
    /// </summary>
    private static CaaIdentifierList Identifiers(string domains = "www.ca.test, ca.test, ca-alias.test") =>
        CaaIdentifierList.Parse(Encoding.UTF8.GetBytes(
            "\"Subject\",\"Subject Key Identifier (Hex)\",\"Intermediate Certificate\",\"Recognized CAA Domains\",\r\n" +
            $"\"CN=CertCheck CAA Issuing CA\",\"{KeyId(Pki.PublicIssuer)}\",\"CertCheck CAA Issuing CA\",\"{domains}\"\r\n"), minimumRows: 1);

    /// <summary>
    /// Returns the normalized subject key identifier of <paramref name="certificate"/>, as the CCADB list holds it.
    /// </summary>
    private static string KeyId(TestCert certificate)
    {
        using var ossl = certificate.ToOssl();
        return CaaIdentifierList.NormalizeKeyId(ossl.Info.SubjectKeyIdentifier)!;
    }

    /// <summary>
    /// Analyzes the chain <paramref name="certificates"/>, end-entity certificate first, against a trust store that
    /// holds both test roots and lists only the public one as public.
    /// </summary>
    private static ChainAnalysis Analyze(params TestCert[] certificates)
    {
        using var store = new InMemoryTrustStore([Pki.PublicRoot.ToOssl(), Pki.PrivateRoot.ToOssl()], "Test trust store");
        store.UsePublicRoots(TestBundles.List(Pki.PublicRoot));
        var ossl = certificates.Select(c => c.ToOssl()).ToList();
        try
        {
            return new ChainAnalyzer(store).Analyze(ossl, null, cancellationToken: Ct);
        }
        finally
        {
            ossl.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// Analyzes a leaf from the public issuing CA, sent with that CA, whose common name is the first of
    /// <paramref name="names"/> and whose DNS names are all of them.
    /// </summary>
    private static ChainAnalysis Leaf(params string[] names) => Analyze(TestPki.Leaf(Pki.PublicIssuer, names[0], names, rsa: false), Pki.PublicIssuer);

    /// <summary>Runs the CAA check of <paramref name="analysis"/> against <paramref name="server"/>.</summary>
    /// <param name="server">The DNS server that answers the CAA queries.</param>
    /// <param name="analysis">The chain analysis whose end-entity certificate is checked.</param>
    /// <param name="identifiers">The CCADB identifiers, or null for the list from <see cref="Identifiers"/>.</param>
    /// <param name="noList">Whether to check without a CCADB list, as when it isn't loaded.</param>
    /// <param name="timeout">
    /// The timeout per query, or null for 3 seconds: generous, so that a busy test machine doesn't turn answers into
    /// timeouts.
    /// </param>
    private static async Task<CaaReport> Check(TestDnsServer server, ChainAnalysis analysis, CaaIdentifierList? identifiers = null, bool noList = false,
        TimeSpan? timeout = null)
    {
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = server.Address, Timeout = timeout ?? TimeSpan.FromSeconds(3), Retries = 0 }, Ct);
        return await new CaaChecker(resolver, noList ? null : identifiers ?? Identifiers()).CheckAsync(analysis, Ct);
    }

    /// <summary>
    /// Returns the one finding with <paramref name="code"/> in <paramref name="report"/>, failing the test unless there
    /// is exactly one.
    /// </summary>
    private static Finding Single(CaaReport report, FindingCode code) => Assert.Single(report.AllFindings, f => f.Code == code);

    // ---- Verdicts ----

    /// <summary>
    /// Verifies that when no name up to the top-level domain has CAA records, the names share one set owned by the
    /// top-level domain and the report is informational.
    /// </summary>
    [Fact]
    public async Task NoCaaAnywhere_Info()
    {
        using var server = new TestDnsServer(new TestZone());
        var report = await Check(server, Leaf("www.example.test", "example.test"));

        Assert.Equal(CaaIssuerKind.Known, report.IssuerKind);
        var set = Assert.Single(report.Sets);
        Assert.Equal("test", set.Owner);
        Assert.Equal(["www.example.test", "example.test"], set.Names);
        Assert.Equal(Severity.Info, Single(report, FindingCode.CaaNone).Severity);
        Assert.Equal(Severity.Info, report.Severity);
    }

    /// <summary>
    /// Verifies that a CAA record at the domain apex that allows the issuing CA is reported as authorized, with the
    /// record text and the CA's CCADB domains.
    /// </summary>
    [Fact]
    public async Task CaaAtApex_AllowsTheIssuer_Ok()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Leaf("www.example.test", "example.test"));

        var set = Assert.Single(report.Sets);
        Assert.Equal("example.test", set.Owner);
        Assert.Equal(["0 issue \"ca.test\""], set.RecordTexts);
        Assert.Equal(Severity.Ok, Single(report, FindingCode.CaaAuthorized).Severity);
        Assert.Equal(Severity.Ok, report.Severity);
        Assert.Equal(["www.ca.test", "ca.test", "ca-alias.test"], report.IssuerDomains);
    }

    /// <summary>
    /// Verifies that a CAA record allowing only another CA is a warning that names the issuing CA, the allowed CA, the
    /// issuing CA's domains and the record to add.
    /// </summary>
    [Fact]
    public async Task CaaAtApex_OtherCa_WarningNamesBothAndTheFix()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "other-ca.test"));
        var report = await Check(server, Leaf("www.example.test"));

        var finding = Single(report, FindingCode.CaaNotAuthorized);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("other-ca.test", finding.Detail);
        Assert.Contains("www.ca.test, ca.test, ca-alias.test", finding.Detail);
        Assert.Contains("example.test. CAA 0 issue \"ca.test\"", finding.Detail);
        Assert.Contains("CertCheck CAA Issuing CA", finding.Title);
    }

    /// <summary>
    /// Verifies that an issue record naming any of the issuing CA's CCADB domains, in any letter case, authorizes it.
    /// </summary>
    [Fact]
    public async Task AnyOfTheCasDomains_Matches()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "other-ca.test").Caa("example.test", 0, "issue", "CA-Alias.TEST"));
        var report = await Check(server, Leaf("www.example.test"));

        Assert.Equal(Severity.Ok, Single(report, FindingCode.CaaAuthorized).Severity);
    }

    /// <summary>Verifies that CAA property tags match in any letter case.</summary>
    [Fact]
    public async Task TagsAreCaseInsensitive()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "ISSUE", "ca.test"));
        Assert.Equal(Severity.Ok, (await Check(server, Leaf("www.example.test"))).Severity);
    }

    // ---- Finding the relevant set ----

    /// <summary>
    /// Verifies that the climb up the parent names stops at the first name with CAA records, ignoring records higher
    /// up.
    /// </summary>
    [Fact]
    public async Task ClimbStopsAtFirstNonEmptySet()
    {
        using var server = new TestDnsServer(new TestZone()
            .Caa("a.example.test", 0, "issue", "ca.test")
            .Caa("example.test", 0, "issue", "other-ca.test"));
        var report = await Check(server, Leaf("www.a.example.test"));

        Assert.Equal("a.example.test", Assert.Single(report.Sets).Owner);
        Assert.Equal(Severity.Ok, report.Severity);
    }

    /// <summary>
    /// Verifies that the climb queries each parent name once, up to and including the top-level domain, and never
    /// queries the DNS root.
    /// </summary>
    [Fact]
    public async Task ClimbIncludesTheTopLevelDomain_NeverTheRoot()
    {
        using var server = new TestDnsServer(new TestZone());
        await Check(server, Leaf("www.example.test"));

        Assert.Equal(1, server.QueryCount("www.example.test", DnsRecordType.CAA));
        Assert.Equal(1, server.QueryCount("example.test", DnsRecordType.CAA));
        Assert.Equal(1, server.QueryCount("test", DnsRecordType.CAA));
        Assert.DoesNotContain(server.Queries, q => q.Name is "" or ".");
    }

    /// <summary>
    /// Verifies that CAA records at a CNAME target apply to the alias, and the set records the target they were found
    /// at.
    /// </summary>
    [Fact]
    public async Task CnameTargetWithCaa_IsUsed()
    {
        using var server = new TestDnsServer(new TestZone()
            .Cname("www.example.test", "cdn.provider.test")
            .Caa("cdn.provider.test", 0, "issue", "ca.test")
            .Caa("example.test", 0, "issue", "other-ca.test"));
        var report = await Check(server, Leaf("www.example.test"));

        var set = Assert.Single(report.Sets);
        Assert.Equal("www.example.test", set.Owner);
        Assert.Equal("cdn.provider.test", set.ViaCname);
        Assert.Equal(Severity.Ok, report.Severity);
    }

    /// <summary>
    /// Verifies that when a CNAME target has no CAA records, the climb continues from the alias's parent, not the
    /// target's.
    /// </summary>
    [Fact]
    public async Task CnameTargetWithoutCaa_ClimbsFromTheOriginalName()
    {
        using var server = new TestDnsServer(new TestZone()
            .Cname("www.example.test", "cdn.provider.test")
            .Caa("provider.test", 0, "issue", "other-ca.test")
            .Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Leaf("www.example.test"));

        Assert.Equal("example.test", Assert.Single(report.Sets).Owner);
        Assert.Equal(Severity.Ok, report.Severity);
    }

    /// <summary>
    /// Verifies that a CNAME whose target doesn't exist counts as no CAA records, so the climb continues to the parent.
    /// </summary>
    [Fact]
    public async Task DanglingCname_IsTreatedAsEmpty()
    {
        using var server = new TestDnsServer(new TestZone()
            .Cname("www.example.test", "gone.provider.test")
            .Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Leaf("www.example.test"));

        Assert.Equal("example.test", Assert.Single(report.Sets).Owner);
    }

    /// <summary>
    /// Verifies that names with the same relevant set are grouped into one set in certificate order, and the shared
    /// parent is queried only once.
    /// </summary>
    [Fact]
    public async Task NamesSharingASet_AreGrouped_AndQueriesAreCached()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Leaf("a.example.test", "b.example.test", "example.test", "c.example.test"));

        var set = Assert.Single(report.Sets);
        Assert.Equal(["a.example.test", "b.example.test", "example.test", "c.example.test"], set.Names);
        Assert.Equal(1, server.QueryCount("example.test", DnsRecordType.CAA));
    }

    /// <summary>Verifies that names under different domains get separate sets, each with its own severity.</summary>
    [Fact]
    public async Task DifferentSets_AreSeparate()
    {
        using var server = new TestDnsServer(new TestZone()
            .Caa("example.test", 0, "issue", "ca.test")
            .Caa("other.test", 0, "issue", "other-ca.test"));
        var report = await Check(server, Leaf("www.example.test", "www.other.test"));

        Assert.Equal(["example.test", "other.test"], report.Sets.Select(s => s.Owner));
        Assert.Equal(Severity.Ok, report.Sets[0].Severity);
        Assert.Equal(Severity.Warning, report.Sets[1].Severity);
    }

    // ---- Wildcards ----

    /// <summary>
    /// Verifies that a wildcard name is checked against issuewild when the set has it, with its own wildcard finding,
    /// while plain names are checked against issue.
    /// </summary>
    [Fact]
    public async Task Wildcard_UsesIssuewild_WhenPresent()
    {
        using var server = new TestDnsServer(new TestZone()
            .Caa("example.test", 0, "issue", "ca.test")
            .Caa("example.test", 0, "issuewild", "other-ca.test"));
        var report = await Check(server, Leaf("example.test", "*.example.test"));

        var set = Assert.Single(report.Sets);
        Assert.Equal(["example.test", "*.example.test"], set.Names);
        Assert.Contains(set.Findings, f => f.Code == FindingCode.CaaAuthorized && f.Detail.StartsWith("For example.test:", StringComparison.Ordinal));
        var wildcard = Single(report, FindingCode.CaaNotAuthorized);
        Assert.EndsWith("for wildcard certificates", wildcard.Title);
        Assert.Contains("*.example.test", wildcard.Detail);
        Assert.Contains("CAA 0 issuewild \"ca.test\"", wildcard.Detail);
    }

    /// <summary>
    /// Verifies that wildcard and plain names both checked against issue share one finding that names both and doesn't
    /// mention wildcards.
    /// </summary>
    [Fact]
    public async Task WildcardAndPlainNamesUsingIssue_GetOneFinding()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "other-ca.test"));
        var report = await Check(server, Leaf("example.test", "*.example.test"));

        var finding = Single(report, FindingCode.CaaNotAuthorized);
        Assert.Contains("example.test, *.example.test", finding.Detail);
        Assert.DoesNotContain("wildcard", finding.Title);
    }

    /// <summary>Verifies that a wildcard name is checked against issue when the set has no issuewild records.</summary>
    [Fact]
    public async Task Wildcard_FallsBackToIssue()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        Assert.Equal(Severity.Ok, (await Check(server, Leaf("*.example.test"))).Severity);
    }

    /// <summary>
    /// Verifies that issuewild records don't restrict a plain name, so a set with only issuewild is reported as no
    /// restriction.
    /// </summary>
    [Fact]
    public async Task NonWildcard_IgnoresIssuewild()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issuewild", "other-ca.test"));
        var report = await Check(server, Leaf("www.example.test"));

        Assert.Equal(Severity.Info, Single(report, FindingCode.CaaNone).Severity);
        Assert.DoesNotContain(report.AllFindings, f => f.Code == FindingCode.CaaNotAuthorized);
    }

    // ---- No CA may issue, malformed, parameters ----

    /// <summary>
    /// Verifies that an issue record with the value ";" is a warning that no CA may issue, quoting the record.
    /// </summary>
    [Fact]
    public async Task IssueSemicolon_NoCaMayIssue()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", ";"));
        var finding = Single(await Check(server, Leaf("www.example.test")), FindingCode.CaaNoIssuance);

        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("0 issue \";\"", finding.Detail);
    }

    /// <summary>
    /// Verifies that a critical property with an unknown tag means no CA may issue, even when an issue record allows
    /// the issuing CA.
    /// </summary>
    [Fact]
    public async Task CriticalUnknownTag_NoCaMayIssue()
    {
        using var server = new TestDnsServer(new TestZone()
            .Caa("example.test", 0, "issue", "ca.test")
            .Caa("example.test", 128, "tbs", "unknown"));
        var report = await Check(server, Leaf("www.example.test"));

        Assert.Contains("128 tbs", Single(report, FindingCode.CaaNoIssuance).Detail);
        Assert.DoesNotContain(report.AllFindings, f => f.Code == FindingCode.CaaAuthorized);
    }

    /// <summary>Verifies that the critical flag on a known tag such as issue doesn't change the result.</summary>
    [Fact]
    public async Task CriticalKnownTag_IsNormal()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 128, "issue", "ca.test"));
        Assert.Equal(Severity.Ok, (await Check(server, Leaf("www.example.test"))).Severity);
    }

    /// <summary>
    /// Verifies that a malformed issue value is reported as a warning and, since it allows no CA, gives a warning that
    /// no CA may issue.
    /// </summary>
    [Fact]
    public async Task MalformedIssueValue_ReportedAndAllowsNoCa()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca test!"));
        var report = await Check(server, Leaf("www.example.test"));

        Assert.Equal(Severity.Warning, Single(report, FindingCode.CaaMalformed).Severity);
        Assert.Equal(Severity.Warning, Single(report, FindingCode.CaaNoIssuance).Severity);
    }

    /// <summary>
    /// Verifies that issue parameters such as accounturi and validationmethods are reported as information and don't
    /// stop the domain from matching.
    /// </summary>
    [Fact]
    public async Task Parameters_InfoAndStillMatches()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test; accounturi=https://ca.test/acct/1; validationmethods=dns-01"));
        var report = await Check(server, Leaf("www.example.test"));

        Single(report, FindingCode.CaaAuthorized);
        var parameters = Single(report, FindingCode.CaaParameters);
        Assert.Contains("accounturi=https://ca.test/acct/1; validationmethods=dns-01", parameters.Detail);
    }

    /// <summary>
    /// Verifies that a record for the issuing CA with a parameter that isn't <c>tag=value</c> allows no CA (RFC 8659
    /// §4.2).
    /// </summary>
    [Fact]
    public async Task MalformedParameter_AllowsNoCa()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test; policy"));
        var report = await Check(server, Leaf("www.example.test"));

        Single(report, FindingCode.CaaMalformed);
        Single(report, FindingCode.CaaNoIssuance);
        Assert.DoesNotContain(report.AllFindings, f => f.Code == FindingCode.CaaAuthorized);
    }

    /// <summary>Verifies that a set with only an iodef record is reported as not restricting issuance.</summary>
    [Fact]
    public async Task OnlyIodef_DoesNotRestrict()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "iodef", "mailto:security@example.test"));
        var report = await Check(server, Leaf("www.example.test"));

        Assert.Equal(Severity.Info, report.Severity);
        Assert.Contains("doesn't restrict", Single(report, FindingCode.CaaNone).Title);
    }

    // ---- Lookup failures ----

    /// <summary>
    /// Verifies that a SERVFAIL answer is a lookup-failed warning naming the response code, and the climb stops there
    /// without querying the parent.
    /// </summary>
    [Fact]
    public async Task LookupServerFailure_Warning()
    {
        using var server = new TestDnsServer(new TestZone().Fail("www.example.test", 2).Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Leaf("www.example.test"));

        var finding = Single(report, FindingCode.CaaLookupFailed);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("SERVFAIL", finding.Detail);
        Assert.Contains("SERVFAIL", report.Sets[0].LookupFailure);
        Assert.Equal(0, server.QueryCount("example.test", DnsRecordType.CAA));
    }

    /// <summary>Verifies that a CAA query that times out is a lookup-failed warning.</summary>
    [Fact]
    public async Task LookupTimeout_Warning()
    {
        using var server = new TestDnsServer(new TestZone()) { Silent = true };
        var report = await Check(server, Leaf("www.example.test"), timeout: TimeSpan.FromMilliseconds(300));

        Assert.Equal(Severity.Warning, Single(report, FindingCode.CaaLookupFailed).Severity);
    }

    // ---- The issuing CA ----

    /// <summary>
    /// Verifies that the issuing CA is found in the CCADB list by the leaf's authority key identifier when the
    /// intermediate isn't sent.
    /// </summary>
    [Fact]
    public async Task IssuerFoundByAuthorityKeyId_WithoutTheServedIntermediate()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var analysis = Analyze(TestPki.Leaf(Pki.PublicIssuer, "www.example.test", rsa: false));

        var report = await Check(server, analysis);

        Assert.Equal(CaaIssuerKind.Known, report.IssuerKind);
        Assert.Equal(Severity.Ok, report.Severity);
    }

    /// <summary>
    /// Verifies that an issuing CA missing from the CCADB list gets an informational finding that lists the CAs the
    /// records allow and says it isn't in CCADB.
    /// </summary>
    [Fact]
    public async Task IssuerNotInList_InfoListsTheAllowedCas()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Analyze(TestPki.Leaf(Pki.UnlistedIssuer, "www.example.test", rsa: false), Pki.UnlistedIssuer));

        Assert.Equal(CaaIssuerKind.NotInList, report.IssuerKind);
        var finding = Single(report, FindingCode.CaaIssuerUnknown);
        Assert.Equal(Severity.Info, finding.Severity);
        Assert.Contains("allows only ca.test", finding.Title);
        Assert.Contains("isn't in CCADB", finding.Detail);
    }

    /// <summary>
    /// Verifies that without a CCADB list the issuer kind is list-unavailable and the finding says the list isn't
    /// loaded.
    /// </summary>
    [Fact]
    public async Task ListNotLoaded_ListUnavailableInfo()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Leaf("www.example.test"), noList: true);

        Assert.Equal(CaaIssuerKind.ListUnavailable, report.IssuerKind);
        Assert.Contains("isn't loaded", Single(report, FindingCode.CaaIssuerUnknown).Detail);
    }

    /// <summary>
    /// Verifies that an issuing CA that CCADB lists without CAA domains gets no verdict, only a finding saying so.
    /// </summary>
    [Fact]
    public async Task CaWithNoDomainsInCcadb_NoVerdict()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Leaf("www.example.test"), Identifiers(domains: ""));

        Assert.Equal(CaaIssuerKind.NoDomainsListed, report.IssuerKind);
        Assert.Contains("lists no CAA domain", Single(report, FindingCode.CaaIssuerUnknown).Detail);
    }

    /// <summary>
    /// Verifies that a certificate from a private CA gets an informational finding that CAA doesn't apply, and no CAA
    /// queries are sent.
    /// </summary>
    [Fact]
    public async Task PrivateCa_CaaDoesNotApply_NoQueries()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var report = await Check(server, Analyze(TestPki.Leaf(Pki.PrivateIssuer, "www.example.test", rsa: false), Pki.PrivateIssuer, Pki.PrivateRoot));

        Assert.Equal(CaaIssuerKind.PrivateCa, report.IssuerKind);
        Assert.Equal(Severity.Info, Single(report, FindingCode.CaaPrivateCa).Severity);
        Assert.Empty(report.Sets);
        Assert.Empty(server.Queries);
    }

    /// <summary>
    /// Verifies that a self-signed certificate is treated as issued by a private CA, without CAA queries.
    /// </summary>
    [Fact]
    public async Task SelfSigned_CaaDoesNotApply()
    {
        using var server = new TestDnsServer(new TestZone());
        var report = await Check(server, Analyze(TestPki.SelfSignedLeaf("www.example.test")));

        Assert.Equal(CaaIssuerKind.PrivateCa, report.IssuerKind);
        Assert.Empty(server.Queries);
    }

    // ---- Names ----

    /// <summary>Verifies that IP address subject alternative names are not checked for CAA.</summary>
    [Fact]
    public async Task IpAddressSans_AreSkipped()
    {
        using var server = new TestDnsServer(new TestZone());
        var analysis = Analyze(TestPki.Leaf(Pki.PublicIssuer, "www.example.test", ["www.example.test"], ["192.0.2.1"], rsa: false), Pki.PublicIssuer);

        var report = await Check(server, analysis);

        Assert.Equal(["www.example.test"], Assert.Single(report.Sets).Names);
    }

    /// <summary>
    /// Verifies that only the first 50 names are checked, with an informational finding counting the names skipped and
    /// no queries for them.
    /// </summary>
    [Fact]
    public async Task MoreThan50Names_TheRestAreSkipped()
    {
        using var server = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "ca.test"));
        var names = Enumerable.Range(1, 53).Select(i => $"host{i}.example.test").ToArray();

        var report = await Check(server, Leaf(names));

        Assert.Equal(3, report.SkippedNames);
        Assert.Equal(50, Assert.Single(report.Sets).Names.Count);
        Assert.Contains("3 names not checked", Single(report, FindingCode.CaaNamesSkipped).Title);
        Assert.Equal(0, server.QueryCount("host51.example.test", DnsRecordType.CAA));
    }

    /// <summary>Verifies that the check throws <see cref="OperationCanceledException"/> when cancelled.</summary>
    [Fact]
    public async Task Cancelled_Throws()
    {
        using var server = new TestDnsServer(new TestZone());
        using var cancel = new CancellationTokenSource();
        await cancel.CancelAsync();
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = server.Address }, Ct);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            new CaaChecker(resolver, Identifiers()).CheckAsync(Leaf("www.example.test"), cancel.Token));
    }

    /// <summary>
    /// Verifies that an issue value is parsed into its normalized domain, malformed flag and parameter count.
    /// </summary>
    [Theory]
    [InlineData("ca.test", "ca.test", false, 0)]
    [InlineData(" CA.Test. ; accounturi=x ", "ca.test", false, 1)]
    [InlineData(";", null, false, 0)]
    [InlineData("", null, false, 0)]
    [InlineData("ca_test", "ca_test", true, 0)]
    [InlineData("-ca.test", "-ca.test", true, 0)]
    [InlineData("ca.test;", "ca.test", false, 0)]
    [InlineData("ca.test; a-b = x=y\t;c=", "ca.test", false, 2)]
    [InlineData("ca.test; policy", "ca.test", true, 1)]
    [InlineData("ca.test; =x", "ca.test", true, 1)]
    [InlineData("ca.test; a_b=x", "ca.test", true, 1)]
    [InlineData("ca.test; a=x y", "ca.test", true, 1)]
    [InlineData("ca.test; a=x;", "ca.test", true, 2)]
    [InlineData("ca.test\n", "ca.test\n", true, 0)]
    [InlineData("; policy", null, true, 1)]
    public void ParseIssueValue(string value, string? domain, bool malformed, int parameters)
    {
        var parsed = CaaChecker.Parse(new CaaProperty(0, "issue", value))!;
        Assert.Equal(domain, parsed.Domain);
        Assert.Equal(malformed, parsed.Malformed);
        Assert.Equal(parameters, parsed.Parameters.Count);
    }
}
