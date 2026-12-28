using System.Security.Cryptography;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Email;
using CertCheck.Core.Http;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="EmailChecker"/> and its analyzers: MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT and DNSSEC.
/// </summary>
public sealed class EmailCheckerTests : IDisposable
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>A 2048-bit RSA public key in base64, as in a DKIM record's p= tag.</summary>
    private static readonly Lazy<string> Rsa2048 = new(() => Convert.ToBase64String(RSA.Create(2048).ExportSubjectPublicKeyInfo()));
    /// <summary>A 1024-bit RSA public key in base64, a weak DKIM key.</summary>
    private static readonly Lazy<string> Rsa1024 = new(() => Convert.ToBase64String(RSA.Create(1024).ExportSubjectPublicKeyInfo()));
    /// <summary>A 512-bit RSA public key in base64, a DKIM key that receivers ignore.</summary>
    private static readonly Lazy<string> Rsa512 = new(() => Convert.ToBase64String(RSA.Create(512).ExportSubjectPublicKeyInfo()));
    /// <summary>
    /// A Public Suffix List in which <c>co.test</c> is a public suffix, like <c>co.uk</c>: <c>example.co.test</c> is an
    /// Organizational Domain.
    /// </summary>
    private static readonly PublicSuffixList CoTestSuffixes = PublicSuffixList.Parse(
        "// ===BEGIN ICANN DOMAINS===\ntest\nco.test\n// ===END ICANN DOMAINS===\n"u8, minimumRules: 1);
    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The DNS server the checks query; each test adds the records it needs to its zone.</summary>
    private readonly TestDnsServer _dns = new();

    /// <summary>Stops the test DNS server.</summary>
    public void Dispose() => _dns.Dispose();

    /// <summary>Gets the zone the test DNS server answers from.</summary>
    private TestZone Zone => _dns.Zone;

    /// <summary>
    /// Adds <paramref name="domain"/> with everything configured correctly: two MX hosts, SPF with an include, DMARC
    /// with p=reject and a DKIM key for selector1.
    /// </summary>
    private TestZone GoodDomain(string domain = "example.test") => Zone
        .Mx(domain, 10, $"mail1.{domain}")
        .Mx(domain, 20, $"mail2.{domain}")
        .A($"mail1.{domain}", "192.0.2.25")
        .A($"mail2.{domain}", "192.0.2.26")
        .A(domain, "192.0.2.80")
        .Txt(domain, "v=spf1 mx include:_spf.provider.test -all")
        .Txt(domain, "google-site-verification=abc123")
        .Txt("_spf.provider.test", "v=spf1 ip4:198.51.100.0/24 ip6:2001:db8::/32 ~all")
        .Txt($"_dmarc.{domain}", $"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}")
        .Txt($"selector1._domainkey.{domain}", $"v=DKIM1; k=rsa; p={Rsa2048.Value}");

    /// <summary>
    /// Runs the e-mail check of <paramref name="domain"/> against the test DNS server, with the given DKIM
    /// <paramref name="selectors"/>, MTA-STS policy <paramref name="fetcher"/> and Public Suffix List (null for the
    /// built-in copy).
    /// </summary>
    private async Task<EmailReport> Check(string domain = "example.test", IReadOnlyList<string>? selectors = null, IMtaStsPolicyFetcher? fetcher = null,
        PublicSuffixList? publicSuffixes = null)
    {
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);
        return await new EmailChecker(resolver, fetcher) { PublicSuffixes = publicSuffixes }
            .CheckAsync(new EmailRequest { Domain = domain, DkimSelectors = selectors ?? [] }, Ct);
    }


    /// <summary>
    /// Runs the e-mail check of example.test with DNSSEC validated against <paramref name="network"/>, without checking
    /// the mail servers' TLS.
    /// </summary>
    private async Task<EmailReport> CheckWithDnssec(TestDnssecNetwork network)
    {
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);
        var validator = new CertCheck.Core.Dns.Dnssec.DnssecValidator(network, network.Anchors);
        return await new EmailChecker(resolver, dnssec: validator).CheckAsync(
            new EmailRequest { Domain = "example.test", CheckMailServerTls = false, Now = new DateTimeOffset(2026, 11, 25, 12, 0, 0, TimeSpan.Zero) }, Ct);
    }

    /// <summary>
    /// Verifies that a signed domain gets DNSSEC and DANE sections, with a secure DNSSEC section showing the chain of
    /// trust and the DS records.
    /// </summary>
    [Fact]
    public async Task Dnssec_SignedDomain_HasASecureCard()
    {
        GoodDomain();
        var report = await CheckWithDnssec(TestDnssecNetwork.Standard().SignAll());

        Assert.Equal(["MX", "SPF", "DMARC", "DKIM", "MTA-STS", "TLS-RPT", "DNSSEC", "DANE"], report.Sections.Select(s => s.Title));
        var dnssec = report.Section("DNSSEC")!;
        Assert.Equal("Secure", dnssec.Summary);
        Assert.Equal("example.test MX", dnssec.QueriedName);
        Assert.Equal(Severity.Ok, dnssec.Severity);
        Assert.Contains(dnssec.Details, d => d.Label == "Chain" && d.Value == ". → test → example.test");
        Assert.Contains(dnssec.Records, r => r.StartsWith("DS ", StringComparison.Ordinal));
        Assert.Equal(CertCheck.Core.Dns.Dnssec.DnssecStatus.Secure, report.Dnssec!.Status);
        Assert.Contains("== DNSSEC: Secure ==", EmailChecker.ToText(report));
    }

    /// <summary>
    /// Verifies that an unsigned domain under signed parents gets an informational DNSSEC section without records.
    /// </summary>
    [Fact]
    public async Task Dnssec_UnsignedDomain_IsInfo()
    {
        GoodDomain();
        var network = new TestDnssecNetwork();
        network.Add(new TestSignedZone(".", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)));
        network.Add(new TestSignedZone("example.test")).Add("@ 300 IN MX 10 mail1.example.test.");

        var report = await CheckWithDnssec(network.SignAll());

        var dnssec = report.Section("DNSSEC")!;
        Assert.Equal("Not signed", dnssec.Summary);
        Assert.Equal(Severity.Info, dnssec.Severity);
        Assert.Empty(dnssec.Records);
    }

    /// <summary>Verifies that a domain whose signatures have expired gets a DNSSEC error.</summary>
    [Fact]
    public async Task Dnssec_BrokenDomain_IsAnError()
    {
        GoodDomain();
        var network = TestDnssecNetwork.Standard();
        network.Zone("example.test").Expiration = new DateTimeOffset(2026, 11, 20, 0, 0, 0, TimeSpan.Zero);

        var report = await CheckWithDnssec(network.SignAll());

        Assert.Equal(Severity.Error, report.Section("DNSSEC")!.Severity);
        Assert.Contains(report.AllFindings, f => f.Code == FindingCode.DnssecBogus);
    }

    /// <summary>
    /// Verifies that a well-configured domain, given as an e-mail address, passes every check with the expected
    /// summaries and no warnings.
    /// </summary>
    [Fact]
    public async Task WellConfiguredDomain_PassesEveryCheck()
    {
        GoodDomain();
        var report = await Check("Someone@Example.TEST");

        Assert.Equal("example.test", report.Domain);
        Assert.Equal(["MX", "SPF", "DMARC", "DKIM", "MTA-STS", "TLS-RPT"], report.Sections.Select(s => s.Title));
        Assert.DoesNotContain(report.AllFindings, f => f.Severity >= Severity.Warning);
        Assert.True(report.AnyResponse);

        var mx = report.Section("MX")!;
        Assert.Equal("2 mail servers", mx.Summary);
        Assert.Contains(mx.Findings, f => f.Code == FindingCode.MxFound);
        Assert.Equal(["10 mail1.example.test.", "20 mail2.example.test."], mx.Records);

        var spf = report.Section("SPF")!;
        Assert.Equal("-all · 2/10 lookups", spf.Summary);
        Assert.Contains(spf.Tree, l => l.Contains("include:_spf.provider.test", StringComparison.Ordinal));
        Assert.Contains(spf.Findings, f => f.Code == FindingCode.SpfValid);

        Assert.Equal("p=reject", report.Section("DMARC")!.Summary);
        Assert.Contains(report.Section("DMARC")!.Findings, f => f.Code == FindingCode.DmarcPolicyEnforced);

        var dkim = report.Section("DKIM")!;
        Assert.Equal("1 key", dkim.Summary);
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimKeyValid && f.Title == "selector1: RSA 2048-bit key");

        Assert.Contains(report.Section("MTA-STS")!.Findings, f => f.Code == FindingCode.MtaStsNotConfigured && f.Severity == Severity.Info);
        Assert.Contains(report.Section("TLS-RPT")!.Findings, f => f.Code == FindingCode.TlsRptMissing && f.Severity == Severity.Info);
        Assert.Contains("== SPF: -all", EmailChecker.ToText(report));
    }

    /// <summary>Verifies that a domain that doesn't exist gives one general finding and no sections.</summary>
    [Fact]
    public async Task MissingDomain_StopsAfterOneFinding()
    {
        var report = await Check("nothing.example.test");
        Assert.Empty(report.Sections);
        Assert.Equal(FindingCode.EmailDomainNotFound, Assert.Single(report.GeneralFindings).Code);
    }

    /// <summary>
    /// Verifies that a DNS server that doesn't answer is reported as a failed lookup, not as missing records.
    /// </summary>
    [Fact]
    public async Task UnreachableServer_IsReportedAsLookupFailure()
    {
        _dns.Silent = true;
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromMilliseconds(300), Retries = 0 }, Ct);
        var report = await new EmailChecker(resolver).CheckAsync(new EmailRequest { Domain = "example.test", DkimSelectors = ["s1"] }, Ct);
        Assert.False(report.AnyResponse);
        Assert.Contains(report.Section("MX")!.Findings, f => f.Code == FindingCode.EmailLookupFailed && f.Title.Contains("No response"));
    }

    /// <summary>
    /// Verifies that the domain is extracted from a URL, a mailto: link or a plain domain, and that input without a
    /// full domain throws <see cref="DnsInputException"/>.
    /// </summary>
    [Theory]
    [InlineData("example.test", "")]
    [InlineData("a@b", "not a full domain")]
    public void ParseDomain_RequiresAFullDomain(string input, string error)
    {
        if (error.Length == 0)
        {
            Assert.Equal("example.test", EmailChecker.ParseDomain("https://EXAMPLE.test/contact"));
            Assert.Equal("example.test", EmailChecker.ParseDomain("mailto:info@example.test"));
            Assert.Equal(input, EmailChecker.ParseDomain(input));
        }
        else
        {
            Assert.Contains(error, Assert.Throws<DnsInputException>(() => EmailChecker.ParseDomain(input)).Message);
        }
    }

    // ---- MX ----

    /// <summary>Verifies that MX hosts that are aliases, don't resolve or are IP addresses are each reported.</summary>
    [Fact]
    public async Task Mx_ProblemsAreReported()
    {
        Zone.Mx("example.test", 10, "alias.example.test")
            .Cname("alias.example.test", "real-mx.example.test")
            .A("real-mx.example.test", "192.0.2.25")
            .Mx("example.test", 20, "gone.example.test")
            .Mx("example.test", 30, "192.0.2.99");
        var mx = (await Check()).Section("MX")!;
        Assert.Contains(mx.Findings, f => f.Code == FindingCode.MxIsAlias && f.Severity == Severity.Warning && f.Detail.Contains("real-mx.example.test"));
        Assert.Contains(mx.Findings, f => f.Code == FindingCode.MxHostUnresolved && f.Title.Contains("gone.example.test"));
        Assert.Contains(mx.Findings, f => f.Code == FindingCode.MxIsAddress);
        Assert.DoesNotContain(mx.Findings, f => f.Code == FindingCode.MxFound);
    }

    /// <summary>
    /// Verifies that when an MX host is an alias for a name without an address, no finding advises pointing the MX at that
    /// name.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Mx_AliasForANameWithoutAnAddress_IsntRecommended(bool targetExists)
    {
        Zone.Mx("example.test", 10, "alias.example.test").Cname("alias.example.test", "old-mx.example.test");
        if (targetExists)
        {
            Zone.Txt("old-mx.example.test", "no address here");
        }

        var mx = (await Check()).Section("MX")!;

        var alias = Assert.Single(mx.Findings, f => f.Code == FindingCode.MxIsAlias);
        Assert.Contains("old-mx.example.test", alias.Detail);
        Assert.DoesNotContain("Point the MX at old-mx.example.test", alias.Detail);
        var unresolved = Assert.Single(mx.Findings, f => f.Code == FindingCode.MxHostUnresolved);
        Assert.Contains("old-mx.example.test", unresolved.Detail);
    }

    /// <summary>
    /// Verifies that a domain with only an A record has an implicit MX, one without either has none, and a null MX
    /// means no mail.
    /// </summary>
    [Fact]
    public async Task Mx_MissingOrImplicitOrNull()
    {
        Zone.A("web.example.test", "192.0.2.80").Txt("nomail.example.test", "v=spf1 -all").Mx("null.example.test", 0, ".");
        Assert.Contains((await Check("web.example.test")).Section("MX")!.Findings, f => f.Code == FindingCode.MxImplicit);
        Assert.Contains((await Check("nomail.example.test")).Section("MX")!.Findings, f => f.Code == FindingCode.MxMissing);
        var nullMx = (await Check("null.example.test")).Section("MX")!;
        Assert.Equal("Null MX (no mail)", nullMx.Summary);
        Assert.Contains(nullMx.Findings, f => f.Code == FindingCode.NullMx && f.Severity == Severity.Info);
    }

    /// <summary>Verifies that well-known mail providers are recognized from the MX host name.</summary>
    [Theory]
    [InlineData("x.mail.protection.outlook.com", "Microsoft 365")]
    [InlineData("smtp.google.com", "Google Workspace")]
    [InlineData("mx1.example.test", null)]
    public void Mx_ProviderIsRecognized(string host, string? provider) => Assert.Equal(provider, MxAnalyzer.ProviderFor(host));

    /// <summary>
    /// Verifies that only the first MX records, in preference order, are checked when there are too many, and that a
    /// finding names the others.
    /// </summary>
    [Fact]
    public async Task Mx_TooManyHosts_TheRestAreNamedAsNotChecked()
    {
        for (var i = 1; i <= MxAnalyzer.MaxHosts + 2; i++)
        {
            Zone.Mx("example.test", i, $"mx{i}.example.test").A($"mx{i}.example.test", "192.0.2.25");
        }

        var mx = (await Check()).Section("MX")!;

        Assert.Equal("34 mail servers", mx.Summary);
        var skipped = Assert.Single(mx.Findings, f => f.Title == "2 mail servers not checked");
        Assert.Equal(Severity.Info, skipped.Severity);
        Assert.Contains("mx33.example.test, mx34.example.test", skipped.Detail);
        Assert.Contains(mx.Findings, f => f.Code == FindingCode.MxFound && f.Title == "The first 32 of 34 mail servers all resolve");
        Assert.Equal(1, _dns.QueryCount("mx32.example.test", DnsRecordType.A));
        Assert.Equal(0, _dns.QueryCount("mx33.example.test", DnsRecordType.A));
    }

    // ---- SPF ----

    /// <summary>
    /// Verifies that SPF syntax errors such as invalid addresses or prefixes, missing or misspelled mechanism domains
    /// and repeated modifiers are counted.
    /// </summary>
    [Theory]
    [InlineData("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx/24 a:mail.example.test/24//64 include:_spf.example.test -all", 0)]
    [InlineData("v=spf1 ip4:192.0.2.300 -all", 1)]
    [InlineData("v=spf1 ip4:192.0.2.0/33 -all", 1)]
    [InlineData("v=spf1 ip6:192.0.2.1 -all", 1)]
    [InlineData("v=spf1 include -all", 1)]
    [InlineData("v=spf1 include/24 -all", 1)]
    [InlineData("v=spf1 exists -all", 1)]
    [InlineData("v=spf1 all:x", 1)]
    [InlineData("v=spf1 inclde:_spf.example.test -all", 1)]
    [InlineData("v=spf1 redirect=a.example.test redirect=b.example.test", 1)]
    [InlineData("v=spf1 exists:%{i}._spf.example.test -all", 0)]
    [InlineData("v=spf1 exists:%{ir}.%{v}._spf.%{d2} a:%{l1r+-/}.example.test/24 include:%{D}%%%_%-.example.test -all", 0)]
    [InlineData("v=spf1 include:%{z}.example.test -all", 1)]
    [InlineData("v=spf1 include:%{c}.example.test -all", 1)]
    [InlineData("v=spf1 include:%{d0}.example.test -all", 1)]
    [InlineData("v=spf1 include:100%.example.test -all", 1)]
    [InlineData("v=spf1 redirect=%{d", 1)]
    [InlineData("v=spf1 ptr/24 -all", 1)]
    [InlineData("v=spf1 ptr:example.test -all", 0)]
    public void Spf_Parse_ValidatesSyntax(string record, int errors) => Assert.Equal(errors, SpfAnalyzer.Parse(record).Errors.Count);

    /// <summary>Verifies that each SPF rule gives its finding with the expected severity.</summary>
    [Theory]
    [InlineData("v=spf1 mx +all", FindingCode.SpfPermissiveAll, Severity.Error)]
    [InlineData("v=spf1 mx ?all", FindingCode.SpfNeutralAll, Severity.Warning)]
    [InlineData("v=spf1 mx ~all", FindingCode.SpfSoftFailAll, Severity.Info)]
    [InlineData("v=spf1 mx", FindingCode.SpfNoAll, Severity.Warning)]
    [InlineData("v=spf1 ptr -all", FindingCode.SpfPtr, Severity.Warning)]
    [InlineData("v=spf1 -all mx", FindingCode.SpfSyntaxError, Severity.Warning)]
    [InlineData("v=spf1 ip4:10.0.0.1 include:missing.example.test -all", FindingCode.SpfIncludeMissing, Severity.Error)]
    [InlineData("v=spf1 bogus -all", FindingCode.SpfSyntaxError, Severity.Error)]
    [InlineData("v=spf1 mx -all redirect=_spf.provider.test", FindingCode.SpfRedirectIgnored, Severity.Warning)]
    [InlineData("v=spf1 exists:%{i}.spf.example.test -all", FindingCode.SpfMacros, Severity.Info)]
    [InlineData("v=spf1 include -all", FindingCode.SpfSyntaxError, Severity.Error)]
    [InlineData("v=spf1 -include -all", FindingCode.SpfSyntaxError, Severity.Error)]
    [InlineData("v=spf1 include/24 -all", FindingCode.SpfSyntaxError, Severity.Error)]
    [InlineData("v=spf1 exists -all", FindingCode.SpfSyntaxError, Severity.Error)]
    [InlineData("v=spf1 include=_spf.provider.test -all", FindingCode.SpfSyntaxError, Severity.Warning)]
    public async Task Spf_RulesAreApplied(string record, FindingCode code, Severity severity)
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25").Txt("example.test", record)
            .Txt("_spf.provider.test", "v=spf1 ip4:198.51.100.0/24 -all");
        var spf = (await Check()).Section("SPF")!;
        Assert.Contains(spf.Findings, f => f.Code == code && f.Severity == severity);
    }

    /// <summary>
    /// Verifies that an include without a domain is a syntax error that isn't followed, and the rest of the report is
    /// complete.
    /// </summary>
    [Fact]
    public async Task Spf_IncludeWithoutADomain_IsASyntaxError_AndTheReportIsComplete()
    {
        // An include without a domain must not be followed, and must not stop the rest of the report.
        GoodDomain();
        Zone.Remove("example.test", DnsRecordType.TXT);
        Zone.Txt("example.test", "v=spf1 include -all");

        var report = await Check();

        Assert.Equal(["MX", "SPF", "DMARC", "DKIM", "MTA-STS", "TLS-RPT"], report.Sections.Select(s => s.Title));
        var spf = report.Section("SPF")!;
        Assert.Equal("-all · 0/10 lookups", spf.Summary);
        Assert.Contains(spf.Findings, f => f.Code == FindingCode.SpfSyntaxError && f.Severity == Severity.Error && f.Detail.Contains("needs a domain"));
        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfValid);
    }

    /// <summary>
    /// Verifies that unknown modifiers named like mechanisms, such as include=, are reported as ignored, with a
    /// suggestion, and are not followed or counted.
    /// </summary>
    [Fact]
    public async Task Spf_ModifiersNamedLikeMechanisms_AreIgnored_NotFollowedOrCounted()
    {
        // RFC 7208 §6: "include=…" is an unknown modifier, which receivers ignore.
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25")
            .Txt("example.test", "v=spf1 include=_spf.provider.test ptr=example.test a=mail.example.test -all")
            .Txt("_spf.provider.test", "v=spf1 ip4:198.51.100.0/24 -all");

        var spf = (await Check()).Section("SPF")!;

        Assert.Equal("-all · 0/10 lookups", spf.Summary);
        Assert.DoesNotContain(spf.Tree, l => l.Contains("_spf.provider.test  (", StringComparison.Ordinal));
        Assert.Equal("None", spf.Details.Single(d => d.Label == "Includes").Value);
        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfPtr);
        var ignored = spf.Findings.Where(f => f.Code == FindingCode.SpfSyntaxError && f.Severity == Severity.Warning).ToList();
        Assert.Equal(3, ignored.Count);
        Assert.Contains(ignored, f => f.Title == "'include=_spf.provider.test' is ignored" && f.Detail.EndsWith("Did you mean include:_spf.provider.test?", StringComparison.Ordinal));
    }

    /// <summary>Verifies that a redirect is followed and counted, and the target's all qualifier is used.</summary>
    [Fact]
    public async Task Spf_RedirectIsFollowedForTheAllQualifier()
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25")
            .Txt("example.test", "v=spf1 redirect=_spf.provider.test")
            .Txt("_spf.provider.test", "v=spf1 ip4:198.51.100.0/24 -all");
        var spf = (await Check()).Section("SPF")!;
        Assert.Equal("-all · 1/10 lookups", spf.Summary);
        Assert.Contains(spf.Findings, f => f.Code == FindingCode.SpfValid);
    }

    /// <summary>
    /// Verifies that a term before the final all that matches every address, itself or through an include, is an error.
    /// </summary>
    [Theory]
    [InlineData("v=spf1 include:open.spf.test -all", "include:open.spf.test")]
    [InlineData("v=spf1 include:nested.spf.test -all", "include:nested.spf.test")]
    [InlineData("v=spf1 include:redirected.spf.test -all", "include:redirected.spf.test")]
    [InlineData("v=spf1 include:range.spf.test -all", "include:range.spf.test")]
    [InlineData("v=spf1 redirect=range.spf.test", "ip4:0.0.0.0/0")]
    [InlineData("v=spf1 ip4:0.0.0.0/0 -all", "ip4:0.0.0.0/0")]
    [InlineData("v=spf1 ip6:::/0 -all", "ip6:::/0")]
    [InlineData("v=spf1 a/0 -all", "a/0")]
    [InlineData("v=spf1 mx:mail.example.test/24//0 ~all", "mx:mail.example.test/24//0")]
    public async Task Spf_TermThatMatchesEveryServer_IsPermissive(string record, string term)
    {
        OpenSpfRecords(record);

        var spf = (await Check()).Section("SPF")!;

        var finding = Assert.Single(spf.Findings, f => f.Code == FindingCode.SpfPermissiveAll);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.Contains($"\"{term}\"", finding.Title);
        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfValid);
    }

    /// <summary>
    /// Verifies that a term matching every address is not reported when it doesn't give a pass or is never reached, and
    /// that the final all of an include only counts when it is +all.
    /// </summary>
    [Theory]
    [InlineData("v=spf1 mx -include:open.spf.test -all")]
    [InlineData("v=spf1 mx ?ip4:0.0.0.0/0 -all")]
    [InlineData("v=spf1 mx -all ip4:0.0.0.0/0")]
    [InlineData("v=spf1 include:closed.spf.test -all")]
    [InlineData("v=spf1 ip4:10.0.0.0/8 ip6:2001:db8::/32 -all")]
    public async Task Spf_TermThatLetsNobodyElseIn_IsNotPermissive(string record)
    {
        OpenSpfRecords(record);

        Assert.DoesNotContain((await Check()).Section("SPF")!.Findings, f => f.Code == FindingCode.SpfPermissiveAll);
    }

    /// <summary>
    /// Adds example.test with the SPF <paramref name="record"/>, and records to include that let every server in (open,
    /// nested, redirected, range) or not (closed).
    /// </summary>
    private void OpenSpfRecords(string record) =>
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25").A("example.test", "192.0.2.80")
            .Txt("example.test", record)
            .Txt("open.spf.test", "v=spf1 +all")
            .Txt("nested.spf.test", "v=spf1 include:open.spf.test -all")
            .Txt("redirected.spf.test", "v=spf1 redirect=open.spf.test")
            .Txt("range.spf.test", "v=spf1 ip4:0.0.0.0/0 -all")
            .Txt("closed.spf.test", "v=spf1 ip4:198.51.100.0/24 ~all");

    /// <summary>Verifies that DNS lookups in nested includes are counted, and more than 10 is an error.</summary>
    [Fact]
    public async Task Spf_CountsNestedLookupsAndFlagsTooMany()
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25")
            .Txt("example.test", "v=spf1 include:a.spf.test include:b.spf.test include:c.spf.test -all")
            .Txt("a.spf.test", "v=spf1 a mx include:d.spf.test ~all")
            .Txt("b.spf.test", "v=spf1 a mx exists:x.spf.test ~all")
            .Txt("c.spf.test", "v=spf1 a:one.spf.test a:two.spf.test ~all")
            .Txt("d.spf.test", "v=spf1 mx ~all");
        var spf = (await Check()).Section("SPF")!;
        var error = Assert.Single(spf.Findings, f => f.Code == FindingCode.SpfTooManyLookups);
        Assert.Equal("Too many DNS lookups: 12 of 10", error.Title);
        Assert.Equal("12 of 10", spf.Details.Single(d => d.Label == "DNS lookups").Value);
        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfValid);
    }

    /// <summary>Verifies that a missing SPF record is a warning and more than one is an error.</summary>
    [Fact]
    public async Task Spf_MissingOrMultiple()
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25").Txt("example.test", "unrelated");
        Assert.Contains((await Check()).Section("SPF")!.Findings, f => f.Code == FindingCode.SpfMissing && f.Severity == Severity.Warning);

        Zone.Txt("example.test", "v=spf1 mx -all").Txt("example.test", "v=spf1 include:_spf.provider.test -all");
        var multiple = (await Check()).Section("SPF")!;
        Assert.Contains(multiple.Findings, f => f.Code == FindingCode.SpfMultiple && f.Severity == Severity.Error);
        Assert.Equal(2, multiple.Records.Count);
    }

    /// <summary>Verifies that an include loop is reported as a syntax error.</summary>
    [Fact]
    public async Task Spf_IncludeLoopIsDetected()
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25")
            .Txt("example.test", "v=spf1 include:a.spf.test -all")
            .Txt("a.spf.test", "v=spf1 include:example.test ~all");
        var spf = (await Check()).Section("SPF")!;
        Assert.Contains(spf.Findings, f => f.Code == FindingCode.SpfSyntaxError && f.Title.Contains("loop"));
    }

    /// <summary>
    /// Verifies that a record included through two branches is counted in both and isn't reported as a loop.
    /// </summary>
    [Fact]
    public async Task Spf_DiamondInclude_CountsBothBranchesWithoutLoopError()
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25")
            .Txt("example.test", "v=spf1 include:a.spf.test include:b.spf.test -all")
            .Txt("a.spf.test", "v=spf1 include:shared.spf.test ~all")
            .Txt("b.spf.test", "v=spf1 include:shared.spf.test ~all")
            .Txt("shared.spf.test", "v=spf1 a mx ~all").A("shared.spf.test", "192.0.2.90").Mx("shared.spf.test", 10, "mail.example.test");
        var spf = (await Check()).Section("SPF")!;
        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfSyntaxError);
        Assert.Contains(spf.Findings, f => f.Code == FindingCode.SpfValid);
        Assert.Equal("-all · 8/10 lookups", spf.Summary);
    }

    /// <summary>
    /// Verifies that terms after "all", which receivers never reach, are neither counted nor followed: they can't break
    /// the record.
    /// </summary>
    [Theory]
    [InlineData("v=spf1 mx -all a:1.test a:2.test a:3.test a:4.test a:5.test a:6.test a:7.test a:8.test a:9.test a:10.test")]
    [InlineData("v=spf1 mx -all include:gone.spf.test")]
    public async Task Spf_TermsAfterAll_AreNotCountedOrFollowed(string record)
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25").Txt("example.test", record);

        var spf = (await Check()).Section("SPF")!;

        Assert.Equal("-all · 1/10 lookups", spf.Summary);
        Assert.Equal("None", spf.Details.Single(d => d.Label == "Includes").Value);
        Assert.DoesNotContain(spf.Findings, f => f.Severity == Severity.Error);
        Assert.Contains(spf.Findings, f => f.Code == FindingCode.SpfSyntaxError && f.Title.StartsWith("Terms after \"all\"", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that more than two lookups that find nothing are an error (RFC 7208 §4.6.4), counted over the includes
    /// too.
    /// </summary>
    [Theory]
    [InlineData("v=spf1 a:gone1.test a:gone2.test a:gone3.test -all")]
    [InlineData("v=spf1 a:gone1.test mx:gone2.test exists:gone3.test -all")]
    [InlineData("v=spf1 a:gone1.test a:gone1.test include:voids.spf.test -all")]
    public async Task Spf_MoreThanTwoVoidLookups_IsAnError(string record)
    {
        VoidSpfRecords(record);

        var spf = (await Check()).Section("SPF")!;

        var error = Assert.Single(spf.Findings, f => f.Code == FindingCode.SpfTooManyVoidLookups);
        Assert.Equal(Severity.Error, error.Severity);
        Assert.Contains("a:gone1.test", error.Detail);
        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfValid);
    }

    /// <summary>
    /// Verifies that two empty lookups are allowed, and that names with only IPv6 addresses, macros, terms after "all"
    /// and failed lookups don't count as empty.
    /// </summary>
    [Theory]
    [InlineData("v=spf1 a:gone1.test a:gone2.test -all")]
    [InlineData("v=spf1 a:gone1.test a:gone2.test a:v6.spf.test -all")]
    [InlineData("v=spf1 a:gone1.test a:gone2.test exists:%{i}.gone.test -all")]
    [InlineData("v=spf1 a:gone1.test a:gone2.test -all a:gone3.test")]
    [InlineData("v=spf1 a:gone1.test a:gone2.test mx -all")]
    public async Task Spf_UpToTwoVoidLookups_AreAllowed(string record)
    {
        VoidSpfRecords(record);

        var spf = (await Check()).Section("SPF")!;

        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfTooManyVoidLookups);
        Assert.Contains(spf.Findings, f => f.Code == FindingCode.SpfValid);
    }

    /// <summary>Adds example.test with the SPF <paramref name="record"/>, and names for terms with and without results.</summary>
    private void VoidSpfRecords(string record) =>
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25").Txt("example.test", record)
            .Aaaa("v6.spf.test", "2001:db8::25")
            .Txt("voids.spf.test", "v=spf1 mx ~all");

    /// <summary>
    /// Verifies that a name whose alias leads nowhere is described as that, not as a name that doesn't exist: the mail
    /// domain, a DKIM selector and an SPF include.
    /// </summary>
    [Fact]
    public async Task DanglingAliases_AreNotCalledMissingNames()
    {
        Zone.Mx("example.test", 10, "mail.example.test").A("mail.example.test", "192.0.2.25").Txt("example.test", "v=spf1 include:_spf.example.test -all")
            .Cname("_spf.example.test", "spf.gone.test")
            .Cname("s1._domainkey.example.test", "s1.gone.test")
            .Cname("www.example.test", "www.gone.test");

        var report = await Check(selectors: ["s1"]);
        var domain = Assert.Single((await Check("www.example.test")).GeneralFindings, f => f.Code == FindingCode.EmailDomainNotFound);

        var dkim = Assert.Single(report.Section("DKIM")!.Findings, f => f.Code == FindingCode.DkimNotFound);
        Assert.Contains("is an alias (CNAME) for s1.gone.test, which doesn't exist", dkim.Detail);
        var include = Assert.Single(report.Section("SPF")!.Findings, f => f.Code == FindingCode.SpfIncludeMissing);
        Assert.Contains("is an alias (CNAME) for spf.gone.test, which doesn't exist", include.Detail);
        Assert.Contains("www.gone.test", domain.Title);
        Assert.DoesNotContain("no DNS records at all", domain.Detail);
    }

    /// <summary>
    /// Verifies that a redirect that can't be followed (a macro, or a failed lookup) leaves the default result unknown,
    /// without advice to add an "all" that would switch the redirect off.
    /// </summary>
    [Theory]
    [InlineData("v=spf1 redirect=%{d}._spf.example.test")]
    [InlineData("v=spf1 redirect=broken.spf.test")]
    [InlineData("v=spf1 redirect=nested.spf.test")]
    public async Task Spf_RedirectThatCantBeFollowed_IsNotAMissingAll(string record)
    {
        GoodDomain("other.test");
        Zone.Txt("example.test", record).A("example.test", "192.0.2.80")
            .Fail("broken.spf.test", 2)
            .Txt("nested.spf.test", "v=spf1 redirect=broken.spf.test");

        var spf = (await Check()).Section("SPF")!;

        Assert.DoesNotContain(spf.Findings, f => f.Code == FindingCode.SpfNoAll);
        Assert.StartsWith("Unknown", spf.Details.Single(d => d.Label == "Default result").Value, StringComparison.Ordinal);
        Assert.StartsWith("redirect", spf.Summary, StringComparison.Ordinal);
    }

    /// <summary>
    /// Verifies that a record that starts with a space, which receivers ignore, is an error, and doesn't count for an
    /// include either.
    /// </summary>
    [Fact]
    public async Task Spf_RecordThatStartsWithASpace_IsAnError()
    {
        Zone.Txt("example.test", " v=spf1 -all").A("example.test", "192.0.2.80")
            .Txt("other.test", "v=spf1 include:example.test -all").A("other.test", "192.0.2.80");

        var spf = (await Check()).Section("SPF")!;
        Assert.Equal("SPF record starts with a space", Assert.Single(spf.Findings).Title);
        Assert.Equal(Severity.Error, spf.Severity);
        Assert.Contains((await Check("other.test")).Section("SPF")!.Findings, f => f.Code == FindingCode.SpfIncludeMissing);
    }

    // ---- DMARC ----

    /// <summary>Verifies that each DMARC rule gives its finding with the expected severity.</summary>
    [Theory]
    [InlineData("v=DMARC1; p=none; rua=mailto:d@example.test", FindingCode.DmarcPolicyNone, Severity.Warning)]
    [InlineData("v=DMARC1; p=quarantine; rua=mailto:d@example.test", FindingCode.DmarcPolicyEnforced, Severity.Ok)]
    [InlineData("v=DMARC1; p=reject; pct=25; rua=mailto:d@example.test", FindingCode.DmarcPartial, Severity.Warning)]
    [InlineData("v=DMARC1; p=reject; sp=none; rua=mailto:d@example.test", FindingCode.DmarcSubdomainWeaker, Severity.Info)]
    [InlineData("v=DMARC1; p=reject", FindingCode.DmarcNoReports, Severity.Info)]
    [InlineData("v=DMARC1; rua=mailto:d@example.test", FindingCode.DmarcSyntaxError, Severity.Error)]
    [InlineData("v=DMARC1; p=block", FindingCode.DmarcSyntaxError, Severity.Error)]
    [InlineData("v=DMARC1; p=reject; adkim=x", FindingCode.DmarcSyntaxError, Severity.Error)]
    [InlineData("v=DMARC1; p=reject; pct=150", FindingCode.DmarcSyntaxError, Severity.Error)]
    [InlineData("v=DMARC1; p=reject; foo=bar", FindingCode.DmarcUnknownTag, Severity.Info)]
    [InlineData("v=DMARC1; p=reject; rua=https://reports.example.test", FindingCode.DmarcSyntaxError, Severity.Warning)]
    public async Task Dmarc_RulesAreApplied(string record, FindingCode code, Severity severity)
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", record);
        Assert.Contains((await Check()).Section("DMARC")!.Findings, f => f.Code == code && f.Severity == severity);
    }

    /// <summary>
    /// Verifies that a subdomain without a DMARC record inherits its Organizational Domain's, with its subdomain
    /// policy.
    /// </summary>
    [Fact]
    public async Task Dmarc_IsInheritedFromTheOrganizationalDomain()
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.test")
            .Mx("news.example.test", 10, "mail1.example.test");
        var dmarc = (await Check("news.example.test")).Section("DMARC")!;
        Assert.Equal("inherited · quarantine", dmarc.Summary);
        Assert.Contains(dmarc.Findings, f => f.Code == FindingCode.DmarcInherited);
        Assert.Contains(dmarc.Findings, f => f.Code == FindingCode.DmarcPolicyEnforced && f.Title.EndsWith("quarantine", StringComparison.Ordinal));
        Assert.Contains("inherited by news.example.test", dmarc.QueriedName);
    }

    /// <summary>
    /// Verifies that a TXT record at the domain that isn't a DMARC record (e.g. from a wildcard) is discarded, and the
    /// Organizational Domain's policy applies (RFC 7489 §6.6.3).
    /// </summary>
    [Fact]
    public async Task Dmarc_UnrelatedTxtRecord_StillInheritsFromTheOrganizationalDomain()
    {
        GoodDomain();
        Zone.Mx("news.example.test", 10, "mail1.example.test").Txt("_dmarc.news.example.test", "v=spf1 -all");

        var dmarc = (await Check("news.example.test")).Section("DMARC")!;

        Assert.Equal("inherited · reject", dmarc.Summary);
        Assert.DoesNotContain(dmarc.Findings, f => f.Code == FindingCode.DmarcSyntaxError);
    }

    /// <summary>
    /// Verifies that a TXT record at a subdomain that isn't a DMARC record is reported when the Organizational Domain has
    /// no policy either.
    /// </summary>
    [Fact]
    public async Task Dmarc_UnrelatedTxtRecordAndNoInheritedPolicy_IsInvalid()
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Mx("news.example.test", 10, "mail1.example.test").Txt("_dmarc.news.example.test", "p=reject");

        var dmarc = (await Check("news.example.test")).Section("DMARC")!;

        Assert.Equal("Invalid", dmarc.Summary);
        Assert.Equal(["p=reject"], dmarc.Records);
    }

    /// <summary>
    /// Verifies that only the domain and its Organizational Domain are asked (RFC 7489 §6.6.3): a record on a name in
    /// between is not used, and nothing is asked above the Organizational Domain.
    /// </summary>
    [Fact]
    public async Task Dmarc_SkipsTheNamesBetweenTheDomainAndItsOrganizationalDomain()
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.test")
            .Txt("_dmarc.b.example.test", "v=DMARC1; p=none")
            .Txt("_dmarc.test", "v=DMARC1; p=none")
            .Mx("a.b.example.test", 10, "mail1.example.test");

        var dmarc = (await Check("a.b.example.test")).Section("DMARC")!;

        Assert.Equal("inherited · quarantine", dmarc.Summary);
        Assert.StartsWith("_dmarc.example.test (TXT)", dmarc.QueriedName);
        Assert.Equal(1, _dns.QueryCount("_dmarc.a.b.example.test", DnsRecordType.TXT));
        Assert.Equal(1, _dns.QueryCount("_dmarc.example.test", DnsRecordType.TXT));
        Assert.Equal(0, _dns.QueryCount("_dmarc.b.example.test", DnsRecordType.TXT));
        Assert.Equal(0, _dns.QueryCount("_dmarc.test", DnsRecordType.TXT));
    }

    /// <summary>
    /// Verifies that a domain under a multi-label public suffix inherits from the name registered under it, never from
    /// the suffix itself, and that without a policy both names asked are listed.
    /// </summary>
    [Fact]
    public async Task Dmarc_UnderAMultiLabelPublicSuffix_InheritsFromTheRegisteredName()
    {
        GoodDomain("example.co.test");
        Zone.Remove("_dmarc.example.co.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.co.test", "v=DMARC1; p=reject")
            .Mx("mail.example.co.test", 10, "mail1.example.co.test");

        var missing = (await Check("mail.example.co.test", publicSuffixes: CoTestSuffixes)).Section("DMARC")!;
        Assert.Contains(missing.Findings, f => f.Code == FindingCode.DmarcMissing);
        Assert.Equal("_dmarc.mail.example.co.test, _dmarc.example.co.test (TXT)", missing.QueriedName);
        Assert.Equal(0, _dns.QueryCount("_dmarc.co.test", DnsRecordType.TXT));

        Zone.Txt("_dmarc.example.co.test", "v=DMARC1; p=quarantine; rua=mailto:d@example.co.test");
        var inherited = (await Check("mail.example.co.test", publicSuffixes: CoTestSuffixes)).Section("DMARC")!;
        Assert.Equal("inherited · quarantine", inherited.Summary);
    }

    /// <summary>
    /// Verifies that a domain that is itself a public suffix is only asked about itself.
    /// </summary>
    [Fact]
    public async Task Dmarc_ForAPublicSuffix_AsksOnlyTheNameItself()
    {
        GoodDomain("co.test");

        var dmarc = (await Check("co.test", publicSuffixes: CoTestSuffixes)).Section("DMARC")!;

        Assert.Equal("p=reject", dmarc.Summary);
        Assert.Equal(0, _dns.QueryCount("_dmarc.test", DnsRecordType.TXT));
    }

    /// <summary>
    /// Verifies that a missing DMARC record, one without v=DMARC1 and more than one are each reported.
    /// </summary>
    [Fact]
    public async Task Dmarc_MissingInvalidAndMultiple()
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Assert.Contains((await Check()).Section("DMARC")!.Findings, f => f.Code == FindingCode.DmarcMissing);

        Zone.Txt("_dmarc.example.test", "p=reject");
        Assert.Contains((await Check()).Section("DMARC")!.Findings, f => f.Code == FindingCode.DmarcSyntaxError && f.Title.Contains("v=DMARC1"));

        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", "v=DMARC1; p=reject").Txt("_dmarc.example.test", "v=DMARC1; p=none");
        Assert.Contains((await Check()).Section("DMARC")!.Findings, f => f.Code == FindingCode.DmarcMultiple);
    }

    /// <summary>
    /// Verifies that report destinations in another Organizational Domain are checked for the authorization record,
    /// while those in the same one are not.
    /// </summary>
    [Fact]
    public async Task Dmarc_ExternalReportDestinationsMustAuthorize()
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:a@reports.vendor.test,mailto:b@other.test,mailto:c@sub.example.test;" +
                " ruf=mailto:d@query.vendor.test?subject=DMARC!10m,mailto:e%40escaped.vendor.test,mailto:f@[192.0.2.1]")
            .Txt("example.test._report._dmarc.reports.vendor.test", "v=DMARC1")
            .Txt("example.test._report._dmarc.query.vendor.test", "v=DMARC1")
            .Txt("example.test._report._dmarc.escaped.vendor.test", "v=DMARC1");
        var findings = (await Check()).Section("DMARC")!.Findings;
        Assert.Contains(findings, f => f.Code == FindingCode.DmarcReportsAuthorized && f.Title.StartsWith("reports.vendor.test", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Code == FindingCode.DmarcReportsUnauthorized && f.Title.Contains("other.test"));
        Assert.DoesNotContain(findings, f => f.Title.Contains("sub.example.test"));

        // Header fields (RFC 6068) and escapes are part of a mailto: URI, not of the domain.
        Assert.Contains(findings, f => f.Code == FindingCode.DmarcReportsAuthorized && f.Title.StartsWith("query.vendor.test ", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Code == FindingCode.DmarcReportsAuthorized && f.Title.StartsWith("escaped.vendor.test ", StringComparison.Ordinal));
        var literal = Assert.Single(findings, f => f.Title.Contains("192.0.2.1"));
        Assert.Equal((Severity.Warning, FindingCode.DmarcSyntaxError), (literal.Severity, literal.Code));
    }

    /// <summary>
    /// Verifies that the authorization check compares Organizational Domains: a sibling of the policy domain needs no
    /// authorization, while the public suffix above it and another name registered under that suffix do.
    /// </summary>
    [Fact]
    public async Task Dmarc_ReportAuthorization_ComparesOrganizationalDomains()
    {
        GoodDomain("news.example.co.test");
        Zone.Remove("_dmarc.news.example.co.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.news.example.co.test",
                "v=DMARC1; p=reject; rua=mailto:a@reports.example.co.test,mailto:b@other.co.test,mailto:c@co.test")
            .Txt("news.example.co.test._report._dmarc.other.co.test", "v=DMARC1");

        var findings = (await Check("news.example.co.test", publicSuffixes: CoTestSuffixes)).Section("DMARC")!.Findings;

        Assert.DoesNotContain(findings, f => f.Title.Contains("reports.example.co.test"));
        Assert.Equal(0, _dns.QueryCount("news.example.co.test._report._dmarc.reports.example.co.test", DnsRecordType.TXT));
        Assert.Contains(findings, f => f.Code == FindingCode.DmarcReportsAuthorized && f.Title.StartsWith("other.co.test", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Code == FindingCode.DmarcReportsUnauthorized && f.Title == "Reports to co.test won't be sent");
    }

    /// <summary>
    /// Verifies that an invalid p=, sp= or np= is an error under which the policy isn't called enforced, and that the
    /// finding says what receivers do: act as if it were p=none, or without a valid rua= ignore the record.
    /// </summary>
    [Theory]
    [InlineData("p=block", true)]
    [InlineData("p=reject; sp=rejct", true)]
    [InlineData("p=reject; np=rejct", true)]
    [InlineData("p=reject; sp=rejct", false)]
    public async Task Dmarc_InvalidPolicyTag_IsNotEnforced(string policy, bool reports)
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", $"v=DMARC1; {policy}{(reports ? "; rua=mailto:d@example.test" : string.Empty)}").A("mail.example.test", "192.0.2.1");

        foreach (var domain in new[] { "example.test", "mail.example.test" })
        {
            var dmarc = (await Check(domain)).Section("DMARC")!;
            Assert.Equal("Invalid", dmarc.Summary);
            Assert.DoesNotContain(dmarc.Findings, f => f.Code == FindingCode.DmarcPolicyEnforced);
            var error = Assert.Single(dmarc.Findings, f => f.Severity == Severity.Error);
            Assert.Contains(reports ? "treat the whole record as p=none" : "ignore the whole record", error.Detail);
        }
    }

    /// <summary>
    /// Verifies that test mode (t=y) is a warning instead of an enforced policy, and has no effect on p=none.
    /// </summary>
    [Theory]
    [InlineData("reject", "as if the policy were quarantine")]
    [InlineData("quarantine", "as if the policy were none")]
    [InlineData("none", null)]
    public async Task Dmarc_TestMode_IsNotEnforced(string policy, string? effect)
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", $"v=DMARC1; p={policy}; t=y; rua=mailto:d@example.test");

        var findings = (await Check()).Section("DMARC")!.Findings;

        Assert.DoesNotContain(findings, f => f.Code == FindingCode.DmarcPolicyEnforced);
        Assert.Equal(effect is null ? 0 : 1, findings.Count(f => f.Code == FindingCode.DmarcPartial && f.Severity == Severity.Warning && f.Detail.Contains(effect!)));
    }

    /// <summary>
    /// Verifies that the mail pct= leaves out is said to be quarantined under p=reject, and delivered under p=quarantine
    /// (RFC 7489 §6.6.4).
    /// </summary>
    [Theory]
    [InlineData("reject", "treated as p=quarantine")]
    [InlineData("quarantine", "treated as p=none")]
    public async Task Dmarc_Pct_SaysWhatHappensToTheRest(string policy, string rest)
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", $"v=DMARC1; p={policy}; pct=20");

        Assert.Contains(rest, Assert.Single((await Check()).Section("DMARC")!.Findings, f => f.Code == FindingCode.DmarcPartial).Detail);
    }

    /// <summary>Verifies that spaces around the equals sign of the version tag, which the RFC allows, are accepted.</summary>
    [Fact]
    public async Task Dmarc_SpacesInTheVersionTag_AreAccepted()
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", "v = DMARC1; p = reject; rua=mailto:d@example.test");

        var dmarc = (await Check()).Section("DMARC")!;

        Assert.Equal("p=reject", dmarc.Summary);
        Assert.Equal(FindingCode.DmarcPolicyEnforced, Assert.Single(dmarc.Findings).Code);
    }

    /// <summary>
    /// Verifies that the authorization of only so many report destinations is looked up, and that a finding names the
    /// others.
    /// </summary>
    [Fact]
    public async Task Dmarc_TooManyReportDestinations_TheRestAreNamedAsNotChecked()
    {
        GoodDomain();
        Zone.Remove("_dmarc.example.test", DnsRecordType.TXT);
        Zone.Txt("_dmarc.example.test", "v=DMARC1; p=reject; rua=" +
            string.Join(',', Enumerable.Range(1, DmarcAnalyzer.MaxReportDestinations + 2).Select(i => $"mailto:d@r{i}.test")));

        var findings = (await Check()).Section("DMARC")!.Findings;

        Assert.Equal(20, findings.Count(f => f.Code == FindingCode.DmarcReportsUnauthorized));
        var skipped = Assert.Single(findings, f => f.Title == "2 report destinations not checked");
        Assert.Contains("r21.test, r22.test", skipped.Detail);
        Assert.Equal(0, _dns.QueryCount("example.test._report._dmarc.r21.test", DnsRecordType.TXT));
    }

    // ---- DKIM ----

    /// <summary>
    /// Verifies that the key of each given selector is checked and reported: weak, revoked, test mode, Ed25519,
    /// invalid, through a CNAME, missing or ignored by receivers.
    /// </summary>
    [Fact]
    public async Task Dkim_ChecksTheGivenSelectors()
    {
        GoodDomain();
        var ed25519 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        Zone.Txt("weak._domainkey.example.test", $"v=DKIM1; p={Rsa1024.Value}")
            .Txt("old._domainkey.example.test", "v=DKIM1; k=rsa; p=")
            .Txt("test._domainkey.example.test", $"v=DKIM1; t=y; p={Rsa2048.Value}")
            .Txt("ed._domainkey.example.test", $"v=DKIM1; k=ed25519; p={ed25519}")
            .Txt("broken._domainkey.example.test", "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA")
            .Cname("m365._domainkey.example.test", "m365-example-test._domainkey.tenant.test")
            .Txt("m365-example-test._domainkey.tenant.test", $"v=DKIM1; k=rsa; p={Rsa2048.Value}")
            .Txt("tiny._domainkey.example.test", $"v=DKIM1; k=rsa; p={Rsa512.Value}")
            .Txt("v2._domainkey.example.test", $"v=DKIM2; k=rsa; p={Rsa2048.Value}")
            .Txt("web._domainkey.example.test", $"v=DKIM1; s=other; p={Rsa2048.Value}");

        var dkim = (await Check(selectors: DkimAnalyzer.ParseSelectors("weak, old test ed;broken m365._domainkey.example.test missing tiny v2 web"))).Section("DKIM")!;
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimWeakKey && f.Title == "weak: RSA key is 1024 bits" && f.Severity == Severity.Warning);
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimRevoked && f.Title.StartsWith("old:", StringComparison.Ordinal));
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimTestMode && f.Title.StartsWith("test:", StringComparison.Ordinal));
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimKeyValid && f.Title == "ed: Ed25519 key");
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimInvalid && f.Title.StartsWith("broken:", StringComparison.Ordinal));
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimKeyValid && f.Title == "m365: RSA 2048-bit key");
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimNotFound && f.Title.Contains("\"missing\""));
        Assert.Contains(dkim.Records, r => r.StartsWith("m365 → CNAME m365-example-test._domainkey.tenant.test", StringComparison.Ordinal));
        Assert.Contains(dkim.Records, r => r.Contains("…(", StringComparison.Ordinal));

        // Keys receivers ignore (RFC 8301, RFC 6376 §3.6.1) aren't counted, and aren't reported as valid.
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimWeakKey && f.Title == "tiny: RSA key is only 512 bits" && f.Severity == Severity.Error);
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimInvalid && f.Title.StartsWith("v2: v= must be", StringComparison.Ordinal) && f.Severity == Severity.Error);
        Assert.Contains(dkim.Findings, f => f.Code == FindingCode.DkimInvalid && f.Title == "web: not for email (s=other)" && f.Severity == Severity.Error);
        Assert.DoesNotContain(dkim.Findings, f => f.Code == FindingCode.DkimKeyValid && (f.Title.StartsWith("v2:", StringComparison.Ordinal) || f.Title.StartsWith("web:", StringComparison.Ordinal)));
        Assert.Equal("RSA 512-bit, ignored by receivers (smaller than 1024 bits)", dkim.Details.Single(d => d.Label == "tiny").Value);
        Assert.Equal("RSA 2048-bit, ignored by receivers (v=DKIM2)", dkim.Details.Single(d => d.Label == "v2").Value);
        Assert.Equal("RSA 2048-bit, ignored by receivers (s=other)", dkim.Details.Single(d => d.Label == "web").Value);
        Assert.Equal("4 keys", dkim.Summary);
    }

    /// <summary>
    /// Verifies that when the only key is one receivers ignore, the DKIM section says there is no usable key.
    /// </summary>
    [Fact]
    public async Task Dkim_OnlyAKeyReceiversIgnore_IsNoUsableKey()
    {
        GoodDomain();
        Zone.Remove("selector1._domainkey.example.test", DnsRecordType.TXT);
        Zone.Txt("selector1._domainkey.example.test", $"v=DKIM1; k=rsa; p={Rsa512.Value}");

        Assert.Equal("No usable key", (await Check(selectors: ["selector1"])).Section("DKIM")!.Summary);
    }

    /// <summary>
    /// Verifies that a key no signature can pass with (SHA-256 not allowed, RFC 8301) and a record with a repeated tag
    /// (RFC 6376 §3.2) are errors, and not counted as usable or valid.
    /// </summary>
    [Theory]
    [InlineData("h=sha1; ", "", "h=sha1")]
    [InlineData("", "; p=", "p= repeated")]
    public async Task Dkim_KeyThatCantVerifyAnything_IsNotUsable(string before, string after, string reason)
    {
        GoodDomain();
        Zone.Txt("bad._domainkey.example.test", $"v=DKIM1; {before}p={Rsa2048.Value}{after}");

        var dkim = (await Check(selectors: ["bad"])).Section("DKIM")!;

        Assert.Equal("No usable key", dkim.Summary);
        Assert.Equal(Severity.Error, Assert.Single(dkim.Findings).Severity);
        Assert.Equal($"RSA 2048-bit, ignored by receivers ({reason})", dkim.Details.Single(d => d.Label == "bad").Value);
    }

    /// <summary>
    /// Verifies that common selectors that couldn't be looked up are reported as such: all of them as a failed lookup,
    /// some of them next to what the others gave.
    /// </summary>
    [Fact]
    public async Task Dkim_CommonSelectorsThatCantBeLookedUp_AreNotCalledMissing()
    {
        GoodDomain();
        Zone.Remove("selector1._domainkey.example.test", DnsRecordType.TXT);
        Zone.Fail("google._domainkey.example.test", 2);
        var some = (await Check()).Section("DKIM")!;
        Assert.Equal("None found", some.Summary);
        Assert.Contains(some.Findings, f => f.Code == FindingCode.EmailLookupFailed && f.Severity == Severity.Warning && f.Detail.Contains("isn't known: google."));
        Assert.Contains(some.Findings, f => f.Code == FindingCode.DkimNoneDiscovered && f.Detail.Contains("only 26 common names"));

        foreach (var selector in DkimAnalyzer.CommonSelectors)
        {
            Zone.Fail($"{selector}._domainkey.example.test", 2);
        }

        var all = (await Check()).Section("DKIM")!;
        Assert.Equal("Lookup failed", all.Summary);
        Assert.Equal(FindingCode.EmailLookupFailed, Assert.Single(all.Findings).Code);
    }

    /// <summary>
    /// Verifies that without selectors, common selectors are tried, and finding none is informational.
    /// </summary>
    [Fact]
    public async Task Dkim_WithoutSelectors_TriesCommonOnes()
    {
        GoodDomain();
        Zone.Remove("selector1._domainkey.example.test", DnsRecordType.TXT);
        var none = (await Check()).Section("DKIM")!;
        Assert.Equal("None found", none.Summary);
        Assert.Contains(none.Findings, f => f.Code == FindingCode.DkimNoneDiscovered && f.Severity == Severity.Info);
        Assert.Equal(1, _dns.QueryCount("google._domainkey.example.test", DnsRecordType.TXT));
    }

    /// <summary>
    /// Verifies that DKIM keys are decoded from SubjectPublicKeyInfo or a bare RSA public key, and keys of the wrong
    /// type or size are not.
    /// </summary>
    [Fact]
    public void Dkim_KeysAreDecodedWithOpenSsl()
    {
        using var rsa = RSA.Create(3072);
        Assert.Equal(new DkimKey("RSA", 3072), DkimAnalyzer.DecodeKey("rsa", rsa.ExportSubjectPublicKeyInfo()));
        Assert.Equal(new DkimKey("RSA", 3072, BareRsaPublicKey: true), DkimAnalyzer.DecodeKey("rsa", rsa.ExportRSAPublicKey()));
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.Null(DkimAnalyzer.DecodeKey("rsa", ec.ExportSubjectPublicKeyInfo()));
        Assert.Null(DkimAnalyzer.DecodeKey("rsa", [1, 2, 3]));
        Assert.Null(DkimAnalyzer.DecodeKey("ed25519", new byte[31]));
    }

    // ---- MTA-STS / TLS-RPT ----

    /// <summary>
    /// Verifies that the MTA-STS policy is downloaded over HTTPS and checked against the MX hosts, an MX host it
    /// doesn't cover being an error.
    /// </summary>
    [Fact]
    public async Task MtaSts_PolicyIsDownloadedAndCheckedAgainstTheMxHosts()
    {
        GoodDomain();
        var cert = TestPki.Leaf(Pki.Intermediate, "mta-sts.example.test", rsa: false);
        using var https = new TestHttpServer(cert, [Pki.Intermediate]);
        https.Map("/.well-known/mta-sts.txt", new TestHttpResponse(200, "OK", [new("Content-Type", "text/plain")],
            "version: STSv1\r\nmode: enforce\r\nmx: mail1.example.test\r\nmax_age: 604800\r\n"));
        Zone.Txt("_mta-sts.example.test", "v=STSv1; id=20261118").A("mta-sts.example.test", "127.0.0.1")
            .Txt("_smtp._tls.example.test", "v=TLSRPTv1; rua=mailto:tls@example.test");
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address }, Ct);
        var fetcher = new HttpMtaStsPolicyFetcher(resolver, Pki.TrustStore()) { Port = https.Port };

        var report = await Check(fetcher: fetcher);
        var sts = report.Section("MTA-STS")!;
        Assert.Equal("enforce", sts.Summary);
        var mismatch = Assert.Single(sts.Findings, f => f.Code == FindingCode.MtaStsMxMismatch);
        Assert.Equal(Severity.Error, mismatch.Severity);
        Assert.Contains("mail2.example.test", mismatch.Title);
        Assert.Contains(report.Section("TLS-RPT")!.Findings, f => f.Code == FindingCode.TlsRptValid);

        https.Map("/.well-known/mta-sts.txt", new TestHttpResponse(200, "OK", [new("Content-Type", "text/plain")],
            "version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 604800\n", Chunked: true));
        sts = (await Check(fetcher: fetcher)).Section("MTA-STS")!;
        Assert.Contains(sts.Findings, f => f.Code == FindingCode.MtaStsValid);
        Assert.DoesNotContain(sts.Findings, f => f.Severity >= Severity.Warning);
    }

    /// <summary>
    /// Verifies that a policy server with a certificate for the wrong name, or without the policy, makes the policy
    /// unavailable.
    /// </summary>
    [Fact]
    public async Task MtaSts_UnavailablePolicyAndBadCertificateAreErrors()
    {
        GoodDomain();
        var wrongName = TestPki.Leaf(Pki.Intermediate, "wrong.example.test", rsa: false);
        using var https = new TestHttpServer(wrongName, [Pki.Intermediate]);
        Zone.Txt("_mta-sts.example.test", "v=STSv1; id=1").A("mta-sts.example.test", "127.0.0.1");
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address }, Ct);
        var fetcher = new HttpMtaStsPolicyFetcher(resolver, Pki.TrustStore()) { Port = https.Port };

        var sts = (await Check(fetcher: fetcher)).Section("MTA-STS")!;
        Assert.Contains(sts.Findings, f => f.Code == FindingCode.MtaStsPolicyUnavailable && f.Title.Contains("invalid certificate"));
        Assert.Contains(sts.Findings, f => f.Code == FindingCode.MtaStsPolicyUnavailable && f.Detail.Contains("404"));
    }

    /// <summary>An MTA-STS policy fetcher that returns the same download for every domain.</summary>
    /// <param name="download">The download to return.</param>
    internal sealed class FakePolicyFetcher(MtaStsPolicyDownload download) : IMtaStsPolicyFetcher
    {
        /// <inheritdoc />
        public Task<MtaStsPolicyDownload> FetchAsync(string domain, CancellationToken cancellationToken) => Task.FromResult(download);
    }

    /// <summary>Returns a fetcher that serves a valid policy for *.example.test with <paramref name="mode"/>.</summary>
    /// <param name="mode">The policy mode: <c>enforce</c>, <c>testing</c> or <c>none</c>.</param>
    /// <returns>The fetcher.</returns>
    internal static FakePolicyFetcher PolicyServing(string mode) => new(new MtaStsPolicyDownload(
        "https://mta-sts.example.test/.well-known/mta-sts.txt", 200, "text/plain",
        $"version: STSv1\nmode: {mode}\nmx: *.example.test\nmax_age: 604800\n", null, null));

    /// <summary>
    /// Runs the e-mail check of example.test with <paramref name="fetcher"/> and returns the MTA-STS mode it concludes,
    /// fetching the policy only when <paramref name="fetchPolicy"/> is true.
    /// </summary>
    private async Task<MtaStsMode> MtaStsModeOf(IMtaStsPolicyFetcher? fetcher, bool fetchPolicy = true)
    {
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);
        var report = await new EmailChecker(resolver, fetcher).CheckAsync(new EmailRequest { Domain = "example.test", FetchMtaStsPolicy = fetchPolicy }, Ct);
        return report.MtaStsMode;
    }

    /// <summary>
    /// Verifies that a version or mode in the wrong case, or a version with spaces, is a warning, and that the policy
    /// isn't called enforced or ranked as such.
    /// </summary>
    [Theory]
    [InlineData("v=stsv1; id=1", "enforce")]
    [InlineData("v = STSv1; id=1", "enforce")]
    [InlineData("v=STSv1; id=1", "Enforce")]
    public async Task MtaSts_VersionOrModeInTheWrongCase_IsNotCalledEnforced(string record, string mode)
    {
        GoodDomain();
        Zone.Txt("_mta-sts.example.test", record);

        var report = await Check(fetcher: PolicyServing(mode));

        Assert.Equal(MtaStsMode.PolicyNotRead, report.MtaStsMode);
        var section = report.Section("MTA-STS")!;
        Assert.Equal("enforce, ignored by some senders", section.Summary);
        Assert.Equal(Severity.Warning, Assert.Single(section.Findings).Severity);
    }

    /// <summary>
    /// Verifies that without an MTA-STS record the mode is not configured, whatever policy is served.
    /// </summary>
    [Fact]
    public async Task MtaStsMode_NoRecord_IsNotConfigured()
    {
        GoodDomain();
        Assert.Equal(MtaStsMode.NotConfigured, await MtaStsModeOf(PolicyServing("enforce")));
    }

    /// <summary>Verifies that with policy fetching turned off the mode is policy not read.</summary>
    [Fact]
    public async Task MtaStsMode_RecordButPolicyFetchingOff_IsPolicyNotRead()
    {
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        Assert.Equal(MtaStsMode.PolicyNotRead, await MtaStsModeOf(PolicyServing("enforce"), fetchPolicy: false));
    }

    /// <summary>Verifies that a valid enforce policy gives the enforce mode.</summary>
    [Fact]
    public async Task MtaStsMode_Enforce()
    {
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        Assert.Equal(MtaStsMode.Enforce, await MtaStsModeOf(PolicyServing("enforce")));
    }

    /// <summary>Verifies that a valid testing policy gives the testing mode.</summary>
    [Fact]
    public async Task MtaStsMode_Testing()
    {
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        Assert.Equal(MtaStsMode.Testing, await MtaStsModeOf(PolicyServing("testing")));
    }

    /// <summary>Verifies that a valid none policy gives the none mode.</summary>
    [Fact]
    public async Task MtaStsMode_None()
    {
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        Assert.Equal(MtaStsMode.None, await MtaStsModeOf(PolicyServing("none")));
    }

    /// <summary>Verifies that a failed policy download gives the policy not read mode.</summary>
    [Fact]
    public async Task MtaStsMode_PolicyDownloadFails_IsPolicyNotRead()
    {
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        var failing = new FakePolicyFetcher(new MtaStsPolicyDownload("https://mta-sts.example.test/.well-known/mta-sts.txt", 404, null, null, null, null));
        Assert.Equal(MtaStsMode.PolicyNotRead, await MtaStsModeOf(failing));
    }

    /// <summary>Verifies that an MTA-STS record with a missing or invalid id gives the policy not read mode.</summary>
    [Theory]
    [InlineData("v=STSv1")]
    [InlineData("v=STSv1; id=not valid!")]
    public async Task MtaStsMode_RecordWithInvalidId_IsPolicyNotRead(string record)
    {
        GoodDomain().Txt("_mta-sts.example.test", record);
        Assert.Equal(MtaStsMode.PolicyNotRead, await MtaStsModeOf(PolicyServing("enforce")));
    }

    /// <summary>Verifies that a policy served with an untrusted certificate gives the policy not read mode.</summary>
    [Fact]
    public async Task MtaStsMode_PolicyWithInvalidCertificate_IsPolicyNotRead()
    {
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        var badCertificate = new ChainAnalysis
        {
            SourceKind = ChainSourceKind.ServerSent,
            SuppliedCertificates = [],
            Chain = [],
            UnusedCertificates = [],
            Findings = [new Finding(Severity.Error, FindingCode.RootNotTrusted, "Root is not trusted", "Test")],
            IsComplete = false,
            IsTrusted = false,
            IsOutOfOrder = false,
            OpenSslVerifyResult = "unable to get local issuer certificate",
            OpenSslVerified = false,
        };
        var fetcher = new FakePolicyFetcher(new MtaStsPolicyDownload("https://mta-sts.example.test/.well-known/mta-sts.txt", 200, "text/plain",
            "version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 604800\n", new HttpTlsInfo(null, null, [], badCertificate), null));
        Assert.Equal(MtaStsMode.PolicyNotRead, await MtaStsModeOf(fetcher));
    }

    /// <summary>
    /// Verifies that an invalid policy gives the policy not read mode, while the MTA-STS section still shows the
    /// declared mode and the error.
    /// </summary>
    [Theory]
    [InlineData("mode: enforce\nmx: *.example.test\nmax_age: 604800\n", "Policy has no \"version: STSv1\" line")]
    [InlineData("version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: soon\n", "Policy has no valid max_age")]
    [InlineData("version: STSv1\nmode: enforce\nmx: *.example.test\n", "Policy has no valid max_age")]
    [InlineData("version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 99999999\n", "Policy has no valid max_age")]
    public async Task MtaStsMode_InvalidPolicy_IsPolicyNotRead_CardUnchanged(string policy, string finding)
    {
        // RFC 8461 §3.2: a policy without version or a valid max_age is invalid, whatever mode it declares.
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        var fetcher = new FakePolicyFetcher(new MtaStsPolicyDownload("https://mta-sts.example.test/.well-known/mta-sts.txt", 200, "text/plain", policy, null, null));
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);

        var report = await new EmailChecker(resolver, fetcher).CheckAsync(new EmailRequest { Domain = "example.test" }, Ct);

        Assert.Equal(MtaStsMode.PolicyNotRead, report.MtaStsMode);
        var card = report.Section("MTA-STS")!;
        Assert.Equal("enforce", card.Summary);
        Assert.Contains(card.Details, d => d.Label == "Mode" && d.Value == "enforce");
        Assert.Contains(card.Findings, f => f.Code == FindingCode.MtaStsPolicyInvalid && f.Severity == Severity.Error && f.Title == finding);
    }

    /// <summary>Verifies that a policy with only minor issues keeps its mode.</summary>
    [Fact]
    public async Task MtaStsMode_PolicyWithOnlyMinorIssues_KeepsItsMode()
    {
        // Served as text/html (a warning) with a short max_age (info): still a valid enforce policy.
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        var fetcher = new FakePolicyFetcher(new MtaStsPolicyDownload("https://mta-sts.example.test/.well-known/mta-sts.txt", 200, "text/html",
            "version: STSv1\nmode: enforce\nmx: *.example.test\nmax_age: 3600\n", null, null));

        Assert.Equal(MtaStsMode.Enforce, await MtaStsModeOf(fetcher));
    }

    /// <summary>Verifies that a policy starting with a byte order mark is read, with a warning but no error.</summary>
    [Fact]
    public async Task MtaStsMode_PolicyWithAByteOrderMark_IsReadAndWarns()
    {
        GoodDomain().Txt("_mta-sts.example.test", "v=STSv1; id=1");
        var fetcher = new FakePolicyFetcher(new MtaStsPolicyDownload("https://mta-sts.example.test/.well-known/mta-sts.txt", 200, "text/plain",
            "\uFEFFversion: STSv1\r\nmode: enforce\r\nmx: *.example.test\r\nmax_age: 604800\r\n", null, null));
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = _dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);

        var report = await new EmailChecker(resolver, fetcher).CheckAsync(new EmailRequest { Domain = "example.test" }, Ct);

        Assert.Equal(MtaStsMode.Enforce, report.MtaStsMode);
        var card = report.Section("MTA-STS")!;
        Assert.DoesNotContain(card.Findings, f => f.Severity == Severity.Error);
        var bom = Assert.Single(card.Findings, f => f.Severity == Severity.Warning);
        Assert.Equal((FindingCode.MtaStsPolicyInvalid, "Policy file starts with a byte-order mark"), (bom.Code, bom.Title));
    }

    /// <summary>
    /// Verifies that MX patterns match host names in any letter case with or without a trailing dot, and a wildcard
    /// matches exactly one label.
    /// </summary>
    [Theory]
    [InlineData("mail.example.com", "mail.example.com", true)]
    [InlineData("MAIL.example.com.", "mail.example.com", true)]
    [InlineData("a.example.com", "*.example.com", true)]
    [InlineData("a.b.example.com", "*.example.com", false)]
    [InlineData("example.com", "*.example.com", false)]
    public void MtaSts_PatternMatching(string host, string pattern, bool matches) => Assert.Equal(matches, MtaStsAnalyzer.MatchesPattern(host, pattern));

    /// <summary>Verifies that a TLS-RPT record whose rua isn't a URI is reported as invalid.</summary>
    [Fact]
    public async Task TlsRpt_InvalidRecordIsAnError()
    {
        GoodDomain();
        Zone.Txt("_smtp._tls.example.test", "v=TLSRPTv1; rua=tls@example.test");
        Assert.Contains((await Check()).Section("TLS-RPT")!.Findings, f => f.Code == FindingCode.TlsRptInvalid);
    }

    /// <summary>
    /// Verifies that DKIM selectors are parsed from free text separated by commas, spaces, semicolons or line breaks,
    /// lowercased and without duplicates.
    /// </summary>
    [Fact]
    public void Selectors_AreParsedFromFreeText()
    {
        Assert.Equal(["selector1", "google", "s1"], DkimAnalyzer.ParseSelectors(" selector1, Google\ns1;selector1 "));
        Assert.Empty(DkimAnalyzer.ParseSelectors(null));
    }
}
