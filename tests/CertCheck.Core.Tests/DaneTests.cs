using System.Net;
using System.Security.Cryptography;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Email;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for DANE for SMTP (RFC 7672): <see cref="TlsaMatcher"/>, <see cref="DaneAnalyzer"/>, and the DANE results of
/// <see cref="EmailChecker"/>.
/// </summary>
public sealed class DaneTests
{
    /// <summary>The shared test PKI.</summary>
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>The time the certificates and DNSSEC signatures are checked at.</summary>
    private static readonly DateTimeOffset Now = new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);

    /// <summary>A leaf certificate for mail1.example.test, the mail host of <see cref="Network"/>.</summary>
    private static readonly Lazy<TestCert> MxCert = new(() => TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false));

    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Returns <paramref name="data"/> as uppercase hexadecimal.</summary>
    private static string Hex(byte[] data) => Convert.ToHexString(data);

    /// <summary>
    /// Returns the SHA-256 hash of the public key of <paramref name="cert"/> in hexadecimal: the data of a 3 1 1 TLSA
    /// record.
    /// </summary>
    private static string Spki256(TestCert cert) => Hex(SHA256.HashData(cert.Certificate.PublicKey.ExportSubjectPublicKeyInfo()));

    /// <summary>
    /// Scans a test TLS server that sends <paramref name="leaf"/> (by default the PKI's leaf) and
    /// <paramref name="chain"/> (by default its intermediate), with <paramref name="serverName"/> as the server name
    /// and without probing protocol versions.
    /// </summary>
    private static async Task<TlsScanResult> Scan(string serverName = "www.example.test", TestCert? leaf = null, TestCert[]? chain = null)
    {
        using var server = new TestTlsServer(leaf ?? Pki.Leaf, chain ?? [Pki.Intermediate]);
        return await new TlsScanner(Pki.TrustStore()).ScanAsync(
            new TlsScanRequest { Target = server.Target, ServerNameOverride = serverName, ProbeProtocolVersions = false }, Ct);
    }

    /// <summary>Creates a TLSA record with the given usage, selector, matching type and data in hexadecimal.</summary>
    private static TlsaRecord Tlsa(int usage, int selector, int matching, string hex) => new(usage, selector, matching, Convert.FromHexString(hex));

    /// <summary>
    /// Verifies that an MX host whose name can't have TLSA records (a space, or too long with the <c>_25._tcp.</c>
    /// prefix) is reported as not checked, and doesn't stop the check of the other hosts.
    /// </summary>
    [Fact]
    public async Task InvalidMxHostName_IsNotChecked_AndDoesntStopTheOthers()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        var validator = new DnssecValidator(network, network.Anchors);
        var mx = await validator.ValidateAsync(DnsName.Parse("example.test"), RrType.MX, Now, Ct);
        var label = new string('a', 60);
        string[] hosts = ["bad host.example.test", $"{label}.{label}.{label}.{label}.example", "mail1.example.test"];

        var dane = await new DaneAnalyzer(validator).AnalyzeAsync([.. hosts.Select(h => new MailServer(10, h, ["127.0.0.1"], null))], mx, Now, Ct);

        Assert.All(dane.Take(2), d =>
        {
            Assert.Equal(MailDane.InvalidName, d.NotCheckedReason);
            Assert.Equal(FindingCode.DaneNotChecked, Assert.Single(d.Findings).Code);
        });
        Assert.True(dane[2].Applies);
    }

    // ---- Matching ----

    /// <summary>
    /// Verifies that a DANE-EE record matches the server's certificate with every selector (certificate or public key)
    /// and every matching type (exact, SHA-256 or SHA-512).
    /// </summary>
    [Fact]
    public async Task DaneEe_EverySelectorAndMatchingType()
    {
        var scan = await Scan();
        var leaf = Pki.Leaf.Certificate;
        var spki = leaf.PublicKey.ExportSubjectPublicKeyInfo();

        foreach (var record in new[]
        {
            Tlsa(3, 1, 1, Hex(SHA256.HashData(spki))),
            Tlsa(3, 1, 2, Hex(SHA512.HashData(spki))),
            Tlsa(3, 1, 0, Hex(spki)),
            Tlsa(3, 0, 1, Hex(SHA256.HashData(leaf.RawData))),
            Tlsa(3, 0, 2, Hex(SHA512.HashData(leaf.RawData))),
            Tlsa(3, 0, 0, Hex(leaf.RawData)),
        })
        {
            var result = TlsaMatcher.Match([record], scan);
            Assert.True(result.Result == TlsaMatch.Match, $"{record.Parameters}: {result.Detail}");
            Assert.Same(record, result.Matched);
        }
    }

    /// <summary>
    /// Verifies that a DANE-EE record matches even when the certificate isn't valid for the server name.
    /// </summary>
    [Fact]
    public async Task DaneEe_IgnoresTheName()
    {
        var scan = await Scan(serverName: "other.example.test");

        Assert.Equal(TlsaMatch.Match, TlsaMatcher.Match([Tlsa(3, 1, 1, Spki256(Pki.Leaf))], scan).Result);
    }

    /// <summary>
    /// Verifies that a DANE-TA record matches an intermediate the server sends, but not when the server's certificate
    /// isn't valid for the host name.
    /// </summary>
    [Fact]
    public async Task DaneTa_MatchesTheServedIntermediate_AndChecksTheName()
    {
        var record = Tlsa(2, 1, 1, Spki256(Pki.Intermediate));

        Assert.Equal(TlsaMatch.Match, TlsaMatcher.Match([record], await Scan()).Result);
        var wrongName = TlsaMatcher.Match([record], await Scan(serverName: "other.example.test"));
        Assert.Equal(TlsaMatch.NoMatch, wrongName.Result);
        Assert.Contains("isn't valid for other.example.test", wrongName.Detail);
    }

    /// <summary>
    /// Verifies that a DANE-TA record doesn't match when the server's certificate has expired, while a DANE-EE record
    /// for it still matches.
    /// </summary>
    [Fact]
    public async Task DaneTa_ExpiredServerCertificate_DoesntMatch_DaneEeStillDoes()
    {
        // RFC 6698 §2.1.1: DANE-TA needs a valid path from the server's certificate to the matching CA; only DANE-EE
        // ignores the dates (RFC 7671 §5.1).
        var expired = TestPki.Leaf(Pki.Intermediate, "www.example.test", rsa: false, notBefore: Now.AddDays(-400), notAfter: Now.AddDays(-30));
        var scan = await Scan(leaf: expired);
        var ta = Tlsa(2, 1, 1, Spki256(Pki.Intermediate));

        var result = TlsaMatcher.Match([ta], scan, Now);

        Assert.Equal(TlsaMatch.NoMatch, result.Result);
        Assert.Contains("certificate has expired (www.example.test)", result.Detail);
        Assert.Equal(TlsaMatch.Match, TlsaMatcher.Match([ta], scan, Now.AddDays(-100)).Result);
        Assert.Equal(TlsaMatch.Match, TlsaMatcher.Match([Tlsa(3, 1, 1, Spki256(expired))], scan, Now).Result);
    }

    /// <summary>
    /// Verifies that a DANE-TA record doesn't match when a certificate between the server's certificate and the
    /// matching CA isn't a CA, and the detail names it.
    /// </summary>
    [Fact]
    public async Task DaneTa_CertificateOnTheWayThatIsntACa_DoesntMatch()
    {
        var notCa = TestPki.Intermediate(Pki.Intermediate, "CertCheck Test Not A CA", isCa: false);
        var leaf = TestPki.Leaf(notCa, "www.example.test", rsa: false, notBefore: Now.AddDays(-10), notAfter: Now.AddDays(365));

        var result = TlsaMatcher.Match([Tlsa(2, 1, 1, Spki256(Pki.Intermediate))], await Scan(leaf: leaf, chain: [notCa, Pki.Intermediate]), Now);

        Assert.Equal(TlsaMatch.NoMatch, result.Result);
        Assert.Contains("CertCheck Test Not A CA", result.Detail);
    }

    /// <summary>
    /// Verifies that certificates above the CA a DANE-TA record matches, such as an expired root the server sends,
    /// don't affect the match.
    /// </summary>
    [Fact]
    public async Task DaneTa_CertificatesAboveTheMatchingCa_DontCount()
    {
        // The matching CA is the trust anchor: an expired root above it, which the server also sends, doesn't matter.
        var root = TestPki.Root("CertCheck Test Expired Root", notAfter: Now.AddDays(-1));
        var ca = TestPki.Intermediate(root, "CertCheck Test Mail CA");
        var leaf = TestPki.Leaf(ca, "www.example.test", rsa: false, notBefore: Now.AddDays(-10), notAfter: Now.AddDays(365));

        Assert.Equal(TlsaMatch.Match, TlsaMatcher.Match([Tlsa(2, 1, 1, Spki256(ca))], await Scan(leaf: leaf, chain: [ca, root]), Now).Result);
    }

    /// <summary>
    /// Verifies that a DANE-TA record matches a cross-signed root the server sends, though this computer trusts the
    /// self-signed copy of that root and the analyzed chain ends there, and that the path to it is still validated.
    /// </summary>
    [Fact]
    public async Task DaneTa_MatchesACrossSignedRootTheServerSends()
    {
        var cross = TestPki.Intermediate(TestPki.Root("CertCheck Test Old Root"), "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var record = Tlsa(2, 1, 1, Spki256(cross));
        var scan = await Scan(chain: [Pki.Intermediate, cross]);
        Assert.DoesNotContain(scan.Analysis.Chain, e => e.Certificate.Sha256Fingerprint == scan.ServedCertificates[2].Sha256Fingerprint);

        Assert.Equal(TlsaMatch.Match, TlsaMatcher.Match([record], scan).Result);

        // Without the intermediate, the certificates sent don't lead from the server's certificate to it.
        var gap = TlsaMatcher.Match([record], await Scan(chain: [cross]));
        Assert.Equal(TlsaMatch.NoMatch, gap.Result);
        Assert.Contains("doesn't issue its certificate", gap.Detail);
        Assert.Contains("certificate has expired", TlsaMatcher.Match([record], await Scan(chain: [Pki.Intermediate, cross],
            leaf: TestPki.Leaf(Pki.Intermediate, "www.example.test", rsa: false, notBefore: Now.AddDays(-400), notAfter: Now.AddDays(-30))), Now).Detail);
    }

    /// <summary>
    /// Verifies that a DANE-TA record for an unrelated CA the server sends doesn't match, nor one for the server's own
    /// certificate sent a second time as if it were a CA.
    /// </summary>
    [Fact]
    public async Task DaneTa_CertificateThatDoesntIssueTheServers_DoesntMatch()
    {
        var other = TestPki.Root("CertCheck Test Unrelated CA");
        var unrelated = TlsaMatcher.Match([Tlsa(2, 1, 1, Spki256(other))], await Scan(chain: [Pki.Intermediate, other]), Now);

        Assert.Equal(TlsaMatch.NoMatch, unrelated.Result);
        Assert.Contains("doesn't issue its certificate", unrelated.Detail);
        Assert.Equal(TlsaMatch.NoMatch, TlsaMatcher.Match([Tlsa(2, 1, 1, Spki256(Pki.Leaf))], await Scan(chain: [Pki.Leaf, Pki.Intermediate]), Now).Result);
    }

    /// <summary>Verifies that a DANE-TA record for a root the server doesn't send doesn't match.</summary>
    [Fact]
    public async Task DaneTa_ForARootTheServerDoesntSend_DoesntMatch() =>
        Assert.Equal(TlsaMatch.NoMatch, TlsaMatcher.Match([Tlsa(2, 1, 1, Spki256(Pki.Root))], await Scan()).Result);

    /// <summary>
    /// Verifies that when no record matches, the detail gives the SHA-256 hash of the server's public key to publish.
    /// </summary>
    [Fact]
    public async Task NoMatch_GivesTheKeyToPublish()
    {
        var result = TlsaMatcher.Match([Tlsa(3, 1, 1, new string('A', 64))], await Scan());

        Assert.Equal(TlsaMatch.NoMatch, result.Result);
        Assert.Contains(Spki256(Pki.Leaf), result.Detail);
    }

    /// <summary>
    /// Verifies that records SMTP can't use, with a PKIX usage (0 or 1) or an unknown selector or matching type, are
    /// reported as unusable.
    /// </summary>
    [Theory]
    [InlineData(0, 1, 1)]
    [InlineData(1, 1, 1)]
    [InlineData(3, 2, 1)]
    [InlineData(3, 1, 3)]
    public async Task RecordsSmtpCantUse_AreUnusable(int usage, int selector, int matching) =>
        Assert.Equal(TlsaMatch.NoUsableRecords, TlsaMatcher.Match([Tlsa(usage, selector, matching, Spki256(Pki.Leaf))], await Scan()).Result);

    /// <summary>Verifies that a SHA-256 record whose data isn't 32 bytes long is unusable for SMTP.</summary>
    [Fact]
    public void HashWithTheWrongLength_IsUnusable() => Assert.False(Tlsa(3, 1, 1, "ABCD").UsableForSmtp);

    // ---- Lookups ----

    /// <summary>
    /// Builds the standard DNSSEC test network with example.test's MX record replaced by one for mail1.example.test,
    /// its A record and, when given, its TLSA record. The caller signs the zones.
    /// </summary>
    /// <param name="tlsa">The TLSA record data in zone-file form, e.g. <c>3 1 1 &lt;hex&gt;</c>, or null.</param>
    /// <param name="signed">Whether example.test is signed; when false, its keys are removed.</param>
    private static TestDnssecNetwork Network(string? tlsa = null, bool signed = true)
    {
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        if (!signed)
        {
            zone.Keys.Clear();
        }

        zone.Data.RemoveAll(r => r.Type == RrType.MX);
        zone.Add("@ 300 IN MX 10 mail1.example.test.").Add("mail1 300 IN A 127.0.0.1");
        if (tlsa is not null)
        {
            zone.Add($"_25._tcp.mail1 300 IN TLSA {tlsa}");
        }

        return network;
    }

    /// <summary>
    /// Validates example.test's MX records in <paramref name="network"/> and runs the DANE analysis of
    /// <paramref name="server"/>, by default mail1.example.test at 127.0.0.1.
    /// </summary>
    private static async Task<IReadOnlyList<MailDane>> Analyze(TestDnssecNetwork network, MailServer? server = null)
    {
        var validator = new DnssecValidator(network, network.Anchors);
        var mx = await validator.ValidateAsync(DnsName.Parse("example.test"), RrType.MX, Now, Ct);
        return await new DaneAnalyzer(validator).AnalyzeAsync([server ?? new MailServer(10, "mail1.example.test", ["127.0.0.1"], null)], mx, Now, Ct);
    }

    /// <summary>
    /// Verifies that a TLSA record in a signed zone applies, and a single record gets an informational finding about
    /// changing keys without an outage.
    /// </summary>
    [Fact]
    public async Task SignedTlsa_Applies()
    {
        var dane = Assert.Single(await Analyze(Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll()));

        Assert.True(dane.Applies);
        Assert.Equal("_25._tcp.mail1.example.test", dane.TlsaName);
        Assert.Equal("DANE: 3 1 1", dane.Summary);
        Assert.Equal(Severity.Info, Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneSingleRecord).Severity);
    }

    /// <summary>Verifies that the summary counts records with the same parameters instead of repeating them.</summary>
    [Fact]
    public void RepeatedParameters_AreCounted() =>
        Assert.Equal("DANE: 3 1 1 ×3, 2 1 1", new MailDane("mx", "_25._tcp.mx", DnssecStatus.Secure,
            [Tlsa(3, 1, 1, "00"), Tlsa(3, 1, 1, "01"), Tlsa(2, 1, 1, "02"), Tlsa(3, 1, 1, "03")], true, false, []).Summary);

    /// <summary>Verifies that a host without TLSA records has DANE not in use, without findings.</summary>
    [Fact]
    public async Task NoTlsa_NotInUse()
    {
        var dane = Assert.Single(await Analyze(Network().SignAll()));

        Assert.False(dane.Applies);
        Assert.Empty(dane.Records);
        Assert.Equal("DANE: not in use", dane.Summary);
        Assert.Empty(dane.Findings);
    }

    /// <summary>
    /// Verifies that TLSA records in an unsigned zone don't apply, with a finding saying that the mail server's
    /// addresses aren't DNSSEC-signed.
    /// </summary>
    [Fact]
    public async Task TlsaInAnUnsignedZone_IsIgnored_AndWarns()
    {
        var dane = Assert.Single(await Analyze(Network($"3 1 1 {Spki256(MxCert.Value)}", signed: false).SignAll()));

        Assert.False(dane.Applies);
        var finding = Assert.Single(dane.Findings);
        Assert.Equal(FindingCode.DaneNotApplicable, finding.Code);
        Assert.Contains("addresses of mail1.example.test aren't DNSSEC-signed", finding.Detail);
        Assert.Contains("are ignored", finding.Title);
        Assert.False(dane.SenderDecides);
    }

    /// <summary>
    /// Verifies that for a signed mail server of an unsigned domain (e.g. a hosting provider's), the TLSA records aren't
    /// called ignored and there is no advice to remove them: some senders use them (RFC 7672 §2.2.1).
    /// </summary>
    [Fact]
    public async Task OnlyTheMxRecordsUnsigned_SomeSendersUseDane_NoAdviceToRemoveTheRecords()
    {
        var network = Network(signed: false);
        network.Zone("example.test").Data.RemoveAll(r => r.Type == RrType.MX);
        network.Zone("example.test").Add("@ 300 IN MX 10 mx.provider.test.");
        network.Add(new TestSignedZone("provider.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false)))
            .Add("mx 300 IN A 127.0.0.1").Add($"_25._tcp.mx 300 IN TLSA 3 1 1 {Spki256(MxCert.Value)}");
        network.SignAll();
        var validator = new DnssecValidator(network, network.Anchors);
        var mx = await validator.ValidateAsync(DnsName.Parse("example.test"), RrType.MX, Now, Ct);
        Assert.Equal(DnssecStatus.Insecure, mx.Status);

        var dane = await new DaneAnalyzer(validator).AnalyzeAsync([new MailServer(10, "mx.provider.test", ["127.0.0.1"], null)], mx, Now, Ct);

        var host = Assert.Single(dane);
        Assert.Equal(DnssecStatus.Secure, host.Status);
        Assert.False(host.Applies);
        Assert.True(host.SenderDecides);
        Assert.Contains("used by some senders only", host.Summary);
        var finding = Assert.Single(host.Findings);
        Assert.Equal(FindingCode.DaneNotApplicable, finding.Code);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.DoesNotContain("ignored", finding.Title);
        Assert.DoesNotContain("remove", finding.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Published, used by some senders only", Assert.Single(EmailChecker.DaneSection(mx, dane)).Summary);
    }

    /// <summary>
    /// Verifies that DANE doesn't apply to a mail host in an unsigned zone, though the MX records are signed and the
    /// host has TLSA records.
    /// </summary>
    [Fact]
    public async Task MailHostInAnUnsignedZone_DaneDoesntApply()
    {
        var network = Network();
        network.Zone("example.test").Data.RemoveAll(r => r.Type == RrType.MX);
        network.Zone("example.test").Add("@ 300 IN MX 10 mx.plain.test.");
        network.Add(new TestSignedZone("plain.test")).Add("mx 300 IN A 127.0.0.1").Add($"_25._tcp.mx 300 IN TLSA 3 1 1 {Spki256(MxCert.Value)}");
        network.SignAll();

        var dane = Assert.Single(await Analyze(network, new MailServer(10, "mx.plain.test", ["127.0.0.1"], null)));

        Assert.False(dane.Applies);
        Assert.Contains("addresses of mx.plain.test aren't DNSSEC-signed", Assert.Single(dane.Findings).Detail);
    }

    /// <summary>Makes the signature over one RRset of example.test fail to verify.</summary>
    private static void BreakSignature(TestDnssecNetwork network, string owner, int type)
    {
        var zone = network.Zone("example.test");
        var index = zone.Signed.FindIndex(r => r.Type == RrType.RRSIG && r.Owner == DnsName.Parse(owner) && r.AsRrsig().TypeCovered == type);
        var rdata = zone.Signed[index].Rdata.ToArray();
        rdata[^3] ^= 0xFF;
        zone.Signed[index] = new WireRecord(zone.Signed[index].Owner, RrType.RRSIG, 1, 300, rdata);
    }

    /// <summary>Verifies that TLSA records whose signature doesn't verify are an error for a failed lookup.</summary>
    [Fact]
    public async Task BogusTlsa_LookupFails_IsAnError()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        BreakSignature(network, "_25._tcp.mail1.example.test", RrType.TLSA);

        var dane = Assert.Single(await Analyze(network));

        Assert.True(dane.LookupFailed);
        Assert.Equal(Severity.Error, Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneLookupFailed).Severity);
    }

    /// <summary>
    /// Verifies that a SERVFAIL answer to the TLSA query is an error for a failed lookup, naming the response code.
    /// </summary>
    [Fact]
    public async Task TlsaLookupAnsweredWithServfail_IsAnError()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        network.Failures[DnsName.Parse("_25._tcp.mail1.example.test")] = 2;

        var dane = Assert.Single(await Analyze(network));

        Assert.True(dane.LookupFailed);
        Assert.Equal("DANE: TLSA lookup fails", dane.Summary);
        Assert.Contains("SERVFAIL", Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneLookupFailed && f.Severity == Severity.Error).Detail);
    }

    /// <summary>
    /// Verifies that a TLSA query that gets no answer leaves DANE not checked, with a warning, instead of failing the
    /// lookup.
    /// </summary>
    [Fact]
    public async Task TlsaQueryUnanswered_IsAWarning_NotAFailedLookup()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        network.Silent.Add((DnsName.Parse("_25._tcp.mail1.example.test"), RrType.TLSA));

        var dane = Assert.Single(await Analyze(network));

        Assert.False(dane.LookupFailed);
        Assert.True(dane.NotChecked);
        var finding = Assert.Single(dane.Findings);
        Assert.Equal((Severity.Warning, FindingCode.DaneNotChecked), (finding.Severity, finding.Code));
        Assert.Equal("The TLSA records of mail1.example.test couldn't be checked", finding.Title);
        Assert.Contains("No response from 127.0.0.1", finding.Detail);
    }

    /// <summary>
    /// Verifies that an inconclusive validation of the MX records leaves DANE not checked, with an informational
    /// finding that doesn't call the zone unsigned.
    /// </summary>
    [Fact]
    public async Task MxValidationInconclusive_DaneNotChecked_NotReportedAsUnsigned()
    {
        // The MX lookup got no answer (lost packets): that says nothing about whether the zone is signed.
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        network.Silent.Add((DnsName.Parse("example.test"), RrType.MX));

        var dane = Assert.Single(await Analyze(network));

        Assert.False(dane.Applies);
        Assert.True(dane.NotChecked);
        Assert.Equal("DANE: TLSA published, not checked (DNSSEC inconclusive)", dane.Summary);
        var finding = Assert.Single(dane.Findings);
        Assert.Equal((Severity.Info, FindingCode.DaneNotChecked), (finding.Severity, finding.Code));
        Assert.Contains("the domain's MX records, and that check was inconclusive", finding.Detail);
        Assert.DoesNotContain("aren't DNSSEC-signed", finding.Detail);
    }

    /// <summary>
    /// Verifies that an inconclusive validation of the host's A records leaves DANE not checked, with a finding that
    /// names the host's addresses.
    /// </summary>
    [Fact]
    public async Task HostAddressValidationInconclusive_DaneNotChecked()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        network.Silent.Add((DnsName.Parse("mail1.example.test"), RrType.A));

        var dane = Assert.Single(await Analyze(network));

        Assert.True(dane.NotChecked);
        Assert.Contains("the addresses of mail1.example.test, and that check was inconclusive", Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneNotChecked).Detail);
    }

    /// <summary>
    /// Verifies that DANE doesn't apply to a host in an unsigned zone even when the validation of the MX records is
    /// inconclusive.
    /// </summary>
    [Fact]
    public async Task MxInconclusive_ButHostUnsigned_DaneDoesntApply()
    {
        // An unsigned host settles it: senders don't use DANE there, whatever the MX records turn out to be.
        var network = Network();
        network.Zone("example.test").Data.RemoveAll(r => r.Type == RrType.MX);
        network.Zone("example.test").Add("@ 300 IN MX 10 mx.plain.test.");
        network.Add(new TestSignedZone("plain.test")).Add("mx 300 IN A 127.0.0.1").Add($"_25._tcp.mx 300 IN TLSA 3 1 1 {Spki256(MxCert.Value)}");
        network.SignAll();
        network.Silent.Add((DnsName.Parse("example.test"), RrType.MX));

        var dane = Assert.Single(await Analyze(network, new MailServer(10, "mx.plain.test", ["127.0.0.1"], null)));

        Assert.False(dane.NotChecked);
        Assert.Contains("addresses of mx.plain.test aren't DNSSEC-signed", Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneNotApplicable).Detail);
    }

    /// <summary>
    /// Verifies that a SERVFAIL for a zone the TLSA records depend on is an error for a failed lookup.
    /// </summary>
    [Fact]
    public async Task ServfailForAZoneAboveTheTlsaRecords_IsAnError()
    {
        // RFC 7671's pattern: the TLSA name is a CNAME into the provider's zone, whose DS the resolver answers with
        // SERVFAIL.
        var network = Network();
        network.Zone("example.test").Add("_25._tcp.mail1 300 IN CNAME _25._tcp.mx.provider.test.");
        network.Add(new TestSignedZone("provider.test", TestKey.Ecdsa(true), TestKey.Ecdsa(false))).Add($"_25._tcp.mx 300 IN TLSA 3 1 1 {Spki256(MxCert.Value)}");
        network.SignAll();
        network.Failures[DnsName.Parse("provider.test")] = 2;

        var dane = Assert.Single(await Analyze(network));

        Assert.True(dane.LookupFailed);
        Assert.Contains("SERVFAIL", Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneLookupFailed && f.Severity == Severity.Error).Detail);
    }

    /// <summary>
    /// Verifies that a REFUSED answer to the TLSA query is a warning suggesting another DNS server, not a failed
    /// lookup.
    /// </summary>
    [Fact]
    public async Task TlsaLookupRefusedByTheDnsServer_IsAWarning_NotBlamedOnTheZone()
    {
        // A resolver reports a zone's failure as SERVFAIL; REFUSED comes from the DNS server (or a firewall) itself.
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        network.Failures[DnsName.Parse("_25._tcp.mail1.example.test")] = 5;

        var dane = Assert.Single(await Analyze(network));

        Assert.False(dane.LookupFailed);
        var finding = Assert.Single(dane.Findings);
        Assert.Equal((Severity.Warning, FindingCode.DaneNotChecked), (finding.Severity, finding.Code));
        Assert.Contains("another DNS server", finding.Detail);
    }

    /// <summary>
    /// Verifies that host A records whose signature doesn't verify are an error, and DANE is not checked.
    /// </summary>
    [Fact]
    public async Task HostAddressesBogus_IsAnError_NotJustNotChecked()
    {
        // The DNSSEC card only covers the MX records, so this is the only place the failure shows.
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        BreakSignature(network, "mail1.example.test", RrType.A);

        var dane = Assert.Single(await Analyze(network));

        Assert.False(dane.Applies);
        Assert.Equal("DANE: TLSA published, not checked (addresses fail DNSSEC)", dane.Summary);
        var error = Assert.Single(dane.Findings);
        Assert.Equal((Severity.Error, FindingCode.DaneAddressBogus), (error.Severity, error.Code));
        Assert.Contains("doesn't verify", error.Detail);
    }

    /// <summary>
    /// Verifies that host AAAA records whose signature doesn't verify are an error, though the A records validate.
    /// </summary>
    [Fact]
    public async Task HostAaaaRecordsBogus_IsAnError_ThoughTheARecordsAreSecure()
    {
        // RFC 7672 §2.2.2: senders connect over IPv6 too, so the AAAA records count as much as the A records.
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}");
        network.Zone("example.test").Add("mail1 300 IN AAAA ::1");
        network.SignAll();
        BreakSignature(network, "mail1.example.test", RrType.AAAA);

        var dane = Assert.Single(await Analyze(network));

        Assert.False(dane.Applies);
        Assert.Equal("DANE: TLSA published, not checked (addresses fail DNSSEC)", dane.Summary);
        var error = Assert.Single(dane.Findings);
        Assert.Equal((Severity.Error, FindingCode.DaneAddressBogus), (error.Severity, error.Code));
    }

    /// <summary>Verifies that an inconclusive validation of the host's AAAA records leaves DANE not checked.</summary>
    [Fact]
    public async Task HostAaaaValidationInconclusive_DaneNotChecked()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        network.Silent.Add((DnsName.Parse("mail1.example.test"), RrType.AAAA));

        var dane = Assert.Single(await Analyze(network));

        Assert.False(dane.Applies);
        Assert.True(dane.NotChecked);
        Assert.Contains("the addresses of mail1.example.test, and that check was inconclusive", Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneNotChecked).Detail);
    }

    /// <summary>
    /// Verifies that host addresses whose signature doesn't verify are an error even without TLSA records.
    /// </summary>
    [Fact]
    public async Task HostAddressesBogus_WithoutTlsa_IsStillAnError()
    {
        var network = Network().SignAll();
        BreakSignature(network, "mail1.example.test", RrType.A);

        var dane = Assert.Single(await Analyze(network));

        Assert.Equal((Severity.Error, FindingCode.DaneAddressBogus), (Assert.Single(dane.Findings).Severity, dane.Findings[0].Code));
    }

    /// <summary>
    /// Verifies that DANE doesn't apply when the TLSA name is a CNAME into an unsigned zone, even when the validation
    /// of the MX records is inconclusive.
    /// </summary>
    [Fact]
    public async Task MxInconclusive_ButTlsaUnsigned_DaneDoesntApply()
    {
        // The TLSA name is a CNAME into an unsigned zone: that settles it, whatever the MX records turn out to be.
        var network = Network();
        network.Zone("example.test").Add("_25._tcp.mail1 300 IN CNAME _25._tcp.mx.plain.test.");
        network.Add(new TestSignedZone("plain.test")).Add($"_25._tcp.mx 300 IN TLSA 3 1 1 {Spki256(MxCert.Value)}");
        network.SignAll();
        network.Silent.Add((DnsName.Parse("example.test"), RrType.MX));

        var dane = Assert.Single(await Analyze(network));

        Assert.False(dane.NotChecked);
        Assert.Contains("the TLSA records aren't DNSSEC-signed", Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneNotApplicable).Detail);
    }

    /// <summary>
    /// Verifies that with an inconclusive MX validation and TLSA records that fail validation, the failed TLSA lookup
    /// is reported as a warning that mentions both.
    /// </summary>
    [Fact]
    public async Task MxInconclusive_AndTlsaBogus_TheFailingLookupIsReported()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        BreakSignature(network, "_25._tcp.mail1.example.test", RrType.TLSA);
        network.Silent.Add((DnsName.Parse("example.test"), RrType.MX));

        var dane = Assert.Single(await Analyze(network));

        Assert.True(dane.LookupFailed);
        var finding = Assert.Single(dane.Findings);
        Assert.Equal((Severity.Warning, FindingCode.DaneLookupFailed), (finding.Severity, finding.Code));
        Assert.Contains("doesn't verify", finding.Detail);
        Assert.Contains("the domain's MX records was inconclusive", finding.Detail);
    }

    /// <summary>
    /// Verifies that MX records that fail validation leave DANE not checked, with a finding that says so without
    /// advising to run the check again.
    /// </summary>
    [Fact]
    public async Task MxBogus_DaneNotChecked_SaysItFails_WithoutRunningAgain()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        BreakSignature(network, "example.test", RrType.MX);

        var dane = Assert.Single(await Analyze(network));

        Assert.Equal("DANE: TLSA published, not checked (MX records fail DNSSEC)", dane.Summary);
        var finding = Assert.Single(dane.Findings);
        Assert.Contains("that check failed", finding.Detail);
        Assert.DoesNotContain("run the check again", finding.Detail, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Verifies that a resolver that strips DNSSEC signatures leaves DANE not checked, without advising to run the
    /// check again.
    /// </summary>
    [Fact]
    public async Task ResolverStripsSignatures_NotChecked_WithoutAdvisingToRunAgain()
    {
        // Running the check again won't change anything: only a query that got no answer is worth another try.
        var network = Network().SignAll();
        network.StripSignatures = true;

        var dane = Assert.Single(await Analyze(network));

        Assert.True(dane.NotChecked);
        Assert.DoesNotContain("run the check again", Assert.Single(dane.Findings).Detail, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Verifies that the DANE section summary counts the hosts that weren't checked, and gives the reason when none was
    /// checked.
    /// </summary>
    [Fact]
    public void DaneCard_CountsTheHostsThatWerentChecked()
    {
        var mx = new DnssecResult { Name = DnsName.Parse("example.test"), Type = RrType.MX, Status = DnssecStatus.Secure, Reason = "secure", Source = "test" };
        MailDane[] dane =
        [
            new("mx1.example.test", "_25._tcp.mx1.example.test", DnssecStatus.Secure, [Tlsa(3, 1, 1, "00")], true, false, []),
            new("mx2.example.test", "_25._tcp.mx2.example.test", DnssecStatus.Indeterminate, [], false, false, []) { NotCheckedReason = MailDane.Inconclusive },
        ];

        Assert.Equal("In use on 1 of 2 mail servers, 1 not checked", Assert.Single(EmailChecker.DaneSection(mx, dane)).Summary);
        Assert.Equal("Not checked (DNSSEC inconclusive)", Assert.Single(EmailChecker.DaneSection(mx, dane[1..])).Summary);
    }

    /// <summary>Verifies that records matching the whole certificate (selector 0) apply but get a warning.</summary>
    [Fact]
    public async Task FullCertificateRecords_Warn()
    {
        var dane = Assert.Single(await Analyze(Network($"3 0 1 {Hex(SHA256.HashData(MxCert.Value.Certificate.RawData))}").SignAll()));

        Assert.True(dane.Applies);
        Assert.Equal(Severity.Warning, Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneFullCertificate).Severity);
    }

    /// <summary>
    /// Verifies that a malformed TLSA record is skipped with a warning, and the valid record still applies.
    /// </summary>
    [Fact]
    public async Task MalformedTlsaRecord_IsSkipped_AndWarns()
    {
        // TLSA data too short for the usage, selector and matching type fields must not throw or lose the e-mail
        // report.
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}");
        network.Zone("example.test").Data.Add(new WireRecord(DnsName.Parse("_25._tcp.mail1.example.test"), RrType.TLSA, 1, 300, [3, 1]));
        network.SignAll();

        var dane = Assert.Single(await Analyze(network));

        Assert.True(dane.Applies);
        Assert.Equal("DANE: 3 1 1", dane.Summary);
        var warning = Assert.Single(dane.Findings, f => f.Severity == Severity.Warning);
        Assert.Equal((FindingCode.DaneUnusableRecords, "A TLSA record of mail1.example.test is malformed"), (warning.Code, warning.Title));
    }

    /// <summary>Verifies that a host whose TLSA records are all unusable for SMTP gets a warning.</summary>
    [Fact]
    public async Task OnlyUnusableRecords_Warn()
    {
        var dane = Assert.Single(await Analyze(Network($"1 1 1 {Spki256(MxCert.Value)}").SignAll()));

        Assert.Equal(Severity.Warning, Assert.Single(dane.Findings, f => f.Code == FindingCode.DaneUnusableRecords).Severity);
    }

    /// <summary>
    /// Verifies that for an MX host that is a CNAME, the TLSA records at the CNAME target's name are used.
    /// </summary>
    [Fact]
    public async Task AliasMxHost_UsesTheExpandedNamesTlsa()
    {
        var network = Network();
        network.Zone("example.test").Add("mx 300 IN CNAME mail1.example.test.").Add($"_25._tcp.mail1 300 IN TLSA 3 1 1 {Spki256(MxCert.Value)}");
        network.SignAll();

        var dane = Assert.Single(await Analyze(network, new MailServer(10, "mx.example.test", ["127.0.0.1"], "mail1.example.test")));

        Assert.True(dane.Applies);
        Assert.Equal("_25._tcp.mail1.example.test", dane.TlsaName);
    }

    /// <summary>
    /// Verifies that a failed TLSA lookup at an alias MX host's target name is reported as a failed lookup, not as DANE
    /// not in use.
    /// </summary>
    [Fact]
    public async Task AliasMxHost_FailingLookupAtTheExpandedName_DoesntFallBackToNotInUse()
    {
        // RFC 7672 §2.2.3: only an insecure answer or a secure "none" moves on to the alias's own name; a failure
        // doesn't.
        var network = Network();
        network.Zone("example.test").Add("mx 300 IN CNAME mail1.example.test.");
        network.SignAll();
        network.Failures[DnsName.Parse("_25._tcp.mail1.example.test")] = 2;

        var dane = Assert.Single(await Analyze(network, new MailServer(10, "mx.example.test", ["127.0.0.1"], "mail1.example.test")));

        Assert.True(dane.LookupFailed);
        Assert.Equal("_25._tcp.mail1.example.test", dane.TlsaName);
    }

    /// <summary>
    /// Verifies that DANE doesn't apply to an MX host whose CNAME is in an unsigned zone, though its target has signed
    /// TLSA records.
    /// </summary>
    [Fact]
    public async Task AliasMxHost_ThatIsUnsigned_DaneDoesntApply_ThoughItsTargetIsSigned()
    {
        // RFC 7672 §2.2.2: an insecure CNAME at the MX host makes DANE not apply, whatever the target's TLSA records
        // are.
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}");
        network.Add(new TestSignedZone("plain.test")).Add("mx 300 IN CNAME mail1.example.test.");
        network.SignAll();

        var dane = Assert.Single(await Analyze(network, new MailServer(10, "mx.plain.test", ["127.0.0.1"], "mail1.example.test")));

        Assert.False(dane.Applies);
        Assert.Equal("_25._tcp.mx.plain.test", dane.TlsaName);
        Assert.Equal("DANE: not in use", dane.Summary);
    }

    /// <summary>
    /// Verifies that for a signed CNAME to unsigned addresses, the TLSA records at the MX host's own name are used.
    /// </summary>
    [Fact]
    public async Task AliasMxHost_SecureCnameToUnsignedAddresses_UsesTheHostsOwnTlsa()
    {
        // RFC 7672 §2.2.2: a secure CNAME to addresses that aren't signed; DANE applies through the host's own TLSA
        // records.
        var network = Network();
        network.Zone("example.test").Add("mx 300 IN CNAME mail.plain.test.").Add($"_25._tcp.mx 300 IN TLSA 3 1 1 {Spki256(MxCert.Value)}");
        network.Add(new TestSignedZone("plain.test")).Add("mail 300 IN A 127.0.0.1");
        network.SignAll();

        var dane = Assert.Single(await Analyze(network, new MailServer(10, "mx.example.test", ["127.0.0.1"], "mail.plain.test")));

        Assert.True(dane.Applies);
        Assert.Equal("_25._tcp.mx.example.test", dane.TlsaName);
    }

    // ---- The Email checker, end to end ----

    /// <summary>
    /// Verifies that when port 25 can't be reached, the TLSA lookups are still reported but no match or mismatch is.
    /// </summary>
    [Fact]
    public async Task Email_Port25Blocked_LookupsStillReported_MatchingNot()
    {
        var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var closed = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        var report = await CheckEmail(Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll(), MxCert.Value, port: closed);

        Assert.True(report.MailTls!.PortBlocked);
        Assert.Equal("In use on 1 of 1 mail server", report.Section("DANE")!.Summary);
        Assert.Equal("DANE: 3 1 1 · not matched (port 25 couldn't be reached)", report.MailTls.Hosts[0].DaneText);
        Assert.DoesNotContain(report.AllFindings, f => f.Code is FindingCode.DaneNoMatch or FindingCode.DaneMatch);
    }

    /// <summary>
    /// Runs the e-mail check of example.test, whose MX host mail1.example.test is a test SMTP server presenting
    /// <paramref name="serverCert"/>.
    /// </summary>
    /// <param name="network">The DNSSEC network the DANE lookups are validated against.</param>
    /// <param name="serverCert">The certificate the SMTP server presents.</param>
    /// <param name="startTls">Whether the SMTP server offers STARTTLS.</param>
    /// <param name="port">The mail port to connect to, or null for the test SMTP server's port.</param>
    /// <param name="domain">The mail domain to check: example.test, or lists.example.test, an alias for it.</param>
    /// <param name="script">What the SMTP server says, instead of <paramref name="startTls"/>.</param>
    private static async Task<EmailReport> CheckEmail(TestDnssecNetwork network, TestCert serverCert, bool startTls = true, int? port = null, string domain = "example.test", SmtpScript? script = null)
    {
        using var dns = new TestDnsServer(new TestZone().Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1")
            .Cname("lists.example.test", "example.test"));
        using var smtp = new TestTlsServer(serverCert, [Pki.Intermediate], smtp: script ?? new SmtpScript { Capabilities = startTls ? ["STARTTLS"] : ["PIPELINING"] },
            address: IPAddress.Loopback);
        var resolver = await DnsClientResolver.CreateAsync(new DnsResolverOptions { Server = dns.Address, Timeout = TimeSpan.FromSeconds(2) }, Ct);
        var checker = new EmailChecker(resolver, null, new TlsScanner(Pki.TrustStore()), new DnssecValidator(network, network.Anchors)) { MailPort = port ?? smtp.Port };
        return await checker.CheckAsync(new EmailRequest { Domain = domain, Now = Now, MailTlsTimeout = TimeSpan.FromSeconds(5) }, Ct);
    }

    /// <summary>
    /// Verifies that a server certificate matching the TLSA record is reported as a match on the host, its address, the
    /// DANE section and the text report.
    /// </summary>
    [Fact]
    public async Task Email_MatchingCertificate_IsOk()
    {
        var report = await CheckEmail(Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll(), MxCert.Value);

        var host = Assert.Single(report.MailTls!.Hosts);
        Assert.Equal("DANE: 3 1 1 · matches on 1 of 1 address", host.DaneText);
        Assert.Contains(host.Findings, f => f.Code == FindingCode.DaneMatch && f.Severity == Severity.Ok);
        Assert.EndsWith("· DANE ✔", MailTlsChecker.DescribeAddress(host.Addresses[0], Now));
        var section = report.Section("DANE")!;
        Assert.Equal("In use on 1 of 1 mail server", section.Summary);
        Assert.Contains("DANE: 3 1 1 · matches on 1 of 1 address", EmailChecker.ToText(report));
    }

    /// <summary>
    /// Verifies that with a DANE-TA record a certificate for the mail domain counts like one for the MX host, as RFC 7672
    /// §3.2.2 requires of senders, and one for another name doesn't.
    /// </summary>
    [Theory]
    [InlineData("mail1.example.test", true)]
    [InlineData("example.test", true)]
    [InlineData("*.example.test", true)]
    [InlineData("other.example.test", false)]
    public async Task Email_DaneTa_AcceptsTheMxHostAndTheMailDomain(string certificateName, bool matches)
    {
        var certificate = TestPki.Leaf(Pki.Intermediate, certificateName, rsa: false, notBefore: Now.AddDays(-10), notAfter: Now.AddDays(365));

        var report = await CheckEmail(Network($"2 1 1 {Spki256(Pki.Intermediate)}").SignAll(), certificate);

        var findings = Assert.Single(report.MailTls!.Hosts).Findings;
        Assert.Equal(matches, findings.Any(f => f.Code == FindingCode.DaneMatch));
        Assert.Equal(!matches, findings.Any(f => f.Code == FindingCode.DaneNoMatch && f.Detail.Contains("isn't valid for mail1.example.test or example.test", StringComparison.Ordinal)));
    }

    /// <summary>
    /// Verifies that with a DANE-TA record a certificate for the name the mail domain is an alias for counts too.
    /// </summary>
    [Fact]
    public async Task Email_DaneTa_AcceptsTheNameTheMailDomainIsAnAliasFor()
    {
        var network = Network($"2 1 1 {Spki256(Pki.Intermediate)}");
        network.Zone("example.test").Add("lists 300 IN CNAME example.test.");
        network.SignAll();

        var certificate = TestPki.Leaf(Pki.Intermediate, "example.test", rsa: false, notBefore: Now.AddDays(-10), notAfter: Now.AddDays(365));

        var report = await CheckEmail(network, certificate, domain: "lists.example.test");

        Assert.Contains(Assert.Single(report.MailTls!.Hosts).Findings, f => f.Code == FindingCode.DaneMatch);
    }

    /// <summary>
    /// Verifies that a server certificate that doesn't match the TLSA record is an error that gives the hash of the
    /// server's public key.
    /// </summary>
    [Fact]
    public async Task Email_CertificateThatDoesntMatch_IsAnError()
    {
        var other = TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false);
        var report = await CheckEmail(Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll(), other);

        var host = Assert.Single(report.MailTls!.Hosts);
        var error = Assert.Single(host.Findings, f => f.Code == FindingCode.DaneNoMatch);
        Assert.Equal(Severity.Error, error.Severity);
        Assert.Contains(Spki256(other), error.Detail);
        Assert.Equal("DANE: 3 1 1 · matches on 0 of 1 address", host.DaneText);
    }

    /// <summary>
    /// Verifies that a server certificate that doesn't match the TLSA records is an error in every MTA-STS mode:
    /// senders that use DANE hold the mail whatever MTA-STS says, so the finding isn't ranked by the mode.
    /// </summary>
    [Theory]
    [InlineData(MtaStsMode.NotConfigured)]
    [InlineData(MtaStsMode.PolicyNotRead)]
    [InlineData(MtaStsMode.None)]
    [InlineData(MtaStsMode.Testing)]
    [InlineData(MtaStsMode.Enforce)]
    public async Task MailTls_CertificateThatDoesntMatch_IsAnErrorInEveryMtaStsMode(MtaStsMode mode)
    {
        using var smtp = new TestTlsServer(MxCert.Value, [Pki.Intermediate], smtp: new SmtpScript { Capabilities = ["STARTTLS"] },
            address: IPAddress.Loopback);
        using var trustStore = Pki.TrustStore();
        var other = TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false);
        var dane = new MailDane("mail1.example.test", "_25._tcp.mail1.example.test", DnssecStatus.Secure, [Tlsa(3, 1, 1, Spki256(other))],
            Applies: true, LookupFailed: false, Findings: []);

        var report = await new MailTlsChecker(new TlsScanner(trustStore), smtp.Port)
            .CheckAsync([new MailServer(10, "mail1.example.test", ["127.0.0.1"], null)], mode, TimeSpan.FromSeconds(5), Now, Ct, [dane]);

        var error = Assert.Single(Assert.Single(report!.Hosts).Findings, f => f.Code == FindingCode.DaneNoMatch);
        Assert.Equal(Severity.Error, error.Severity);
    }

    /// <summary>
    /// Verifies that for an MX host that is an alias, a DANE-TA record checks the certificate against the name that has the
    /// TLSA records (RFC 7672 §3.2.2), whether that is the alias's target or the MX host itself.
    /// </summary>
    [Theory]
    [InlineData("mail1.example.test", "mail1.example.test", true)]
    [InlineData("mail1.example.test", "mx.example.test", false)]
    [InlineData("mx.example.test", "mx.example.test", true)]
    [InlineData("mx.example.test", "mail1.example.test", false)]
    public async Task MailTls_AliasMxHost_DaneTaChecksTheNameWithTheTlsaRecords(string tlsaHost, string certificateName, bool matches)
    {
        var certificate = TestPki.Leaf(Pki.Intermediate, certificateName, rsa: false, notBefore: Now.AddDays(-10), notAfter: Now.AddDays(365));
        using var smtp = new TestTlsServer(certificate, [Pki.Intermediate], smtp: new SmtpScript { Capabilities = ["STARTTLS"] }, address: IPAddress.Loopback);
        using var trustStore = Pki.TrustStore();
        var dane = new MailDane("mx.example.test", $"_25._tcp.{tlsaHost}", DnssecStatus.Secure, [Tlsa(2, 1, 1, Spki256(Pki.Intermediate))],
            Applies: true, LookupFailed: false, Findings: []);

        var report = await new MailTlsChecker(new TlsScanner(trustStore), smtp.Port).CheckAsync(
            [new MailServer(10, "mx.example.test", ["127.0.0.1"], "mail1.example.test")], MtaStsMode.NotConfigured, TimeSpan.FromSeconds(5), Now, Ct, [dane]);

        Assert.Equal(matches, Assert.Single(report!.Hosts).Findings.Any(f => f.Code == FindingCode.DaneMatch));
    }

    /// <summary>Verifies that a mail server with TLSA records that doesn't offer STARTTLS is an error.</summary>
    [Fact]
    public async Task Email_NoStartTlsWithDane_IsAnError()
    {
        var report = await CheckEmail(Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll(), MxCert.Value, startTls: false);

        Assert.Contains(report.MailTls!.Hosts[0].Findings, f => f.Code == FindingCode.DaneStartTlsMissing && f.Severity == Severity.Error);
    }

    /// <summary>
    /// Verifies that a mail server with TLSA records that offers STARTTLS but refuses it is an error too, also without
    /// MTA-STS.
    /// </summary>
    [Fact]
    public async Task Email_StartTlsRefusedWithDane_IsAnError()
    {
        var report = await CheckEmail(Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll(), MxCert.Value, script: new SmtpScript { StartTlsReply = "454 TLS not available" });

        var finding = Assert.Single(report.MailTls!.Hosts[0].Findings, f => f.Code == FindingCode.DaneStartTlsMissing);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.StartsWith("STARTTLS fails on mail1.example.test", finding.Title, StringComparison.Ordinal);
    }

    /// <summary>
    /// Verifies that a mail server with TLSA records whose TLS handshake fails after STARTTLS is an error.
    /// </summary>
    [Fact]
    public async Task Email_HandshakeFailsWithDane_IsAnError()
    {
        // Answers in plain text where TLS should start.
        var report = await CheckEmail(Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll(), MxCert.Value,
            script: new SmtpScript { StartTlsReply = "220 Ready\r\n500 not TLS" });

        var host = report.MailTls!.Hosts[0];
        Assert.Equal(TlsFailureKind.HandshakeFailed, host.Addresses[0].FailureKind);
        Assert.Contains(host.Findings, f => f.Code == FindingCode.DaneStartTlsMissing && f.Severity == Severity.Error && f.Title.StartsWith("The TLS handshake fails", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that an inconclusive DNSSEC validation of the MX records leaves DANE not checked, with no finding about
    /// whether it applies or matches.
    /// </summary>
    [Fact]
    public async Task Email_MxDnssecInconclusive_DaneNotChecked_NoFalseWarnings()
    {
        var network = Network($"3 1 1 {Spki256(MxCert.Value)}").SignAll();
        network.Silent.Add((DnsName.Parse("example.test"), RrType.MX));

        // A certificate that doesn't match the TLSA record: had DANE been applied, this would be a DaneNoMatch error.
        var report = await CheckEmail(network, TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false));

        Assert.Equal(DnssecStatus.Indeterminate, report.Dnssec!.Status);
        Assert.Equal("Not checked (DNSSEC inconclusive)", report.Section("DANE")!.Summary);
        Assert.Equal("DANE: TLSA published, not checked (DNSSEC inconclusive)", report.MailTls!.Hosts[0].DaneText);
        Assert.DoesNotContain(report.AllFindings, f => f.Code is FindingCode.DaneNotApplicable or FindingCode.DaneNotInUse or FindingCode.DaneNoMatch or FindingCode.DaneMatch);
    }

    /// <summary>
    /// Verifies that with an inconclusive MX validation and no TLSA records, the only DANE finding says DANE isn't in
    /// use, without calling the domain unsigned.
    /// </summary>
    [Fact]
    public async Task Email_MxDnssecInconclusive_NoTlsa_NotInUse_WithoutCallingItUnsigned()
    {
        var network = Network().SignAll();
        network.Silent.Add((DnsName.Parse("example.test"), RrType.MX));

        var report = await CheckEmail(network, MxCert.Value);

        var finding = Assert.Single(report.Section("DANE")!.Findings);
        Assert.Equal("DANE isn't in use", finding.Title);
    }

    /// <summary>
    /// Verifies that for an unsigned domain the DANE section is not in use because the records aren't DNSSEC-signed,
    /// with no DANE findings on the host.
    /// </summary>
    [Fact]
    public async Task Email_UnsignedDomain_DaneNotAvailable()
    {
        var report = await CheckEmail(Network(signed: false).SignAll(), MxCert.Value);

        var section = report.Section("DANE")!;
        Assert.Equal("Not in use", section.Summary);
        Assert.Contains(section.Findings, f => f.Code == FindingCode.DaneNotInUse && f.Title.Contains("aren't DNSSEC-signed", StringComparison.Ordinal));
        Assert.DoesNotContain(report.MailTls!.Hosts[0].Findings, f => f.Code.ToString().StartsWith("Dane", StringComparison.Ordinal));
    }
}
