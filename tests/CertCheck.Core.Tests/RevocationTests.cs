using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="RevocationChecker"/>: OCSP, CRLs and delta CRLs, stapled responses, cross-signed paths, the
/// HTTP transport and the revocation check in TLS scans.
/// </summary>
public class RevocationTests
{
    private static readonly RevocationPki Pki = RevocationPki.Instance;

    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Checks the revocation status of <paramref name="leaf"/> and its issuers from <see cref="RevocationPki"/>.
    /// </summary>
    /// <param name="transport">The transport for OCSP and CRL requests, or null to use only the staple.</param>
    /// <param name="leaf">The certificate to check, issued by the revocation PKI's issuing CA.</param>
    /// <param name="staple">A stapled OCSP response for the leaf, or null.</param>
    /// <param name="depth">The chain length: 1 = leaf only, 2 = leaf and issuing CA, 3 = up to the root.</param>
    /// <returns>The revocation report.</returns>
    private static async Task<RevocationReport> CheckAsync(IRevocationTransport? transport, TestCert leaf, byte[]? staple = null, int depth = 3)
    {
        var chain = new[] { leaf, Pki.Intermediate, Pki.Root }.Take(depth).Select(c => c.ToOssl()).ToList();

        try
        {
            return await new RevocationChecker(transport).CheckAsync(chain, staple, Ct);
        }
        finally
        {
            chain.ForEach(c => c.Dispose());
        }
    }

    // ---- Cross-signed paths ----

    /// <summary>The URL of <see cref="OldRoot"/>'s CRL, named in the cross-signed copies of the root.</summary>
    private const string OldRootCrlUrl = "http://crl.test.invalid/old-root.crl";
    /// <summary>An older trusted root that cross-signs the revocation PKI's root.</summary>
    private static readonly TestCert OldRoot = TestPki.Root("CertCheck Revocation Old Root CA");
    /// <summary>The revocation PKI's root (same name and key) cross-signed by <see cref="OldRoot"/>.</summary>
    private static readonly TestCert CrossSignedRoot =
        TestPki.Intermediate(OldRoot, "CertCheck Revocation Root CA", reuseKey: Pki.Root.Key, crlUrl: OldRootCrlUrl);

    /// <summary>
    /// Runs <see cref="CheckCrossSignedAsync(IRevocationTransport, ChainSourceKind, TestCert[])"/> with
    /// <see cref="ChainSourceKind.UserSupplied"/>.
    /// </summary>
    /// <param name="transport">The transport for OCSP and CRL requests.</param>
    /// <param name="extra">Certificates supplied after the leaf and intermediate, e.g. a cross-signed root.</param>
    /// <returns>The revocation report.</returns>
    private static Task<RevocationReport> CheckCrossSignedAsync(IRevocationTransport transport, params TestCert[] extra) =>
        CheckCrossSignedAsync(transport, ChainSourceKind.UserSupplied, extra);

    /// <summary>
    /// Analyzes leaf → intermediate plus <paramref name="extra"/> with the root and <see cref="OldRoot"/> trusted,
    /// asserts that the analysis found a cross-signed path, and checks the revocation status of the result.
    /// </summary>
    /// <param name="transport">The transport for OCSP and CRL requests.</param>
    /// <param name="kind">Where the chain came from.</param>
    /// <param name="extra">Certificates supplied after the leaf and intermediate, e.g. a cross-signed root.</param>
    /// <returns>The revocation report.</returns>
    private static async Task<RevocationReport> CheckCrossSignedAsync(IRevocationTransport transport, ChainSourceKind kind, params TestCert[] extra)
    {
        using var store = new InMemoryTrustStore([Pki.Root.ToOssl(), OldRoot.ToOssl()], "Test trust store");
        var supplied = new[] { Pki.Leaf, Pki.Intermediate }.Concat(extra).Select(c => c.ToOssl()).ToList();
        try
        {
            var analysis = new ChainAnalyzer(store).Analyze(supplied, null, new ChainAnalysisOptions { SourceKind = kind }, Ct);
            Assert.NotEmpty(analysis.CrossSignedPaths);
            return await new RevocationChecker(transport).CheckAsync(analysis, supplied, cancellationToken: Ct);
        }
        finally
        {
            supplied.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// Verifies that a cross-signed copy of the root is checked with the cross-signer's CRL, but neither root is.
    /// </summary>
    [Fact]
    public async Task CrossSignedRoot_IsCheckedWithTheCrossSigningRootsCrl()
    {
        var transport = Pki.HealthyTransport(out _, out _).AddCrl(OldRootCrlUrl, TestCrl.Build(OldRoot, []));

        var report = await CheckCrossSignedAsync(transport, CrossSignedRoot, OldRoot);

        Assert.Equal(3, report.Results.Count); // Leaf, intermediate and cross-signed copy; neither root.
        var copy = Assert.Single(report.Results, r => r.IsCrossSigned);
        Assert.Equal(CrossSignedRoot.Sha256, copy.Fingerprint);
        Assert.False(copy.IsEndEntity);
        Assert.Equal(RevocationStatus.Good, copy.Status);
        Assert.Equal(RevocationMethod.Crl, copy.Decisive!.Method);
        Assert.Contains(transport.Requests, r => r.Contains(OldRootCrlUrl, StringComparison.Ordinal));
        Assert.Contains("CertCheck Revocation Root CA (cross-signed copy):", Assert.Single(report.Findings, f => f.Code == FindingCode.NotRevoked).Detail);
    }

    /// <summary>
    /// Verifies that a revoked cross-signed copy is reported as revoked, with advice to remove it from the chain.
    /// </summary>
    [Fact]
    public async Task RevokedCrossSignedRoot_IsReportedAsSuch()
    {
        var transport = Pki.HealthyTransport(out _, out _)
            .AddCrl(OldRootCrlUrl, TestCrl.Build(OldRoot, [(CrossSignedRoot, X509RevocationReason.CessationOfOperation)]));

        var report = await CheckCrossSignedAsync(transport, CrossSignedRoot, OldRoot);

        Assert.Equal(RevocationStatus.Revoked, Assert.Single(report.Results, r => r.IsCrossSigned).Status);
        var finding = Assert.Single(report.Findings, f => f.Code == FindingCode.CertificateRevoked);
        Assert.Equal("Cross-signed certificate 'CertCheck Revocation Root CA' has been revoked", finding.Title);
        Assert.Contains("Remove it from the chain", finding.Detail);
        Assert.Equal(CrossSignedRoot.Sha256, finding.CertificateFingerprint);
    }

    /// <summary>
    /// Verifies that a server-sent copy cross-signed by an unknown root is not checked, and the note names that root.
    /// </summary>
    [Fact]
    public async Task CrossSignedRootFromUnknownRoot_SentByAServer_IsNotCheckedAndSaysWhy()
    {
        var unknownRoot = TestPki.Root("CertCheck Unknown Root CA");
        var crossSigned = TestPki.Intermediate(unknownRoot, "CertCheck Revocation Root CA", reuseKey: Pki.Root.Key, crlUrl: OldRootCrlUrl);

        var report = await CheckCrossSignedAsync(Pki.HealthyTransport(out _, out _), ChainSourceKind.ServerSent, crossSigned);

        var copy = Assert.Single(report.Results, r => r.IsCrossSigned);
        Assert.Equal(RevocationStatus.NotChecked, copy.Status);
        Assert.Contains("CertCheck Unknown Root CA', the CA that signed this cross-signed certificate", copy.Note);
        Assert.DoesNotContain("missing intermediate", copy.Note);
        Assert.Contains("(cross-signed copy)", Assert.Single(report.Findings, f => f.Code == FindingCode.RevocationNotChecked).Title);
    }

    /// <summary>Verifies that cross-signed paths left out of the exported chain are not checked.</summary>
    [Fact]
    public async Task CrossSignedPathsThatAreNotExported_AreNotChecked()
    {
        // A copy from an unknown root is not exported, so clients of the exported files never see it.
        var unknownRoot = TestPki.Root("CertCheck Unknown Root CA");
        var fromUnknown = TestPki.Intermediate(unknownRoot, "CertCheck Revocation Root CA", reuseKey: Pki.Root.Key, crlUrl: OldRootCrlUrl);
        var transport = Pki.HealthyTransport(out _, out _).AddCrl(OldRootCrlUrl, TestCrl.Build(OldRoot, []));

        var report = await CheckCrossSignedAsync(transport, fromUnknown);

        Assert.DoesNotContain(report.Results, r => r.IsCrossSigned);
        Assert.DoesNotContain(transport.Requests, r => r.Contains(OldRootCrlUrl, StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that an expired cross-signed copy is not checked, whether supplied by the user or sent by a server.
    /// </summary>
    [Theory]
    [InlineData(ChainSourceKind.UserSupplied)]
    [InlineData(ChainSourceKind.ServerSent)]
    public async Task ExpiredCrossSignedRoot_IsNotChecked(ChainSourceKind kind)
    {
        var expired = TestPki.Intermediate(OldRoot, "CertCheck Revocation Root CA", reuseKey: Pki.Root.Key, crlUrl: OldRootCrlUrl,
            notBefore: TestPki.LongAgo, notAfter: DateTimeOffset.UtcNow.AddDays(-10));
        var transport = Pki.HealthyTransport(out _, out _).AddCrl(OldRootCrlUrl, TestCrl.Build(OldRoot, [(expired, X509RevocationReason.Superseded)]));

        var report = await CheckCrossSignedAsync(transport, kind, expired);

        Assert.DoesNotContain(report.Results, r => r.IsCrossSigned);
        Assert.False(report.AnyRevoked);
        Assert.DoesNotContain(transport.Requests, r => r.Contains(OldRootCrlUrl, StringComparison.Ordinal));
    }

    /// <summary>Verifies that a cross-signed copy whose path length limit the chain exceeds is not checked.</summary>
    [Fact]
    public async Task CrossSignedRootBeyondAPathLengthLimit_IsNotChecked()
    {
        // Sent by a server, but clients that build the chain through it reject it anyway.
        var tooLong = TestPki.Intermediate(OldRoot, "CertCheck Revocation Root CA", reuseKey: Pki.Root.Key, crlUrl: OldRootCrlUrl, pathLength: 0);
        var transport = Pki.HealthyTransport(out _, out _).AddCrl(OldRootCrlUrl, TestCrl.Build(OldRoot, []));

        var report = await CheckCrossSignedAsync(transport, ChainSourceKind.ServerSent, tooLong);

        Assert.DoesNotContain(report.Results, r => r.IsCrossSigned);
        Assert.DoesNotContain(transport.Requests, r => r.Contains(OldRootCrlUrl, StringComparison.Ordinal));
    }

    /// <summary>Verifies that two copies cross-signed by the same root share a single download of its CRL.</summary>
    [Fact]
    public async Task TwoCopiesFromTheSameCrossSigner_DownloadItsCrlOnce()
    {
        var second = TestPki.Intermediate(OldRoot, "CertCheck Revocation Root CA", reuseKey: Pki.Root.Key, crlUrl: OldRootCrlUrl);
        var transport = Pki.HealthyTransport(out _, out _).AddCrl(OldRootCrlUrl, TestCrl.Build(OldRoot, []));

        var report = await CheckCrossSignedAsync(transport, ChainSourceKind.ServerSent, CrossSignedRoot, second);

        Assert.Equal(2, report.Results.Count(r => r.IsCrossSigned && r.Status == RevocationStatus.Good));
        Assert.Single(transport.Requests, r => r.Contains(OldRootCrlUrl, StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that a certificate above the copy whose issuer is unavailable is not checked, with a note saying why.
    /// </summary>
    [Fact]
    public async Task CertificateAboveTheCopyWithoutAnIssuer_IsNotCheckedAndSaysWhere()
    {
        var unknownRoot = TestPki.Root("CertCheck Unknown Root CA");
        var crossCa = TestPki.Intermediate(unknownRoot, "CertCheck Revocation Cross CA");
        var crossSigned = TestPki.Intermediate(crossCa, "CertCheck Revocation Root CA", reuseKey: Pki.Root.Key);

        var report = await CheckCrossSignedAsync(Pki.HealthyTransport(out _, out _), ChainSourceKind.ServerSent, crossSigned, crossCa);

        var above = Assert.Single(report.Results, r => r.Fingerprint == crossCa.Sha256);
        Assert.True(above.IsCrossSigned);
        Assert.Equal(RevocationStatus.NotChecked, above.Status);
        Assert.Equal("'CertCheck Unknown Root CA', the CA that issued it in the cross-signed path, is neither supplied nor a known root, " +
                     "so its revocation status cannot be checked.", above.Note);
    }

    /// <summary>
    /// Verifies that an intermediate trusted as the anchor is neither checked nor reported as unchecked.
    /// </summary>
    [Fact]
    public async Task TrustAnchorThatIsNotSelfSigned_IsNotChecked()
    {
        // This computer trusts the intermediate itself: the chain ends there, and clients do not check the revocation
        // of a trust anchor.
        using var store = new InMemoryTrustStore([Pki.Intermediate.ToOssl()], "Test trust store");
        var supplied = new List<OsslCertificate> { Pki.Leaf.ToOssl() };
        try
        {
            var analysis = new ChainAnalyzer(store).Analyze(supplied, null, cancellationToken: Ct);
            Assert.True(analysis.IsTrusted);
            Assert.Equal(2, analysis.Chain.Count);

            var report = await new RevocationChecker(Pki.HealthyTransport(out _, out _)).CheckAsync(analysis, supplied, cancellationToken: Ct);

            Assert.Equal(Pki.Leaf.Sha256, Assert.Single(report.Results).Fingerprint);
            Assert.DoesNotContain(report.Findings, f => f.Code == FindingCode.RevocationNotChecked);
        }
        finally
        {
            supplied.ForEach(c => c.Dispose());
        }
    }

    // ---- OCSP ----

    /// <summary>
    /// Verifies that OCSP confirms the leaf and intermediate as good, with no nonce or CRL download, skipping the root.
    /// </summary>
    [Fact]
    public async Task GoodChain_IsConfirmedByOcsp_AndRootIsSkipped()
    {
        var transport = Pki.HealthyTransport(out var issuing, out var root);

        var report = await CheckAsync(transport, Pki.Leaf);

        Assert.Equal(2, report.Results.Count);
        Assert.All(report.Results, r => Assert.Equal(RevocationStatus.Good, r.Status));
        Assert.Equal(RevocationMethod.Ocsp, report.Results[0].Decisive!.Method);
        Assert.True(report.Results[0].IsEndEntity);
        Assert.Equal(1, issuing.RequestCount);
        Assert.Equal(1, root.RequestCount);
        Assert.False(issuing.LastRequestHadNonce);
        Assert.DoesNotContain(transport.Requests, r => r.StartsWith("GET", StringComparison.Ordinal));
        var finding = Assert.Single(report.Findings);
        Assert.Equal(FindingCode.NotRevoked, finding.Code);
        Assert.Equal("No certificate in the chain is revoked", finding.Title);
        Assert.Contains("good.example.test", finding.Detail);
        Assert.Equal("Not revoked · OCSP", report.Results[0].ShortText);
    }

    /// <summary>Verifies that a revoked leaf is reported as an error with its revocation date and reason.</summary>
    [Fact]
    public async Task RevokedLeaf_ReportsDateAndReason()
    {
        var report = await CheckAsync(Pki.HealthyTransport(out _, out _), Pki.RevokedLeaf);

        var leaf = report.Results[0];
        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        Assert.Equal(1, leaf.Decisive!.ReasonCode);
        Assert.InRange(leaf.Decisive.RevokedAt!.Value, DateTimeOffset.UtcNow.AddDays(-3), DateTimeOffset.UtcNow.AddDays(-1));
        Assert.Contains("Key compromise", leaf.ShortText);
        Assert.True(report.AnyRevoked);
        var finding = Assert.Single(report.Findings, f => f.Code == FindingCode.CertificateRevoked);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.Equal(Pki.RevokedLeaf.Sha256, finding.CertificateFingerprint);
        Assert.Equal("The certificate has been revoked", finding.Title);
    }

    /// <summary>
    /// Verifies that an OCSP <c>unknown</c> answer falls back to the CRL, which shows the leaf is not revoked.
    /// </summary>
    [Fact]
    public async Task UnknownToResponder_FallsBackToCrl()
    {
        var transport = Pki.HealthyTransport(out var issuing, out _);
        transport.AddResponder(RevocationPki.IssuingOcspUrl, new OcspTestResponder(Pki.Intermediate)); // Knows nothing.

        var leaf = (await CheckAsync(transport, Pki.Leaf)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
        Assert.Equal(RevocationMethod.Crl, leaf.Decisive!.Method);
        Assert.Contains("does not recognize", leaf.Attempts[0].Message);
        Assert.Contains("Not listed", leaf.Decisive.Message);
    }

    /// <summary>
    /// Verifies that a busy OCSP responder (<c>tryLater</c>) falls back to the CRL, which shows the leaf is revoked.
    /// </summary>
    [Fact]
    public async Task ResponderBusy_FallsBackToCrlWhichListsTheCertificate()
    {
        var transport = Pki.HealthyTransport(out var issuing, out _);
        issuing.ResponseStatus = 3;

        var leaf = (await CheckAsync(transport, Pki.RevokedLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        Assert.Equal(RevocationMethod.Crl, leaf.Decisive!.Method);
        Assert.Equal(1, leaf.Decisive.ReasonCode);
        Assert.Contains("busy", leaf.Attempts[0].Message);
    }

    /// <summary>
    /// Verifies that an OCSP response with a bad signature is rejected, leaving the status unknown with a warning.
    /// </summary>
    [Fact]
    public async Task ResponseSignedByWrongKey_IsRejected()
    {
        var transport = Pki.HealthyTransport(out var issuing, out _);
        transport.Crls.Clear();
        issuing.SignWithWrongKey = true;

        var report = await CheckAsync(transport, Pki.Leaf);

        var leaf = report.Results[0];
        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("not signed by the CA", leaf.Attempts[0].Message);
        var finding = Assert.Single(report.Findings, f => f.Code == FindingCode.RevocationUnknown);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("404", finding.Detail);
    }

    /// <summary>Verifies that an OCSP response signed by a responder the issuing CA delegated to is accepted.</summary>
    [Fact]
    public async Task DelegatedResponder_IsAccepted()
    {
        var transport = Pki.HealthyTransport(out var issuing, out _);
        transport.Crls.Clear();
        issuing.Signer = TestPki.OcspSigner(Pki.Intermediate);

        var leaf = (await CheckAsync(transport, Pki.Leaf)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
        Assert.Equal(RevocationMethod.Ocsp, leaf.Decisive!.Method);
    }

    /// <summary>
    /// Verifies that a responder certificate without the OCSP-signing EKU, or issued by another CA, is not accepted.
    /// </summary>
    [Theory]
    [InlineData(false)] // The responder certificate lacks the OCSP-signing EKU.
    [InlineData(true)] // The responder certificate is issued by a different CA.
    public async Task UnauthorizedResponder_IsRejected(bool fromOtherCa)
    {
        var transport = Pki.HealthyTransport(out var issuing, out _);
        transport.Crls.Clear();
        issuing.Signer = fromOtherCa ? TestPki.OcspSigner(Pki.Root) : TestPki.OcspSigner(Pki.Intermediate, ocspSigningEku: false);

        var leaf = (await CheckAsync(transport, Pki.RevokedLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("not signed by the CA", leaf.Attempts[0].Message);
    }

    /// <summary>
    /// Verifies that an OCSP response for a leaf that is signed by the root instead of the issuing CA is rejected.
    /// </summary>
    [Fact]
    public async Task ResponseSignedByTheRootForALeafOfTheIssuingCa_IsRejected()
    {
        // RFC 6960 §4.2.2.2: only the issuing CA, or a responder it delegated to, may answer for its certificates.
        var transport = Pki.HealthyTransport(out var issuing, out _);
        transport.Crls.Clear();
        issuing.Signer = Pki.Root;

        var leaf = (await CheckAsync(transport, Pki.Leaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("not signed by the CA", leaf.Attempts[0].Message);
    }

    /// <summary>Verifies that a <c>good</c> OCSP response past its nextUpdate time is not trusted.</summary>
    [Fact]
    public async Task OutOfDateGoodResponse_IsNotTrusted()
    {
        var transport = Pki.HealthyTransport(out var issuing, out _);
        transport.Crls.Clear();
        issuing.ThisUpdateOffset = TimeSpan.FromDays(-10);
        issuing.NextUpdateOffset = TimeSpan.FromDays(-3);

        var leaf = (await CheckAsync(transport, Pki.Leaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("out of date", leaf.Attempts[0].Message);
    }

    /// <summary>
    /// Verifies that a <c>good</c> response without a nextUpdate time is only trusted while it is recent, so an old one
    /// can't be stapled for ever.
    /// </summary>
    [Theory]
    [InlineData(6, RevocationStatus.Good)]
    [InlineData(8, RevocationStatus.Unknown)]
    public async Task GoodStapleWithoutNextUpdate_MustBeRecent(int days, RevocationStatus expected)
    {
        var responder = new OcspTestResponder(Pki.Intermediate) { ThisUpdateOffset = TimeSpan.FromDays(-days), NextUpdateOffset = null };
        var transport = Pki.HealthyTransport(out var issuing, out _);
        issuing.Set(Pki.Leaf, TestCertStatus.Revoked, DateTimeOffset.UtcNow.AddDays(-1));

        var leaf = (await CheckAsync(transport, Pki.Leaf, responder.Set(Pki.Leaf, TestCertStatus.Good).CreateResponse(Pki.Leaf))).Results[0];

        Assert.Equal(expected, leaf.Attempts[0].Status);
        if (expected == RevocationStatus.Unknown)
        {
            Assert.Contains("no expiry time", leaf.Attempts[0].Message);
            Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        }
    }

    /// <summary>
    /// Verifies that a <c>revoked</c> response without a nextUpdate time counts whatever its age.
    /// </summary>
    [Fact]
    public async Task OldRevokedResponseWithoutNextUpdate_StillCounts()
    {
        var responder = new OcspTestResponder(Pki.Intermediate) { ThisUpdateOffset = TimeSpan.FromDays(-400), NextUpdateOffset = null };
        var staple = responder.Set(Pki.Leaf, TestCertStatus.Revoked, DateTimeOffset.UtcNow.AddDays(-401)).CreateResponse(Pki.Leaf);

        var leaf = (await CheckAsync(null, Pki.Leaf, staple)).Results[0];

        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
    }

    /// <summary>Verifies that an OCSP response about a different certificate is rejected.</summary>
    [Fact]
    public async Task ResponseAboutAnotherCertificate_IsRejected()
    {
        var transport = Pki.HealthyTransport(out var issuing, out _);
        transport.Crls.Clear();
        issuing.AnswerFor = Pki.RevokedLeaf;

        var leaf = (await CheckAsync(transport, Pki.Leaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("does not cover this certificate", leaf.Attempts[0].Message);
    }

    /// <summary>Verifies that an OCSP response whose CertID uses SHA-256 is matched to the certificate.</summary>
    [Fact]
    public async Task Sha256CertId_IsMatched()
    {
        var responder = new OcspTestResponder(Pki.Intermediate).Set(Pki.Leaf, TestCertStatus.Good);
        var staple = responder.CreateResponse(Pki.Leaf, "2.16.840.1.101.3.4.2.1");

        var leaf = (await CheckAsync(null, Pki.Leaf, staple)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
    }

    // ---- CRL ----

    /// <summary>
    /// Verifies that the Freshest CRL extension is read as the delta CRL URL, separately from the CRL URLs.
    /// </summary>
    [Fact]
    public void FreshestCrlExtension_IsParsed()
    {
        using var certificate = Pki.CrlOnlyLeaf.ToOssl();

        Assert.Equal([RevocationPki.IssuingCrlUrl], certificate.Info.CrlUrls);
        Assert.Equal([RevocationPki.IssuingDeltaCrlUrl], certificate.Info.DeltaCrlUrls);
        Assert.Empty(certificate.Info.OcspUrls);
    }

    /// <summary>
    /// Verifies that a certificate listed in neither the CRL nor its delta CRL is good, decided by the CRL.
    /// </summary>
    [Fact]
    public async Task CrlOnly_NotListed_IsGood_AfterConsultingDeltaCrl()
    {
        var transport = Pki.HealthyTransport(out _, out _)
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [(Pki.RevokedLeaf, null)], crlNumber: 2, baseCrlNumber: 1));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
        Assert.Equal(RevocationMethod.Crl, leaf.Decisive!.Method);
        Assert.Contains(leaf.Attempts, a => a is { Method: RevocationMethod.DeltaCrl, Status: RevocationStatus.Good });
        Assert.Contains("1 revoked entry", leaf.Decisive.Message);
        Assert.Equal("Not revoked · CRL", leaf.ShortText);
    }

    /// <summary>Verifies that a revocation listed only in the delta CRL is detected, with its reason.</summary>
    [Fact]
    public async Task RevocationInDeltaCrl_IsDetected()
    {
        var transport = Pki.HealthyTransport(out _, out _)
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl,
                TestCrl.BuildRaw(Pki.Intermediate, [(Pki.CrlOnlyLeaf, (int)X509RevocationReason.Superseded)], crlNumber: 2, baseCrlNumber: 1));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        Assert.Equal(RevocationMethod.DeltaCrl, leaf.Decisive!.Method);
        Assert.Equal(4, leaf.Decisive.ReasonCode);
    }

    /// <summary>
    /// Verifies that the delta CRL named in the complete CRL's own Freshest CRL extension, where Active Directory
    /// Certificate Services puts it, is consulted for a certificate that names none: also when the delta CRL's scope is
    /// its own address, and to release a hold.
    /// </summary>
    [Theory]
    [InlineData(null, 1, false, RevocationStatus.Revoked)]
    [InlineData(null, 1, true, RevocationStatus.Revoked)]
    [InlineData(6, 8, false, RevocationStatus.Good)]
    public async Task DeltaCrlNamedInTheCrl_IsConsulted(int? crlReason, int deltaReason, bool scoped, RevocationStatus expected)
    {
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, crlReason is null ? [] : [(Pki.Leaf, crlReason)],
                freshestCrlUrl: RevocationPki.IssuingDeltaCrlUrl))
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [(Pki.Leaf, deltaReason)], crlNumber: 2, baseCrlNumber: 1,
                scope: scoped ? new TestCrlScope([RevocationPki.IssuingDeltaCrlUrl]) : null));

        var leaf = (await CheckAsync(transport, Pki.Leaf, depth: 2)).Results[0];

        Assert.Equal(expected, leaf.Status);
        Assert.Equal(expected, Assert.Single(leaf.Attempts, a => a.Method == RevocationMethod.DeltaCrl).Status);
    }

    /// <summary>
    /// Verifies that a delta CRL named in both the certificate and the complete CRL is consulted once.
    /// </summary>
    [Fact]
    public async Task DeltaCrlNamedInBothPlaces_IsConsultedOnce()
    {
        // It can't be downloaded, so every address is tried.
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [], freshestCrlUrl: RevocationPki.IssuingDeltaCrlUrl));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf, depth: 2)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
        Assert.Single(leaf.Attempts, a => a.Method == RevocationMethod.DeltaCrl);
    }

    /// <summary>
    /// Verifies that a certificate on hold in the CRL and released (<c>removeFromCRL</c>) by the delta CRL is good.
    /// </summary>
    [Fact]
    public async Task CertificateHold_ReleasedByDeltaCrl_IsGood()
    {
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Intermediate, [(Pki.CrlOnlyLeaf, X509RevocationReason.CertificateHold)]))
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [(Pki.CrlOnlyLeaf, 8)], crlNumber: 2, baseCrlNumber: 1));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
        Assert.Equal(RevocationStatus.Revoked, leaf.Attempts[0].Status);
        Assert.Equal(6, leaf.Attempts[0].ReasonCode);
    }

    /// <summary>
    /// Verifies that a release from hold in an out-of-date delta CRL is not trusted, so the certificate stays revoked.
    /// </summary>
    [Fact]
    public async Task CertificateHold_ReleasedByAnOutOfDateDeltaCrl_StaysRevoked()
    {
        // E.g. an old delta CRL replayed over plain HTTP after the certificate was put on hold again.
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Intermediate, [(Pki.CrlOnlyLeaf, X509RevocationReason.CertificateHold)]))
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [(Pki.CrlOnlyLeaf, 8)], crlNumber: 2, baseCrlNumber: 1,
                thisUpdate: DateTimeOffset.UtcNow.AddDays(-20), nextUpdate: DateTimeOffset.UtcNow.AddDays(-10)));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        Assert.Equal(6, leaf.Decisive!.ReasonCode);
        var delta = Assert.Single(leaf.Attempts, a => a.Method == RevocationMethod.DeltaCrl);
        Assert.Equal(RevocationStatus.Unknown, delta.Status);
        Assert.Contains("Released from hold, but the CRL is out of date", delta.Message);
    }

    /// <summary>
    /// Verifies that a delta CRL is ignored if it is not a delta, needs a newer base CRL, or is not newer than the CRL.
    /// </summary>
    [Theory]
    [InlineData(1, null, 2, "Not a delta CRL (it has no Delta CRL Indicator)")]
    [InlineData(1, 5, 6, "The delta CRL updates CRL number 5 or later, but the CRL is number 1")]
    [InlineData(3, 1, 2, "The delta CRL (number 2) is not newer than the CRL (number 3)")]
    public async Task DeltaCrlThatDoesNotApplyToTheCrl_IsIgnored(int crlNumber, int? deltaBase, int deltaNumber, string expected)
    {
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl,
                TestCrl.Build(Pki.Intermediate, [(Pki.CrlOnlyLeaf, X509RevocationReason.CertificateHold)], crlNumber: crlNumber))
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [(Pki.CrlOnlyLeaf, 8)], crlNumber: deltaNumber, baseCrlNumber: deltaBase));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        var delta = Assert.Single(leaf.Attempts, a => a.Method == RevocationMethod.DeltaCrl);
        Assert.Equal(RevocationStatus.Unknown, delta.Status);
        Assert.Equal(expected, delta.Message);
    }

    /// <summary>Verifies that a delta CRL served at the CRL address is not used as the complete CRL.</summary>
    [Fact]
    public async Task DeltaCrlAtTheCrlAddress_IsNotTakenForTheCompleteCrl()
    {
        // A delta CRL only lists changes, so a certificate missing from it may still be revoked.
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [], crlNumber: 2, baseCrlNumber: 1));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("This is a delta CRL", leaf.Attempts[0].Message);
        Assert.DoesNotContain(transport.Requests, r => r.Contains(RevocationPki.IssuingDeltaCrlUrl, StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that the delta CRL is not downloaded when the CRL lists the certificate as permanently revoked.
    /// </summary>
    [Theory]
    [InlineData(X509RevocationReason.KeyCompromise)]
    [InlineData(null)]
    public async Task PermanentRevocationInTheCrl_DoesNotDownloadTheDeltaCrl(X509RevocationReason? reason)
    {
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Intermediate, [(Pki.CrlOnlyLeaf, reason)]))
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [], crlNumber: 2, baseCrlNumber: 1));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        Assert.Single(leaf.Attempts);
        Assert.DoesNotContain(transport.Requests, r => r.Contains(RevocationPki.IssuingDeltaCrlUrl, StringComparison.Ordinal));
    }

    // ---- CRL scope (Issuing Distribution Point) ----

    /// <summary>Verifies that a CRL whose Issuing Distribution Point names the certificate's CRL URL is used.</summary>
    [Fact]
    public async Task CrlForThisDistributionPoint_IsUsed()
    {
        var crl = TestCrl.BuildRaw(Pki.Intermediate, [(Pki.RevokedLeaf, 1)],
            scope: new TestCrlScope([RevocationPki.IssuingCrlUrl, "ldap://ldap.test.invalid/cn=Issuing"], OnlyUserCerts: true));
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, crl);

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf, depth: 2)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
        Assert.Contains("1 revoked entry", leaf.Decisive!.Message);
    }

    /// <summary>Verifies that a CRL for another distribution point does not decide the certificate's status.</summary>
    [Fact]
    public async Task CrlForAnotherDistributionPoint_DoesNotCoverTheCertificate()
    {
        // A CA that splits its revocations over several CRLs: this one is for certificates that point to part2.crl.
        var crl = TestCrl.BuildRaw(Pki.Intermediate, [], scope: new TestCrlScope(["http://crl.test.invalid/part2.crl"]));
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, crl);

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf, depth: 2)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Equal("The CRL is for another distribution point (URI:http://crl.test.invalid/part2.crl)", leaf.Attempts[0].Message);
    }

    /// <summary>Verifies that a CRL that covers only CA certificates does not decide a leaf's status.</summary>
    [Fact]
    public async Task CrlForCaCertificatesOnly_DoesNotCoverALeaf()
    {
        var crl = TestCrl.BuildRaw(Pki.Intermediate, [], scope: new TestCrlScope(OnlyCaCerts: true));
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, crl);

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf, depth: 2)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Equal("The CRL only covers CA certificates, and this is not one", leaf.Attempts[0].Message);
    }

    /// <summary>
    /// Verifies that the scope of the root's CRL is checked for the issuing CA, which user-only and attribute-only CRLs
    /// do not cover.
    /// </summary>
    [Theory]
    [InlineData(false, true, false, "The CRL only covers end-entity certificates, and this is a CA certificate")]
    [InlineData(true, false, false, null)]
    [InlineData(false, false, true, "The CRL only covers attribute certificates")]
    public async Task CrlScope_IsCheckedForTheIssuingCa(bool onlyCa, bool onlyUser, bool onlyAttributes, string? expected)
    {
        // The issuing CA has no OCSP responder here, so its root's CRL decides.
        var crl = TestCrl.BuildRaw(Pki.Root, [],
            scope: new TestCrlScope(OnlyCaCerts: onlyCa, OnlyUserCerts: onlyUser, OnlyAttributeCerts: onlyAttributes));
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Intermediate, []))
            .AddCrl(RevocationPki.RootCrlUrl, crl);

        var intermediate = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[1];

        Assert.Equal(expected is null ? RevocationStatus.Good : RevocationStatus.Unknown, intermediate.Status);
        if (expected is not null)
        {
            Assert.Equal(expected, intermediate.Attempts[^1].Message);
        }
    }

    /// <summary>
    /// Verifies that a CRL covering only some reasons can show that a certificate is revoked, but not that it is good.
    /// </summary>
    [Fact]
    public async Task CrlForSomeReasonsOnly_IsNotEnoughToShowACertificateIsGood()
    {
        var crl = TestCrl.BuildRaw(Pki.Intermediate, [(Pki.RevokedLeaf, 1)], scope: new TestCrlScope(OnlySomeReasons: true));
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, crl);

        var good = (await CheckAsync(transport, Pki.CrlOnlyLeaf, depth: 2)).Results[0];
        var revoked = (await CheckAsync(transport, Pki.RevokedLeaf, depth: 2)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, good.Status);
        Assert.StartsWith("Not listed, but the CRL only covers some revocation reasons", good.Attempts[0].Message);
        Assert.Equal(RevocationStatus.Revoked, revoked.Status);
    }

    /// <summary>Verifies that a CRL with a critical extension CertCheck does not support is not used.</summary>
    [Fact]
    public async Task CrlWithAnUnsupportedCriticalExtension_IsNotUsed()
    {
        var crl = TestCrl.BuildRaw(Pki.Intermediate, [], criticalExtension: "1.3.6.1.4.1.99999.1");
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, crl);

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf, depth: 2)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Equal("The CRL has a critical extension CertCheck doesn't support (1.3.6.1.4.1.99999.1), so it can't be relied on",
            leaf.Attempts[0].Message);
    }

    /// <summary>
    /// Verifies that a delta CRL may name its own address or the complete CRL's as its scope, and covers nothing else.
    /// </summary>
    [Theory]
    [InlineData(RevocationPki.IssuingDeltaCrlUrl, RevocationStatus.Revoked)]
    [InlineData(RevocationPki.IssuingCrlUrl, RevocationStatus.Revoked)]
    [InlineData("http://crl.test.invalid/part2-delta.crl", RevocationStatus.Good)]
    public async Task DeltaCrlScope_IsChecked(string idpUri, RevocationStatus expected)
    {
        // Either the delta CRL's own address (Freshest CRL) or the complete CRL's: CAs differ in what they put there.
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Intermediate, []))
            .AddCrl(RevocationPki.IssuingDeltaCrlUrl, TestCrl.BuildRaw(Pki.Intermediate, [(Pki.CrlOnlyLeaf, 1)], crlNumber: 2, baseCrlNumber: 1,
                scope: new TestCrlScope([idpUri])));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf, depth: 2)).Results[0];

        Assert.Equal(expected, leaf.Status);
        if (expected == RevocationStatus.Good)
        {
            var delta = Assert.Single(leaf.Attempts, a => a.Method == RevocationMethod.DeltaCrl);
            Assert.StartsWith("The CRL is for another distribution point", delta.Message);
        }
    }

    /// <summary>
    /// Verifies that a URI naming the CRL's issuer is not taken for an address to download the CRL or delta CRL from.
    /// </summary>
    [Fact]
    public void CrlIssuerUri_IsNotADownloadAddress()
    {
        // Two distribution points: one with two addresses and a CRL issuer, one with only a CRL issuer.
        var points = Der(0x30,
            Der(0x30, PointName(Uri("http://a.test/1.crl"), Uri("ldap://a.test/1")), Der(0xA2, Uri("http://issuer.test/x"))),
            Der(0x30, Der(0xA2, Uri("http://issuer.test/y"))));
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=crl-issuer.example.test", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.31", points, false));
        request.CertificateExtensions.Add(new X509Extension("2.5.29.46", points, false));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(9));
        using var certificate = OsslCertificate.FromPem(created.ExportCertificatePem());

        Assert.Equal(["http://a.test/1.crl", "ldap://a.test/1"], certificate.Info.CrlUrls);
        Assert.Equal(["http://a.test/1.crl", "ldap://a.test/1"], certificate.Info.DeltaCrlUrls);
    }

    /// <summary>
    /// Verifies that distribution points are decoded and used to judge which certificates and reasons a CRL covers.
    /// </summary>
    [Fact]
    public void CrlScope_IsDecoded()
    {
        var points = CrlScope.ReadPoints(Der(0x30,
            Der(0x30, PointName(Uri("http://a.test/1.crl"), Uri("ldap://a.test/cn=1"))),
            Der(0x30, PointName(Uri("http://b.test/1.crl")), [0x81, 2, 6, 0x40], Der(0xA2, Der(0xA4, new X500DistinguishedName("CN=Other").RawData))),
            Der(0x30, Der(0xA2, Uri("http://issuer.test/x"))),
            Der(0x30, Der(0xA0, Der(0xA1, Der(0x30, [0x06, 3, 0x55, 4, 3], [0x0C, 1, (byte)'r']))))));
        var issuing = CrlScope.ReadIssuing(Der(0x30, PointName(Uri("HTTP://B.test/1.crl")), [0x81, 1, 0xFF], [0x83, 2, 5, 0x60]));

        Assert.Equal(4, points.Count);
        Assert.Equal(["URI:http://a.test/1.crl", "URI:ldap://a.test/cn=1"], points[0].Names);
        Assert.Equal(["URI:http://b.test/1.crl"], points[1].Names);
        Assert.Equal([false, true, false, false], points.Select(p => p.SomeReasons));
        Assert.Equal([false, false, false, true], points.Select(p => p.RelativeName));
        Assert.Equal(["http://a.test/1.crl", "ldap://a.test/cn=1", "http://b.test/1.crl"], CrlScope.Urls(points)); // Not the CRL issuer.
        Assert.NotNull(issuing);
        Assert.True(issuing.OnlyUserCertificates);
        Assert.False(issuing.OnlyCaCertificates);
        Assert.False(issuing.OnlyAttributeCertificates);
        Assert.True(issuing.Point.SomeReasons);
        points = points.Take(2).ToList();
        Assert.Null(CrlScope.OutOfScope(issuing, points, certificateIsCa: false));
        Assert.NotNull(CrlScope.OutOfScope(issuing, points.Take(1).ToList(), certificateIsCa: false));
        Assert.True(CrlScope.CoversOnlySomeReasons(null, points, "http://b.test/1.crl"));
        Assert.False(CrlScope.CoversOnlySomeReasons(null, points, "http://a.test/1.crl"));
    }

    /// <summary>
    /// Verifies that names other than URIs can be compared, and that a name can't add a line or a second name.
    /// </summary>
    [Fact]
    public void CrlScope_NamesOfEveryType_AreRead()
    {
        var name = new X500DistinguishedName("CN=Example CA");
        var point = Assert.Single(CrlScope.ReadPoints(Der(0x30, Der(0x30,
            PointName(Der(0xA4, name.RawData), [0x87, 4, 192, 0, 2, 1], Uri(" http://a.test/1.crl\nURI:http://b.test/ "), Uri(""))))));

        Assert.Equal(["DirName:CN=Example CA", "Name [7]:8704C0000201", "URI:http://a.test/1.crl.URI:http://b.test/", "URI:"], point.Names);
        Assert.Equal(["http://a.test/1.crl.URI:http://b.test/"], CrlScope.Urls([point]));
    }

    /// <summary>Verifies that damaged extension values are reported as unreadable instead of throwing.</summary>
    [Fact]
    public void DamagedExtensionValues_AreUnreadable()
    {
        byte[] whole = Der(0x30, Der(0x30, PointName(Uri("http://a.test/1.crl"))));
        byte[][] damaged = [[], [0x30], whole[..^1], [0x04, 1, 0], Der(0x30, [0x02, 1, 0]), Der(0x30, Der(0x30, [0x85, 1, 0])), Der(0x30, Der(0x30, PointName([0x0C, 1, 65])))];

        Assert.Single(CrlScope.ReadPoints(whole));
        Assert.Empty(CrlScope.ReadPoints(null));
        foreach (var value in damaged)
        {
            Assert.Empty(CrlScope.ReadPoints(value));
            Assert.Null(CrlScope.ReadIssuing(value));
            Assert.Empty(ExtensionReader.ReadAccessUris(value));
            Assert.False(ExtensionReader.IsCa(value));
        }
    }

    /// <summary>Verifies that Authority Information Access and Basic Constraints values are decoded.</summary>
    [Fact]
    public void AccessUrisAndBasicConstraints_AreDecoded()
    {
        byte[] ocsp = [0x06, 8, 0x2B, 6, 1, 5, 5, 7, 0x30, 1], issuers = [0x06, 8, 0x2B, 6, 1, 5, 5, 7, 0x30, 2];

        Assert.Equal([(ExtensionReader.OcspOid, "http://ocsp.test/"), (ExtensionReader.CaIssuersOid, "http://aia.test/ca.crt")],
            ExtensionReader.ReadAccessUris(Der(0x30, Der(0x30, ocsp, Uri("http://ocsp.test/")), Der(0x30, issuers, Der(0xA4, new X500DistinguishedName("CN=x").RawData)),
                Der(0x30, issuers, Uri("http://aia.test/ca.crt")))));
        Assert.True(ExtensionReader.IsCa([0x30, 6, 1, 1, 0xFF, 2, 1, 0]));
        Assert.False(ExtensionReader.IsCa([0x30, 0]));
        Assert.False(ExtensionReader.IsCa([0x30, 3, 1, 1, 0]));
        Assert.False(ExtensionReader.IsCa(null));
        using var intermediate = Pki.Intermediate.ToOssl();
        using var leaf = Pki.Leaf.ToOssl();
        Assert.True(intermediate.Info.IsMarkedAsCa);
        Assert.False(leaf.Info.IsMarkedAsCa);
    }

    /// <summary>Encodes a DER value shorter than 256 bytes.</summary>
    private static byte[] Der(byte tag, params byte[][] content)
    {
        var length = content.Sum(c => c.Length);
        Assert.InRange(length, 0, 255);
        return [tag, .. length < 128 ? new[] { (byte)length } : [0x81, (byte)length], .. content.SelectMany(c => c)];
    }

    /// <summary>Encodes a general name that is a URI.</summary>
    private static byte[] Uri(string uri) => Der(0x86, System.Text.Encoding.ASCII.GetBytes(uri));

    /// <summary>Encodes a distributionPoint field with full names.</summary>
    private static byte[] PointName(params byte[][] names) => Der(0xA0, Der(0xA0, names));

    /// <summary>
    /// Verifies that a certificate on hold is reported as revoked, with the finding saying it is on hold.
    /// </summary>
    [Fact]
    public async Task CertificateHold_IsReportedAsRevoked()
    {
        var transport = Pki.HealthyTransport(out _, out _)
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Intermediate, [(Pki.CrlOnlyLeaf, X509RevocationReason.CertificateHold)]));

        var report = await CheckAsync(transport, Pki.CrlOnlyLeaf);

        Assert.Equal(RevocationStatus.Revoked, report.Results[0].Status);
        Assert.Contains("on hold", Assert.Single(report.Findings, f => f.Code == FindingCode.CertificateRevoked).Detail);
    }

    /// <summary>Verifies that a CRL whose signature does not verify is rejected.</summary>
    [Fact]
    public async Task CrlWithBadSignature_IsRejected()
    {
        var transport = new FakeRevocationTransport()
            .AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Intermediate, [], wrongKey: true));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("signature does not verify", leaf.Attempts[0].Message);
    }

    /// <summary>Verifies that a CRL published by a CA other than the certificate's issuer is rejected.</summary>
    [Fact]
    public async Task CrlFromAnotherIssuer_IsRejected()
    {
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, TestCrl.Build(Pki.Root, []));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, leaf.Status);
        Assert.Contains("published by 'CertCheck Revocation Root CA', not by 'CertCheck Revocation Issuing CA'", leaf.Attempts[0].Message);
    }

    /// <summary>
    /// Verifies that an out-of-date CRL can still show a certificate is revoked, but not that it is good.
    /// </summary>
    [Fact]
    public async Task OutOfDateCrl_IsOnlyTrustedForListedCertificates()
    {
        var stale = TestCrl.Build(Pki.Intermediate, [(Pki.RevokedLeaf, X509RevocationReason.KeyCompromise)],
            thisUpdate: DateTimeOffset.UtcNow.AddDays(-20), nextUpdate: DateTimeOffset.UtcNow.AddDays(-10));
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, stale);

        var good = (await CheckAsync(transport, Pki.Leaf)).Results[0];
        var revoked = (await CheckAsync(transport, Pki.RevokedLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, good.Status);
        Assert.Contains("out of date", good.Attempts[^1].Message);
        Assert.Equal(RevocationStatus.Revoked, revoked.Status);
    }

    /// <summary>Verifies that a PEM-encoded CRL is accepted, including an entry without a reason code.</summary>
    [Fact]
    public async Task PemEncodedCrl_IsAccepted()
    {
        var pem = System.Text.Encoding.ASCII.GetBytes(TestCrl.ToPem(TestCrl.Build(Pki.Intermediate, [(Pki.CrlOnlyLeaf, null)])));
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, pem);

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Revoked, leaf.Status);
        Assert.Null(leaf.Decisive!.ReasonCode);
    }

    /// <summary>
    /// Verifies that a PEM CRL marked as encrypted is read with an empty passphrase instead of OpenSSL prompting for one
    /// on the console, which would block the check for ever.
    /// </summary>
    [Fact]
    public async Task PemEncodedCrl_MarkedAsEncrypted_DoesNotPrompt()
    {
        // Encrypted with an empty passphrase, so it is only read when that is what OpenSSL is given.
        var salt = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        var half = MD5.HashData(salt.AsSpan(0, 8));
        using var aes = Aes.Create();
        aes.Key = [.. half, .. MD5.HashData([.. half, .. salt.AsSpan(0, 8)])];
        const string Begin = "-----BEGIN X509 CRL-----\n";
        var pem = TestCrl.ToPem(aes.EncryptCbc(TestCrl.Build(Pki.Intermediate, []), salt))
            .Replace(Begin, $"{Begin}Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,{Convert.ToHexString(salt)}\n\n", StringComparison.Ordinal);
        var transport = new FakeRevocationTransport().AddCrl(RevocationPki.IssuingCrlUrl, System.Text.Encoding.ASCII.GetBytes(pem));

        var leaf = (await CheckAsync(transport, Pki.CrlOnlyLeaf)).Results[0];

        Assert.Equal(RevocationStatus.Good, leaf.Status);
    }

    // ---- Edge cases ----

    /// <summary>Verifies that a certificate without OCSP or CRL URLs is reported as information.</summary>
    [Fact]
    public async Task CertificateWithoutRevocationInfo_IsInfo()
    {
        var report = await CheckAsync(Pki.HealthyTransport(out _, out _), Pki.NoInfoLeaf);

        Assert.Equal(RevocationStatus.NoInformation, report.Results[0].Status);
        var finding = Assert.Single(report.Findings, f => f.Code == FindingCode.NoRevocationInfo);
        Assert.Equal(Severity.Info, finding.Severity);
    }

    /// <summary>Verifies that a certificate whose issuer is missing is not checked and no request is made.</summary>
    [Fact]
    public async Task MissingIssuer_IsNotChecked()
    {
        var transport = Pki.HealthyTransport(out _, out _);

        var report = await CheckAsync(transport, Pki.Leaf, depth: 1);

        var leaf = Assert.Single(report.Results);
        Assert.Equal(RevocationStatus.NotChecked, leaf.Status);
        Assert.Contains("missing", leaf.Note);
        Assert.Equal(FindingCode.RevocationNotChecked, Assert.Single(report.Findings).Code);
        Assert.Empty(transport.Requests);
    }

    /// <summary>
    /// Verifies that an unreachable CA gives a warning that lists every OCSP and CRL attempt with its error.
    /// </summary>
    [Fact]
    public async Task UnreachableCa_IsAWarningListingEachAttempt()
    {
        var report = await CheckAsync(new FakeRevocationTransport(), Pki.Leaf);

        Assert.All(report.Results, r => Assert.Equal(RevocationStatus.Unknown, r.Status));
        var finding = report.Findings.First(f => f.CertificateFingerprint == Pki.Leaf.Sha256);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("OCSP (http://ocsp.test.invalid/issuing): Request failed: No such host is known", finding.Detail);
        Assert.Contains("CRL (http://crl.test.invalid/issuing.crl): Download failed: HTTP 404", finding.Detail);
    }

    /// <summary>Verifies that LDAP CRL addresses are skipped with an explanation.</summary>
    [Fact]
    public async Task LdapCrlAddresses_AreSkipped()
    {
        var leaf = TestPki.Leaf(Pki.Intermediate, "ldap.example.test", crlUrl: "ldap:///CN=Issuing,CN=CDP,DC=example,DC=test?certificateRevocationList");

        var result = (await CheckAsync(new FakeRevocationTransport(), leaf)).Results[0];

        Assert.Equal(RevocationStatus.Unknown, result.Status);
        Assert.Contains("LDAP", result.Attempts[0].Message);
    }

    // ---- Stapling ----

    /// <summary>
    /// Verifies that a valid stapled response decides the leaf's status offline, leaving the issuing CA unchecked.
    /// </summary>
    [Fact]
    public async Task StapledResponse_IsUsedWithoutNetwork()
    {
        var staple = new OcspTestResponder(Pki.Intermediate).Set(Pki.Leaf, TestCertStatus.Good).CreateResponse(Pki.Leaf);

        var report = await CheckAsync(null, Pki.Leaf, staple);

        Assert.Equal(RevocationStatus.Good, report.Results[0].Status);
        Assert.Equal(RevocationMethod.StapledOcsp, report.Results[0].Decisive!.Method);
        Assert.Equal(RevocationStatus.NotChecked, report.Results[1].Status);
        Assert.Equal(RevocationStatus.Good, report.StapledResponse!.Status);
        Assert.Equal("The certificate is not revoked", Assert.Single(report.Findings).Title);
    }

    /// <summary>
    /// Verifies that an out-of-date stapled response is reported as unknown and the OCSP responder is asked instead.
    /// </summary>
    [Fact]
    public async Task InvalidStaple_FallsBackToOcsp()
    {
        var stale = new OcspTestResponder(Pki.Intermediate)
        {
            ThisUpdateOffset = TimeSpan.FromDays(-9),
            NextUpdateOffset = TimeSpan.FromDays(-2),
        }.Set(Pki.Leaf, TestCertStatus.Good).CreateResponse(Pki.Leaf);

        var report = await CheckAsync(Pki.HealthyTransport(out _, out _), Pki.Leaf, stale);

        Assert.Equal(RevocationStatus.Good, report.Results[0].Status);
        Assert.Equal(RevocationMethod.Ocsp, report.Results[0].Decisive!.Method);
        Assert.Equal(RevocationStatus.Unknown, report.StapledResponse!.Status);
    }

    /// <summary>
    /// Verifies that a malformed stapled response is described in the report without adding findings.
    /// </summary>
    [Theory]
    [InlineData(new byte[] { 0x01, 0x02, 0x03 }, "not a valid OCSP response")]
    // A "successful" response status with no response bytes.
    [InlineData(new byte[] { 0x30, 0x03, 0x0A, 0x01, 0x00 }, "contains no status information")]
    public async Task MalformedStaple_IsReported(byte[] staple, string expected)
    {
        var report = await CheckAsync(null, Pki.Leaf, staple);

        Assert.Contains(expected, report.StapledResponse!.Message);
        Assert.Empty(report.Findings);
    }

    // ---- HTTP transport ----

    /// <summary>
    /// Verifies that the HTTP transport POSTs OCSP requests and, when the responder fails, downloads the CRL over HTTP.
    /// </summary>
    [Fact]
    public async Task HttpTransport_PostsOcspAndFallsBackToHttpCrl()
    {
        var responder = new OcspTestResponder(Pki.Intermediate);
        byte[]? crl = null;
        var ocspAvailable = true;
        using var server = new MiniHttpServer(request => request.Path switch
        {
            "/ocsp" when ocspAvailable => (200, "application/ocsp-response", responder.Respond(request.Body)),
            "/issuing.crl" => (200, "application/pkix-crl", crl!),
            _ => (500, "text/plain", "down"u8.ToArray()),
        });
        var leaf = TestPki.Leaf(Pki.Intermediate, "http.example.test", ocspUrl: server.BaseUrl + "/ocsp", crlUrl: server.BaseUrl + "/issuing.crl");
        responder.Set(leaf, TestCertStatus.Good);
        crl = TestCrl.Build(Pki.Intermediate, [(leaf, X509RevocationReason.Superseded)]);
        using var transport = new HttpRevocationTransport();

        // Depth 2: the issuing CA itself is not checked, so nothing leaves this computer.
        var viaOcsp = (await CheckAsync(transport, leaf, depth: 2)).Results[0];
        ocspAvailable = false;
        var viaCrl = (await CheckAsync(transport, leaf, depth: 2)).Results[0];

        Assert.Equal(RevocationStatus.Good, viaOcsp.Status);
        var post = server.Requests.First(r => r.Method == "POST");
        Assert.Equal("application/ocsp-request", post.Headers["Content-Type"]);
        Assert.Equal(RevocationStatus.Revoked, viaCrl.Status);
        Assert.Contains("HTTP 500", viaCrl.Attempts[0].Message);
        Assert.Equal(RevocationMethod.Crl, viaCrl.Decisive!.Method);
    }

    /// <summary>
    /// Verifies that the HTTP transport refuses CRL addresses that are not HTTP or HTTPS, such as FTP.
    /// </summary>
    [Fact]
    public async Task HttpTransport_RejectsNonHttpAddresses()
    {
        using var transport = new HttpRevocationTransport();

        await Assert.ThrowsAsync<NotSupportedException>(() => transport.GetCrlAsync(new Uri("ftp://example.test/ca.crl"), Ct));
    }

    // ---- TLS scanner integration ----

    /// <summary>
    /// Scans <paramref name="server"/> as revoked.example.test, trusting the revocation PKI's root, with revocation
    /// checking on or off.
    /// </summary>
    private static Task<TlsScanResult> ScanAsync(TestTlsServer server, IRevocationTransport? transport, bool checkRevocation) =>
        new TlsScanner(Pki.TrustStore(), transport).ScanAsync(new TlsScanRequest
        {
            Target = server.Target,
            ServerNameOverride = "revoked.example.test",
            ProbeProtocolVersions = false,
            CheckRevocation = checkRevocation,
            Timeout = TimeSpan.FromSeconds(5),
        }, Ct);

    /// <summary>
    /// Verifies that a scan with revocation checking reports the server's revoked certificate as an error.
    /// </summary>
    [Fact]
    public async Task Scan_ReportsRevokedServerCertificate()
    {
        using var server = new TestTlsServer(Pki.RevokedLeaf, [Pki.Intermediate]);

        var result = await ScanAsync(server, Pki.HealthyTransport(out _, out _), checkRevocation: true);

        Assert.NotNull(result.Revocation);
        Assert.Contains(result.AllFindings, f => f.Code == FindingCode.CertificateRevoked);
        Assert.Equal(Severity.Error, result.OverallSeverity);
        Assert.Equal(RevocationStatus.Good, result.Revocation.For(Pki.Intermediate.Sha256)!.Status);
    }

    /// <summary>Verifies that a scan without revocation checking makes no OCSP or CRL requests.</summary>
    [Fact]
    public async Task Scan_WithoutRevocationCheck_MakesNoRequests()
    {
        using var server = new TestTlsServer(Pki.RevokedLeaf, [Pki.Intermediate]);
        var transport = Pki.HealthyTransport(out _, out _);

        var result = await ScanAsync(server, transport, checkRevocation: false);

        Assert.Null(result.Revocation);
        Assert.Empty(transport.Requests);
    }

    /// <summary>
    /// Verifies that a stapled response is validated with revocation checking off, and its revoked status reported.
    /// </summary>
    [Fact]
    public async Task Scan_ValidatesStapledResponse()
    {
        var staple = new OcspTestResponder(Pki.Intermediate).Set(Pki.RevokedLeaf, TestCertStatus.Revoked).CreateResponse(Pki.RevokedLeaf);
        using var server = new TestTlsServer(Pki.RevokedLeaf, [Pki.Intermediate], ocspStaple: staple);

        var result = await ScanAsync(server, null, checkRevocation: false);

        Assert.True(result.OcspStapled);
        Assert.Equal(RevocationMethod.StapledOcsp, result.Revocation!.Results[0].Decisive!.Method);
        Assert.Contains(result.ConnectionFindings, f => f.Code == FindingCode.OcspStapled && f.Detail.Contains("valid OCSP response"));
        Assert.Contains(result.AllFindings, f => f.Code == FindingCode.CertificateRevoked);
    }

    /// <summary>
    /// Verifies that an out-of-date stapled response is flagged as a warning, without an unknown-revocation finding.
    /// </summary>
    [Fact]
    public async Task Scan_FlagsOutOfDateStaple()
    {
        var staple = new OcspTestResponder(Pki.Intermediate)
        {
            ThisUpdateOffset = TimeSpan.FromDays(-9),
            NextUpdateOffset = TimeSpan.FromDays(-2),
        }.Set(Pki.RevokedLeaf, TestCertStatus.Good).CreateResponse(Pki.RevokedLeaf);
        using var server = new TestTlsServer(Pki.RevokedLeaf, [Pki.Intermediate], ocspStaple: staple);

        var result = await ScanAsync(server, null, checkRevocation: false);

        var finding = Assert.Single(result.ConnectionFindings, f => f.Code == FindingCode.OcspStapleInvalid);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("out of date", finding.Detail);
        Assert.DoesNotContain(result.AllFindings, f => f.Code == FindingCode.RevocationUnknown);
    }
}
