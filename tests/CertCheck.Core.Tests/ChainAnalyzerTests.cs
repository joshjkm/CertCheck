using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="ChainAnalyzer"/>: chain order, keys, trust, cross-signed paths and path length limits.
/// </summary>
public class ChainAnalyzerTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>
    /// Analyzes <paramref name="certificates"/> in the given order, with the private key of <paramref name="key"/> when
    /// given, against <paramref name="trustStore"/> (default: a store trusting the standard PKI's root).
    /// </summary>
    private static ChainAnalysis Analyze(IEnumerable<TestCert> certificates, TestCert? key = null, ChainAnalysisOptions? options = null,
        ITrustStore? trustStore = null)
    {
        var ossl = certificates.Select(c => c.ToOssl()).ToList();
        using var privateKey = key?.ToOsslKey();
        try
        {
            return new ChainAnalyzer(trustStore ?? Pki.TrustStore()).Analyze(ossl, privateKey, options);
        }
        finally
        {
            ossl.ForEach(c => c.Dispose());
        }
    }

    /// <summary>Asserts that the analysis has a finding with the given code and severity.</summary>
    private static void AssertHas(ChainAnalysis analysis, FindingCode code, Severity severity) =>
        Assert.Contains(analysis.Findings, f => f.Code == code && f.Severity == severity);

    /// <summary>Asserts that the analysis has no finding with the given code.</summary>
    private static void AssertLacks(ChainAnalysis analysis, FindingCode code) =>
        Assert.DoesNotContain(analysis.Findings, f => f.Code == code);

    /// <summary>
    /// Verifies that a complete, ordered chain with its key is trusted, passes OpenSSL and has only OK findings.
    /// </summary>
    [Fact]
    public void CorrectChainWithMatchingKey_HasNoProblems()
    {
        var analysis = Analyze([Pki.Leaf, Pki.Intermediate], Pki.Leaf);

        Assert.Equal(Severity.Ok, analysis.OverallSeverity);
        Assert.True(analysis.IsComplete);
        Assert.True(analysis.IsTrusted);
        Assert.False(analysis.IsOutOfOrder);
        Assert.True(analysis.OpenSslVerified);
        Assert.True(analysis.KeyMatch!.Matches);
        Assert.Equal([ChainRole.EndEntity, ChainRole.Intermediate, ChainRole.Root], analysis.Chain.Select(e => e.Role));
        Assert.Equal(CertificateSource.TrustStore, analysis.Chain[2].Source);
        AssertHas(analysis, FindingCode.KeyMatches, Severity.Ok);
        AssertHas(analysis, FindingCode.ChainComplete, Severity.Ok);
        AssertHas(analysis, FindingCode.RootTrusted, Severity.Ok);
        AssertHas(analysis, FindingCode.OrderCorrect, Severity.Ok);
        AssertHas(analysis, FindingCode.OpenSslVerifyOk, Severity.Ok);
    }

    /// <summary>
    /// Creates a chain with <paramref name="intermediates"/> intermediates: the server certificate, the intermediates
    /// from the bottom up, then the root.
    /// </summary>
    private static List<TestCert> LongChain(int intermediates)
    {
        var chain = new List<TestCert> { TestPki.Root("Long Root") };
        for (var i = intermediates; i > 0; i--)
        {
            chain.Insert(0, TestPki.Intermediate(chain[0], $"Long CA {i}"));
        }

        chain.Insert(0, TestPki.Leaf(chain[0], "www.example.test"));
        return chain;
    }

    /// <summary>
    /// Verifies that a supplied root is recognized as the end of the chain when it is the last issuer that is followed.
    /// </summary>
    [Fact]
    public void LongChain_EndingAtTheLastIssuerFollowed_IsComplete()
    {
        var analysis = Analyze(LongChain(11));

        Assert.Equal(13, analysis.Chain.Count);
        Assert.True(analysis.IsComplete);
        AssertHas(analysis, FindingCode.ChainComplete, Severity.Ok);
        AssertHas(analysis, FindingCode.RootNotTrusted, Severity.Warning);
        AssertLacks(analysis, FindingCode.ChainTooLong);
    }

    /// <summary>
    /// Verifies that a chain with more issuers than are followed is reported as too long, and that the certificates above
    /// the limit aren't called unrelated.
    /// </summary>
    [Theory]
    [InlineData(ChainSourceKind.ServerSent)]
    [InlineData(ChainSourceKind.UserSupplied)]
    public void ChainBeyondTheDepthLimit_IsReportedAsTooLong(ChainSourceKind source)
    {
        var analysis = Analyze(LongChain(14), options: new ChainAnalysisOptions { SourceKind = source });

        Assert.False(analysis.IsComplete);
        Assert.False(analysis.IsTrusted);
        Assert.Null(analysis.Missing);
        AssertHas(analysis, FindingCode.ChainTooLong, Severity.Error);
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
        AssertLacks(analysis, FindingCode.ChainComplete);
    }

    /// <summary>
    /// Verifies that shuffled input is put in chain order and reported as out of order, and the supplied root is noted.
    /// </summary>
    [Fact]
    public void ShuffledInput_IsReorderedAndReported()
    {
        var analysis = Analyze([Pki.Root, Pki.Leaf, Pki.Intermediate], Pki.Leaf);

        Assert.True(analysis.IsOutOfOrder);
        AssertHas(analysis, FindingCode.OrderIncorrect, Severity.Warning);
        AssertHas(analysis, FindingCode.RootIncluded, Severity.Info);
        Assert.Equal(
            [Pki.Leaf.Sha256, Pki.Intermediate.Sha256, Pki.Root.Sha256],
            analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
        Assert.Equal([1, 2, 0], analysis.Chain.Select(e => e.ProvidedIndex!.Value));
        Assert.Equal(CertificateSource.Provided, analysis.Chain[2].Source);
        Assert.True(analysis.Chain[2].IsTrustedRoot);
        Assert.Equal(2, analysis.IssuerCertificates(includeRoot: true).Count);
        Assert.Single(analysis.IssuerCertificates(includeRoot: false));
    }

    /// <summary>Verifies that the leaf is identified by its private key even when it is pasted last.</summary>
    [Fact]
    public void LeafIsFoundByKeyEvenWhenPastedLast()
    {
        var analysis = Analyze([Pki.Intermediate, Pki.Leaf], Pki.Leaf);

        Assert.Equal(Pki.Leaf.Sha256, analysis.EndEntity!.Sha256Fingerprint);
        AssertHas(analysis, FindingCode.OrderIncorrect, Severity.Warning);
    }

    /// <summary>
    /// Verifies that the private key picks the end-entity certificate when several leaves are supplied.
    /// </summary>
    [Fact]
    public void KeyPicksTheLeafAmongSeveral()
    {
        // Without the key the first leaf would be taken; the key says which one it belongs to (e.g. old and renewed).
        var analysis = Analyze([Pki.Leaf, Pki.OtherLeaf, Pki.Intermediate], Pki.OtherLeaf);

        Assert.Equal(Pki.OtherLeaf.Sha256, analysis.EndEntity!.Sha256Fingerprint);
        Assert.True(analysis.KeyMatch!.Matches);
    }

    /// <summary>
    /// Verifies that a private key matching the intermediate is an error and does not make the intermediate the leaf.
    /// </summary>
    [Fact]
    public void KeyOfTheIntermediate_IsAnErrorAndDoesNotMakeItTheLeaf()
    {
        var analysis = Analyze([Pki.Leaf, Pki.Intermediate], Pki.Intermediate);

        Assert.Equal(Pki.Leaf.Sha256, analysis.EndEntity!.Sha256Fingerprint);
        Assert.False(analysis.KeyMatch!.Matches);
        Assert.Equal(Pki.Intermediate.Sha256, analysis.KeyMatch.MatchedCertificateFingerprint);
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.KeyMatchesOtherCertificate);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.Equal(Pki.Intermediate.Sha256, finding.CertificateFingerprint);
        AssertLacks(analysis, FindingCode.KeyMatches);
        AssertLacks(analysis, FindingCode.LeafIsCa);
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
        Assert.Equal(Severity.Error, analysis.OverallSeverity);
    }

    /// <summary>
    /// Verifies that a private key matching the CA at the bottom of the chain makes that CA the end entity.
    /// </summary>
    [Fact]
    public void KeyOfASubCaAtTheBottomOfTheChain_MakesItTheEndEntity()
    {
        var analysis = Analyze([Pki.Intermediate, Pki.Root], Pki.Intermediate);

        Assert.Equal(Pki.Intermediate.Sha256, analysis.EndEntity!.Sha256Fingerprint);
        Assert.True(analysis.KeyMatch!.Matches);
        AssertHas(analysis, FindingCode.KeyMatches, Severity.Ok);
        AssertLacks(analysis, FindingCode.KeyMatchesOtherCertificate);
    }

    /// <summary>
    /// Verifies that the leaf is found without a private key, and the missing key is noted as information.
    /// </summary>
    [Fact]
    public void LeafIsFoundWithoutKey()
    {
        var analysis = Analyze([Pki.Intermediate, Pki.Leaf]);

        Assert.Equal(Pki.Leaf.Sha256, analysis.EndEntity!.Sha256Fingerprint);
        AssertHas(analysis, FindingCode.KeyMissing, Severity.Info);
        Assert.Null(analysis.KeyMatch);
    }

    /// <summary>
    /// Verifies that a missing intermediate is reported as an error with the issuer's name and AIA URL.
    /// </summary>
    [Fact]
    public void MissingIntermediate_IsReportedWithAiaUrl()
    {
        var analysis = Analyze([Pki.Leaf], Pki.Leaf);

        Assert.False(analysis.IsComplete);
        Assert.NotNull(analysis.Missing);
        Assert.Equal("CertCheck Test Issuing CA", analysis.Missing!.IssuerCommonName);
        Assert.Equal(["http://aia.test.invalid/issuing.crt"], analysis.Missing.CaIssuerUrls);
        Assert.Equal(Pki.Leaf.Sha256, analysis.Missing.NeededByFingerprint);
        AssertHas(analysis, FindingCode.MissingIntermediate, Severity.Error);
        AssertHas(analysis, FindingCode.OpenSslVerifyFailed, Severity.Error);
        Assert.Equal(Severity.Error, analysis.OverallSeverity);
    }

    /// <summary>
    /// Verifies that an intermediate with the right name but another key is reported as the wrong issuer certificate.
    /// </summary>
    [Fact]
    public void WrongIntermediateVersion_IsDetected()
    {
        var impostor = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA");

        var analysis = Analyze([Pki.Leaf, impostor], Pki.Leaf);

        AssertHas(analysis, FindingCode.WrongIssuerCertificate, Severity.Error);
        AssertHas(analysis, FindingCode.MissingIntermediate, Severity.Error);
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
        Assert.Single(analysis.Chain);
    }

    /// <summary>Verifies that a private key belonging to another certificate is an error.</summary>
    [Fact]
    public void KeyMismatch_IsAnError()
    {
        var analysis = Analyze([Pki.Leaf, Pki.Intermediate], Pki.OtherLeaf);

        Assert.False(analysis.KeyMatch!.Matches);
        AssertHas(analysis, FindingCode.KeyMismatch, Severity.Error);
        Assert.Equal(Pki.Leaf.Sha256, analysis.EndEntity!.Sha256Fingerprint);
    }

    /// <summary>Verifies that the details of an RSA key mismatch quote the modulus MD5 hashes.</summary>
    [Fact]
    public void KeyMismatchDetailsQuoteModulusHashes()
    {
        var otherRsa = TestPki.Leaf(Pki.Intermediate, "rsa-other.example.test");

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate], otherRsa);

        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.KeyMismatch);
        Assert.Contains("modulus MD5", finding.Detail);
    }

    /// <summary>Verifies that an expired certificate is an error and one that expires soon is a warning.</summary>
    [Fact]
    public void ExpiredAndExpiringCertificates_AreFlagged()
    {
        var now = DateTimeOffset.UtcNow;
        var expired = TestPki.Leaf(Pki.Intermediate, "old.example.test", notBefore: now.AddDays(-400), notAfter: now.AddDays(-3));
        var expiring = TestPki.Leaf(Pki.Intermediate, "soon.example.test", rsa: false, notBefore: now.AddDays(-80), notAfter: now.AddDays(10));

        var expiredAnalysis = Analyze([expired, Pki.Intermediate], expired);
        var expiringAnalysis = Analyze([expiring, Pki.Intermediate], expiring);

        AssertHas(expiredAnalysis, FindingCode.Expired, Severity.Error);
        AssertHas(expiredAnalysis, FindingCode.OpenSslVerifyFailed, Severity.Error);
        AssertHas(expiringAnalysis, FindingCode.ExpiringSoon, Severity.Warning);
        Assert.Equal(Severity.Warning, expiringAnalysis.OverallSeverity);
    }

    /// <summary>Verifies that a certificate that is not yet valid is an error.</summary>
    [Fact]
    public void NotYetValidCertificate_IsFlagged()
    {
        var future = TestPki.Leaf(Pki.Intermediate, "future.example.test", rsa: false,
            notBefore: DateTimeOffset.UtcNow.AddDays(5), notAfter: DateTimeOffset.UtcNow.AddDays(100));

        var analysis = Analyze([future, Pki.Intermediate]);

        AssertHas(analysis, FindingCode.NotYetValid, Severity.Error);
    }

    /// <summary>
    /// Verifies that duplicate and unrelated certificates are reported as warnings without breaking the chain.
    /// </summary>
    [Fact]
    public void UnrelatedAndDuplicateCertificates_AreReported()
    {
        var otherRoot = TestPki.Root("Unrelated Root");

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, Pki.Intermediate, otherRoot], Pki.Leaf);

        AssertHas(analysis, FindingCode.DuplicateCertificate, Severity.Warning);
        AssertHas(analysis, FindingCode.UnrelatedCertificate, Severity.Warning);
        Assert.Single(analysis.UnusedCertificates);
        Assert.Equal(3, analysis.SuppliedCertificates.Count);
        Assert.True(analysis.IsComplete);
    }

    /// <summary>
    /// Verifies that a user-supplied chain to an untrusted root is complete but not trusted, with warnings only.
    /// </summary>
    [Fact]
    public void PrivateRoot_CompleteButNotTrusted()
    {
        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, Pki.Root], Pki.Leaf, trustStore: InMemoryTrustStore.Empty);

        Assert.True(analysis.IsComplete);
        Assert.False(analysis.IsTrusted);
        AssertHas(analysis, FindingCode.RootNotTrusted, Severity.Warning);
        var verify = Assert.Single(analysis.Findings, f => f.Code == FindingCode.OpenSslVerifyFailed);
        Assert.Equal(Severity.Warning, verify.Severity);
        Assert.Contains("supplied root", verify.Title);
        Assert.Equal(Severity.Warning, analysis.OverallSeverity);
    }

    /// <summary>Verifies that an untrusted root or a self-signed certificate sent by a server is an error.</summary>
    [Fact]
    public void UntrustedRootOnALiveServer_IsAnError()
    {
        var options = new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent };
        var selfSigned = TestPki.SelfSignedLeaf("selfsigned.example.test");

        var privateCa = Analyze([Pki.Leaf, Pki.Intermediate, Pki.Root], options: options, trustStore: InMemoryTrustStore.Empty);
        var selfSignedServer = Analyze([selfSigned], options: options, trustStore: InMemoryTrustStore.Empty);

        AssertHas(privateCa, FindingCode.RootNotTrusted, Severity.Error);
        AssertHas(privateCa, FindingCode.OpenSslVerifyFailed, Severity.Error);
        AssertHas(selfSignedServer, FindingCode.SelfSignedLeaf, Severity.Error);
    }

    /// <summary>
    /// Verifies that each requested host name is checked, and a mismatch lists the names the certificate covers.
    /// </summary>
    [Fact]
    public void HostNames_AreChecked()
    {
        var analysis = Analyze([Pki.Leaf, Pki.Intermediate], Pki.Leaf,
            new ChainAnalysisOptions { HostNames = ["www.example.test", "wrong.example.org"] });

        AssertHas(analysis, FindingCode.HostnameMatch, Severity.Ok);
        var mismatch = Assert.Single(analysis.Findings, f => f.Code == FindingCode.HostnameMismatch);
        Assert.Contains("www.example.test", mismatch.Detail);
    }

    /// <summary>
    /// Verifies that a server chain that is out of order and includes its root is reported, without asking for a key.
    /// </summary>
    [Fact]
    public void ServerSentChain_OutOfOrderAndRootIncluded()
    {
        var analysis = Analyze([Pki.Leaf, Pki.Root, Pki.Intermediate], options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent });

        var order = Assert.Single(analysis.Findings, f => f.Code == FindingCode.OrderIncorrect);
        Assert.Contains("Server", order.Title);
        AssertHas(analysis, FindingCode.RootIncluded, Severity.Info);
        AssertLacks(analysis, FindingCode.KeyMissing);
    }

    /// <summary>Verifies that the first certificate a server sends is taken as the leaf, whatever it is.</summary>
    [Fact]
    public void ServerSentChain_FirstCertificateIsAlwaysTheLeaf()
    {
        var analysis = Analyze([Pki.Intermediate, Pki.Leaf], options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent });

        Assert.Equal(Pki.Intermediate.Sha256, analysis.EndEntity!.Sha256Fingerprint);
        AssertHas(analysis, FindingCode.UnrelatedCertificate, Severity.Warning);
    }

    /// <summary>
    /// Verifies that a supplied self-signed certificate is complete, matches its key and is explained in a warning.
    /// </summary>
    [Fact]
    public void SelfSignedCertificate_IsExplained()
    {
        var selfSigned = TestPki.SelfSignedLeaf("selfsigned.example.test");

        var analysis = Analyze([selfSigned], selfSigned, trustStore: InMemoryTrustStore.Empty);

        AssertHas(analysis, FindingCode.SelfSignedLeaf, Severity.Warning);
        AssertHas(analysis, FindingCode.KeyMatches, Severity.Ok);
        Assert.True(analysis.IsComplete);
    }

    /// <summary>Verifies that a leaf without SANs or the server authentication EKU gets a warning for each.</summary>
    [Fact]
    public void LeafWithoutSanOrServerAuth_IsWarned()
    {
        var leaf = TestPki.Leaf(Pki.Intermediate, "nosan.example.test", rsa: false, serverAuth: false, includeSan: false);

        var analysis = Analyze([leaf, Pki.Intermediate]);

        AssertHas(analysis, FindingCode.NoSubjectAltNames, Severity.Warning);
        AssertHas(analysis, FindingCode.NotForServerAuth, Severity.Warning);
    }

    /// <summary>
    /// Verifies that an intermediate whose EKU doesn't allow server certificates is an error for a server certificate,
    /// supplied or sent, but not for a client certificate.
    /// </summary>
    [Theory]
    [InlineData(ChainSourceKind.UserSupplied, true)]
    [InlineData(ChainSourceKind.ServerSent, true)]
    [InlineData(ChainSourceKind.UserSupplied, false)]
    public void IntermediateForClientCertificatesOnly_IsAnErrorForAServerCertificate(ChainSourceKind source, bool serverAuth)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=CertCheck Client-Only CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        var generator = X509SignatureGenerator.CreateForECDsa((ECDsa)Pki.Root.Key);
        var clientOnly = new TestCert(request.Create(Pki.Root.Certificate.SubjectName, generator, TestPki.LongAgo, TestPki.FarFuture, [1, 2, 3]), key);
        var leaf = TestPki.Leaf(clientOnly, "client-only.example.test", rsa: false, serverAuth: serverAuth);

        var analysis = Analyze([leaf, clientOnly], options: new ChainAnalysisOptions { SourceKind = source });

        Assert.Equal(serverAuth, analysis.Chain[1].Findings.Any(f => f is { Code: FindingCode.IssuerCannotSign, Severity: Severity.Error }));
    }

    /// <summary>
    /// Verifies that an RSA-PSS signature over a SHA-1 digest is reported as weak, though its algorithm name doesn't
    /// mention SHA-1, and one over SHA-256 isn't.
    /// </summary>
    [Theory]
    [InlineData("SHA1", true)]
    [InlineData("SHA256", false)]
    public void RsaPssSignature_IsWeakWithSha1(string digest, bool weak)
    {
        var root = TestPki.Root("CertCheck PSS Root CA", rsa: true);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var generator = weak ? new PssSha1Generator((RSA)root.Key) : X509SignatureGenerator.CreateForRSA((RSA)root.Key, RSASignaturePadding.Pss);
        var now = DateTimeOffset.UtcNow;
        var leaf = new TestCert(new CertificateRequest("CN=pss.example.test", key, HashAlgorithmName.SHA256)
            .Create(root.Certificate.SubjectName, generator, now.AddDays(-1), now.AddDays(90), [1, 2, 3]), key);
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf], trustStore: store);

        Assert.Equal("rsassaPss", analysis.EndEntity!.SignatureAlgorithm);
        Assert.Equal(digest, analysis.EndEntity.SignatureDigest);
        Assert.Equal(weak, analysis.Findings.Any(f => f.Code == FindingCode.WeakSignature && f.Detail.Contains("rsassaPss and SHA1")));
    }

    /// <summary>
    /// Labels signatures RSA-PSS over SHA-1, which .NET's own generator refuses. They are made with SHA-256, because
    /// Fedora and RHEL don't let anything sign with SHA-1, so they don't verify.
    /// </summary>
    /// <param name="key">The signing key.</param>
    private sealed class PssSha1Generator(RSA key) : X509SignatureGenerator
    {
        /// <inheritdoc />
        /// <remarks>id-RSASSA-PSS with empty parameters: the defaults are SHA-1 and a 20-byte salt.</remarks>
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) =>
            [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A, 0x30, 0x00];

        /// <inheritdoc />
        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

        /// <inheritdoc />
        protected override PublicKey BuildPublicKey() => CreateForRSA(key, RSASignaturePadding.Pss).PublicKey;
    }

    /// <summary>Verifies that an issuer that is not a CA is an error.</summary>
    [Fact]
    public void IntermediateThatIsNotACa_IsAnError()
    {
        var notCa = TestPki.Intermediate(Pki.Root, "Not A CA", isCa: false);
        var leaf = TestPki.Leaf(notCa, "child.example.test", rsa: false);

        var analysis = Analyze([leaf, notCa]);

        AssertHas(analysis, FindingCode.IssuerNotCa, Severity.Error);
    }

    /// <summary>
    /// Verifies that the chain ends at the trusted root and a supplied cross-signed copy of it is only informational.
    /// </summary>
    [Fact]
    public void CrossSignedRoot_TrustedFirstAndExtraIsInformational()
    {
        // The trusted root is also supplied as a copy cross-signed by an older root (same name and key).
        var oldRoot = TestPki.Root("Old Root");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var crossSubject = crossSigned.Certificate.Subject;
        Assert.Equal(Pki.Root.Certificate.Subject, crossSubject);

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, crossSigned], Pki.Leaf);

        Assert.True(analysis.IsTrusted);
        Assert.Equal(Pki.Root.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        AssertHas(analysis, FindingCode.CrossSignedExtra, Severity.Info);
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
    }

    // ---- Cross-signed roots ----
    // E.g. GoDaddy TLS Root CA - R1 cross-signed by Go Daddy Root Certificate Authority - G2.

    /// <summary>An older root that cross-signs the standard PKI's root.</summary>
    private static readonly TestCert OldRoot = TestPki.Root("CertCheck Old Root CA");
    /// <summary>The standard PKI's root (same name and key) cross-signed by <see cref="OldRoot"/>.</summary>
    private static readonly TestCert CrossSignedRoot = TestPki.Intermediate(OldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);

    /// <summary>
    /// Returns a trust store like Windows with a new root, trusting both it and the older root that cross-signed it.
    /// </summary>
    private static InMemoryTrustStore BothRoots() => new([Pki.Root.ToOssl(), OldRoot.ToOssl()], "Test trust store");

    /// <summary>
    /// Verifies that a cross-signed copy sent with its own root is an alternate path, not unrelated certificates.
    /// </summary>
    [Fact]
    public void CrossSignedRootWithItsRoot_IsAnAlternatePathNotUnrelated()
    {
        using var store = BothRoots();
        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, CrossSignedRoot, OldRoot],
            options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, trustStore: store);

        Assert.True(analysis.IsTrusted);
        Assert.Equal(Pki.Root.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint); // Trusted-first.
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
        Assert.True(analysis.OverallSeverity <= Severity.Info, string.Join("; ", analysis.Findings.Where(f => f.Severity > Severity.Info).Select(f => f.Title)));

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.Equal(analysis.Chain.Count - 1, path.ChainIndex);
        Assert.Equal([CrossSignedRoot.Sha256, OldRoot.Sha256], path.Certificates.Select(c => c.Sha256Fingerprint));
        Assert.Equal([2, 3], path.ProvidedIndices);
        Assert.Equal(OldRoot.Sha256, path.Root?.Sha256Fingerprint);
        Assert.Equal(CertificateSource.Provided, path.RootSource);
        Assert.True(path.RootTrusted);
        Assert.True(path.IsCurrent);
        Assert.True(path.IsIncluded);

        var crossSigned = Assert.Single(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra);
        Assert.Equal(Severity.Info, crossSigned.Severity);
        Assert.StartsWith("Cross-signed root", crossSigned.Title);
        Assert.Contains("CertCheck Old Root CA", crossSigned.Detail);
        var oldRoot = Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootIncluded);
        Assert.Equal(OldRoot.Sha256, oldRoot.CertificateFingerprint);
        Assert.Contains("cross-signed", oldRoot.Title);
        AssertHas(analysis, FindingCode.OrderCorrect, Severity.Ok);
    }

    /// <summary>
    /// Verifies that the cross-signed copy is exported after the intermediates, then its root if roots are included.
    /// </summary>
    [Fact]
    public void CrossSignedRoot_IsExportedAfterTheIntermediates()
    {
        using var store = BothRoots();
        var analysis = Analyze([OldRoot, CrossSignedRoot, Pki.Intermediate, Pki.Leaf], Pki.Leaf, trustStore: store);

        Assert.Equal([Pki.Intermediate.Sha256, CrossSignedRoot.Sha256],
            analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
        Assert.Equal([Pki.Intermediate.Sha256, CrossSignedRoot.Sha256, OldRoot.Sha256],
            analysis.IssuerCertificates(includeRoot: true).Select(c => c.Sha256Fingerprint));
        Assert.Contains("included in exports", Assert.Single(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra).Detail);
    }

    /// <summary>
    /// Verifies that a cross-signed copy supplied without its root ends at the trusted cross-signing root in the store.
    /// </summary>
    [Fact]
    public void CrossSignedRootWithoutItsRoot_EndsAtTheTrustedCrossSigningRoot()
    {
        using var store = BothRoots();
        var supplied = new[] { Pki.Leaf.ToOssl(), Pki.Intermediate.ToOssl(), CrossSignedRoot.ToOssl() };
        try
        {
            var analysis = new ChainAnalyzer(store).Analyze(supplied, null, cancellationToken: TestContext.Current.CancellationToken);

            var path = Assert.Single(analysis.CrossSignedPaths);
            Assert.Equal([CrossSignedRoot.Sha256], path.Certificates.Select(c => c.Sha256Fingerprint));
            Assert.Equal(CertificateSource.TrustStore, path.RootSource);
            Assert.Equal(OldRoot.Sha256, path.Root?.Sha256Fingerprint);
            Assert.Equal([Pki.Intermediate.Sha256, CrossSignedRoot.Sha256, OldRoot.Sha256],
                analysis.ResolveIssuerCertificates(supplied, includeRoot: true).Select(c => c.Sha256Fingerprint));
        }
        finally
        {
            Array.ForEach(supplied, c => c.Dispose());
        }
    }

    /// <summary>Verifies that a cross-signed root sent before the intermediate is reported as out of order.</summary>
    [Fact]
    public void CrossSignedRootSentBeforeTheIntermediate_IsOutOfOrder()
    {
        using var store = BothRoots();
        var analysis = Analyze([Pki.Leaf, CrossSignedRoot, Pki.Intermediate],
            options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, trustStore: store);

        Assert.True(analysis.IsOutOfOrder);
        var order = Assert.Single(analysis.Findings, f => f.Code == FindingCode.OrderIncorrect);
        Assert.EndsWith("CertCheck Test Issuing CA → CertCheck Test Root CA. Browsers usually cope, but stricter clients (Java, older Android, some API clients) can fail. Fix the order in the server's chain file.", order.Detail);
    }

    /// <summary>Verifies that an expired cross-signed copy is a warning and is left out of exports.</summary>
    [Fact]
    public void ExpiredCrossSignedRoot_IsAWarningAndNotExported()
    {
        var expired = TestPki.Intermediate(OldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key,
            notBefore: TestPki.LongAgo, notAfter: DateTimeOffset.UtcNow.AddDays(-10));
        using var store = BothRoots();
        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, expired], Pki.Leaf, trustStore: store);

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.False(path.IsCurrent);
        Assert.False(path.IsIncluded);
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.StartsWith("Expired cross-signed path", finding.Title);
        Assert.Equal([Pki.Intermediate.Sha256], analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that a re-issued intermediate from the same issuer is noted but is not a cross-signed path.
    /// </summary>
    [Fact]
    public void ReissuedCopyFromTheSameIssuer_IsNotACrossSignedPath()
    {
        var reissued = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, reissued], Pki.Leaf);

        Assert.Empty(analysis.CrossSignedPaths);
        AssertHas(analysis, FindingCode.CrossSignedExtra, Severity.Info);
    }

    /// <summary>
    /// Verifies that a copy cross-signed by an unknown root is not exported; a server sending it gets a warning.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CrossSignedRootFromAnUnknownRoot_IsNotExported(bool serverSent)
    {
        // Old clients (e.g. OpenSSL 1.0.1) chain through a copy they are sent, and fail when its root is unknown.
        var unknownRoot = TestPki.Root("CertCheck Unknown Root CA");
        var copy = TestPki.Intermediate(unknownRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, copy], serverSent ? null : Pki.Leaf,
            new ChainAnalysisOptions { SourceKind = serverSent ? ChainSourceKind.ServerSent : ChainSourceKind.UserSupplied });

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.True(path.IsCurrent);
        Assert.Null(path.Root);
        Assert.False(path.IsIncluded);
        Assert.Equal([Pki.Intermediate.Sha256], analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));

        // Without an included copy, "include the root" adds the chain's own root.
        Assert.Equal(Pki.Root.Sha256, analysis.ExportRoot?.Sha256Fingerprint);
        Assert.Equal([Pki.Intermediate.Sha256, Pki.Root.Sha256], analysis.IssuerCertificates(includeRoot: true).Select(c => c.Sha256Fingerprint));

        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra);
        Assert.Contains("OpenSSL 1.0.1", finding.Detail);
        if (serverSent)
        {
            Assert.Equal(Severity.Warning, finding.Severity);
            Assert.Contains("Remove it from the server's chain file", finding.Detail);
        }
        else
        {
            Assert.Equal(Severity.Info, finding.Severity);
            Assert.Contains("not included in exports", finding.Detail);
        }
    }

    /// <summary>
    /// Verifies that a cross-signed copy this computer explicitly distrusts, or whose root it does, isn't exported.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DistrustedCrossSignedPath_IsNotIncluded(bool distrustRoot)
    {
        using var publicRoots = TestBundles.List(OldRoot);
        using var store = new SystemTrustStore([Pki.Root.ToOssl()], [distrustRoot ? OldRoot.Sha256 : CrossSignedRoot.Sha256], "Test system store", null);
        store.UsePublicRoots(publicRoots);

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, CrossSignedRoot, OldRoot], trustStore: store);

        Assert.True(analysis.IsTrusted);
        Assert.False(Assert.Single(analysis.CrossSignedPaths).IsIncluded);
        Assert.Null(analysis.IncludedCrossSignedPath);
    }

    /// <summary>
    /// Verifies that a cross-signed copy sent just before or just after the supplied root counts as in order.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CrossSignedRootSentBeforeOrAfterTheSuppliedRoot_IsInOrder(bool copyFirst)
    {
        using var store = BothRoots();
        TestCert[] input = copyFirst ? [Pki.Leaf, Pki.Intermediate, CrossSignedRoot, Pki.Root] : [Pki.Leaf, Pki.Intermediate, Pki.Root, CrossSignedRoot];

        var analysis = Analyze(input, options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, trustStore: store);

        Assert.True(Assert.Single(analysis.CrossSignedPaths).IsIncluded);
        Assert.False(analysis.IsOutOfOrder);
        AssertHas(analysis, FindingCode.OrderCorrect, Severity.Ok);
        AssertLacks(analysis, FindingCode.OrderIncorrect);
    }

    /// <summary>
    /// Verifies that if only the old root is trusted, the chain goes through the cross-signed copy whatever the order.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void UntrustedNewRootAndItsCrossSignedCopy_ChainThroughTheCopyInEitherOrder(bool copyFirst)
    {
        // This computer trusts only the old root: the chain goes through the copy, whatever the order.
        var copy = TestPki.Intermediate(OldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = new InMemoryTrustStore([OldRoot.ToOssl()], "Test trust store");
        TestCert[] input = copyFirst ? [Pki.Leaf, Pki.Intermediate, copy, Pki.Root] : [Pki.Leaf, Pki.Intermediate, Pki.Root, copy];

        var analysis = Analyze(input, options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, trustStore: store);

        Assert.True(analysis.IsTrusted);
        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, copy.Sha256, OldRoot.Sha256],
            analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
        AssertLacks(analysis, FindingCode.RootNotTrusted);

        // Clients that don't try other paths (OpenSSL: curl, Python…) take the first issuer they are sent.
        var newRoot = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == Pki.Root.Sha256);
        Assert.Equal(FindingCode.CrossSignedExtra, newRoot.Code);
        if (copyFirst)
        {
            Assert.Equal(Severity.Info, newRoot.Severity);
            AssertHas(analysis, FindingCode.OpenSslVerifyOk, Severity.Ok);
        }
        else
        {
            Assert.Equal(Severity.Warning, newRoot.Severity);
            Assert.Contains("before the cross-signed", newRoot.Detail);
            Assert.False(analysis.OpenSslVerified);
        }
    }

    /// <summary>
    /// Verifies that the self-signed root whose cross-signed copy the chain goes through is described as such, not as help
    /// for old clients.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void UntrustedNewRootAfterItsCopy_IsDescribedAsTheDirectPath(bool serverSent)
    {
        using var store = new InMemoryTrustStore([OldRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, CrossSignedRoot, Pki.Root], trustStore: store,
            options: new ChainAnalysisOptions { SourceKind = serverSent ? ChainSourceKind.ServerSent : ChainSourceKind.UserSupplied });

        var finding = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == Pki.Root.Sha256);
        Assert.Equal(FindingCode.CrossSignedExtra, finding.Code);
        Assert.Equal(Severity.Info, finding.Severity);
        Assert.StartsWith("Self-signed root", finding.Title);
        Assert.Contains("'CertCheck Old Root CA'", finding.Detail);
        Assert.DoesNotContain("very old clients", finding.Detail);
    }

    /// <summary>
    /// Verifies that a CA certificate with the name of one in the chain but another key is reported as unusable, whatever
    /// the order.
    /// </summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void SameNameDifferentKey_IsReportedAsUnusable(bool serverSent, bool first)
    {
        var rekeyed = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA");
        TestCert[] input = first ? [Pki.Leaf, rekeyed, Pki.Intermediate] : [Pki.Leaf, Pki.Intermediate, rekeyed];

        var analysis = Analyze(input, options: new ChainAnalysisOptions { SourceKind = serverSent ? ChainSourceKind.ServerSent : ChainSourceKind.UserSupplied });

        Assert.True(analysis.IsTrusted);
        var finding = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == rekeyed.Sha256);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.StartsWith("Same name but a different key", finding.Title);
        Assert.Contains(serverSent ? "Remove it from the server's chain file" : "not included in exports", finding.Detail);
        AssertLacks(analysis, FindingCode.CrossSignedExtra);
    }

    /// <summary>
    /// Verifies that a self-signed root with the name of the chain's cross-signed CA but another key isn't mistaken for
    /// its direct root.
    /// </summary>
    [Fact]
    public void SelfSignedRootWithTheNameOfTheCopyButAnotherKey_IsReportedAsUnusable()
    {
        var other = TestPki.Root("CertCheck Test Root CA");
        using var store = new InMemoryTrustStore([OldRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, other, CrossSignedRoot], options: ServerSent, trustStore: store);

        Assert.StartsWith("Same name but a different key", Assert.Single(analysis.Findings, f => f.CertificateFingerprint == other.Sha256).Title);
    }

    /// <summary>
    /// Verifies that a copy issued by another CA with the same name as the chain's issuer is a cross-signed path.
    /// </summary>
    [Fact]
    public void CopyFromAnotherIssuerWithTheSameName_IsACrossSignedPath()
    {
        var parent = TestPki.Root("CertCheck Shared Name CA");
        var otherParent = TestPki.Intermediate(OldRoot, "CertCheck Shared Name CA");
        var issuing = TestPki.Intermediate(parent, "CertCheck Shared Issuing CA");
        var copy = TestPki.Intermediate(otherParent, "CertCheck Shared Issuing CA", reuseKey: issuing.Key);
        var leaf = TestPki.Leaf(issuing, "shared.example.test");
        using var store = new InMemoryTrustStore([parent.ToOssl(), OldRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, copy, otherParent, OldRoot], options: ServerSent, trustStore: store);

        Assert.Equal([leaf.Sha256, issuing.Sha256, parent.Sha256], ChainOf(analysis));
        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.Equal([copy.Sha256, otherParent.Sha256, OldRoot.Sha256], path.Certificates.Select(c => c.Sha256Fingerprint));
        Assert.Contains("another CA with the same name", Assert.Single(analysis.Findings, f => f.CertificateFingerprint == copy.Sha256).Detail);
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
    }

    // ---- Path length limits (Basic Constraints pathlen) ----

    /// <summary>
    /// Builds leaf → issuing CA → policy CA → root with the given path length limits and analyzes the chain, trusting
    /// only the root.
    /// </summary>
    private static (ChainAnalysis Analysis, TestCert Leaf, TestCert Issuing, TestCert Policy, TestCert Root) AnalyzeThreeLevels(
        int? policyLimit, int? rootLimit)
    {
        var root = TestPki.Root("CertCheck PathLen Root CA", pathLength: rootLimit);
        var policy = TestPki.Intermediate(root, "CertCheck PathLen Policy CA", pathLength: policyLimit);
        var issuing = TestPki.Intermediate(policy, "CertCheck PathLen Issuing CA");
        var leaf = TestPki.Leaf(issuing, "pathlen.example.test");
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");
        return (Analyze([leaf, issuing, policy], leaf, trustStore: store), leaf, issuing, policy, root);
    }

    /// <summary>Verifies that intermediates within every path length limit raise no finding.</summary>
    [Fact]
    public void IntermediatesWithinThePathLengthLimits_AreFine()
    {
        var (analysis, _, _, _, _) = AnalyzeThreeLevels(policyLimit: 1, rootLimit: 2);

        AssertLacks(analysis, FindingCode.PathLengthExceeded);
        AssertHas(analysis, FindingCode.OpenSslVerifyOk, Severity.Ok);
    }

    /// <summary>
    /// Verifies that an intermediate below a CA with <c>pathlen:0</c> is an error naming the CA and the intermediate.
    /// </summary>
    [Fact]
    public void IntermediateBelowACaThatAllowsNone_IsAnError()
    {
        var (analysis, _, issuing, policy, _) = AnalyzeThreeLevels(policyLimit: 0, rootLimit: null);

        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.Equal(policy.Sha256, finding.CertificateFingerprint);
        Assert.Equal("Path length limit exceeded: CertCheck PathLen Policy CA", finding.Title);
        Assert.StartsWith("'CertCheck PathLen Policy CA' allows no intermediate CA certificates below it (Basic Constraints pathlen:0), " +
                          "but this chain has 1 between it and 'pathlen.example.test': 'CertCheck PathLen Issuing CA'.", finding.Detail);
        Assert.Contains(finding, analysis.Chain[2].Findings);
        Assert.Contains("path length", analysis.OpenSslVerifyResult);
        Assert.Equal(issuing.Sha256, analysis.Chain[1].Certificate.Sha256Fingerprint);
    }

    /// <summary>Verifies that the root's own path length limit is enforced.</summary>
    [Fact]
    public void RootPathLength_IsEnforcedToo()
    {
        var (analysis, _, _, _, root) = AnalyzeThreeLevels(policyLimit: null, rootLimit: 1);

        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded);
        Assert.Equal(root.Sha256, finding.CertificateFingerprint);
        Assert.Contains("allows at most 1 intermediate CA certificate below it (Basic Constraints pathlen:1), but this chain has 2", finding.Detail);
        Assert.False(analysis.OpenSslVerified);
    }

    /// <summary>
    /// Verifies that a self-issued key rollover certificate does not count toward the limit, with a warning that
    /// Firefox and Go count it.
    /// </summary>
    [Fact]
    public void SelfIssuedIntermediate_DoesNotCountTowardsTheLimitButFirefoxAndGoCountIt()
    {
        // A key rollover certificate: same name as the root, new key, signed by the old key.
        var root = TestPki.Root("CertCheck Rollover Root CA", pathLength: 1);
        var rollover = TestPki.Intermediate(root, "CertCheck Rollover Root CA");
        var issuing = TestPki.Intermediate(rollover, "CertCheck Rollover Issuing CA");
        var leaf = TestPki.Leaf(issuing, "rollover.example.test");
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, rollover], leaf, trustStore: store);

        Assert.Equal([leaf.Sha256, issuing.Sha256, rollover.Sha256, root.Sha256], analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
        AssertHas(analysis, FindingCode.OpenSslVerifyOk, Severity.Ok);

        // RFC 5280 and OpenSSL accept it; Firefox (mozilla::pkix) and Go count every CA certificate and reject it.
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Equal(root.Sha256, finding.CertificateFingerprint);
        Assert.Equal("Path length limit met only by not counting a self-issued certificate: CertCheck Rollover Root CA", finding.Title);
        Assert.Contains("this chain has 2 between it and 'rollover.example.test' counting the self-issued (key rollover) certificate " +
                        "'CertCheck Rollover Root CA'", finding.Detail);
        Assert.Contains("Firefox and Go", finding.Detail);
    }

    /// <summary>
    /// Verifies that there is no self-issued warning when the chain is within the limit even counting every CA.
    /// </summary>
    [Fact]
    public void ChainWithinTheLimitCountingEveryCa_HasNoSelfIssuedWarning()
    {
        var root = TestPki.Root("CertCheck Rollover Wide Root CA", pathLength: 2);
        var rollover = TestPki.Intermediate(root, "CertCheck Rollover Wide Root CA");
        var issuing = TestPki.Intermediate(rollover, "CertCheck Rollover Wide Issuing CA");
        var leaf = TestPki.Leaf(issuing, "rollover-wide.example.test");
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, rollover], leaf, trustStore: store);

        AssertLacks(analysis, FindingCode.PathLengthExceeded);
    }

    /// <summary>
    /// Verifies that a cross-signed copy whose path length limit the chain exceeds is a warning and is not exported.
    /// </summary>
    [Fact]
    public void CrossSignedRootBeyondAPathLengthLimit_IsAWarningAndNotExported()
    {
        // The copy allows no intermediates below it, but the chain through it has one: clients using it reject it.
        var copy = TestPki.Intermediate(OldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0);
        using var store = BothRoots();

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, copy], Pki.Leaf, trustStore: store);

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.True(path.IsCurrent);
        Assert.True(path.ExceedsPathLength);
        Assert.False(path.IsUsable);
        Assert.False(path.IsIncluded);
        Assert.Equal([Pki.Intermediate.Sha256], analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Equal(copy.Sha256, finding.CertificateFingerprint);
        Assert.Contains("It allows no intermediate CA certificates below it (Basic Constraints pathlen:0), but the chain built through this copy " +
                        "has 1: 'CertCheck Test Issuing CA'.", finding.Detail);
        Assert.Contains("It is not included in exports.", finding.Detail);
    }

    /// <summary>
    /// Verifies that a trusted path beyond a path length limit is not chosen; the chain ends at the untrusted new root.
    /// </summary>
    [Fact]
    public void IssuerChoice_SkipsAPathBeyondAPathLengthLimit()
    {
        // Only the old root is trusted, and the copy leading to it allows no intermediates below it. No path is valid,
        // so the chain ends at the (untrusted) new root instead of a trusted chain that clients would reject.
        var copy = TestPki.Intermediate(OldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0);
        using var store = new InMemoryTrustStore([OldRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, copy, Pki.Root],
            options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, trustStore: store);

        Assert.False(analysis.IsTrusted);
        Assert.Equal(Pki.Root.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        Assert.True(Assert.Single(analysis.CrossSignedPaths).ExceedsPathLength);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded && f.Severity == Severity.Error);
    }

    private static readonly ChainAnalysisOptions ServerSent = new() { SourceKind = ChainSourceKind.ServerSent };

    /// <summary>Asserts that the analysis has no path length finding of error severity.</summary>
    private static void AssertNoPathLengthError(ChainAnalysis analysis) =>
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded && f.Severity == Severity.Error);

    /// <summary>Returns the SHA-256 fingerprints of the analysis's chain, leaf first.</summary>
    private static string[] ChainOf(ChainAnalysis analysis) => analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint).ToArray();

    /// <summary>
    /// Builds leaf → issuing CA → 'X CA', with 'X CA' in two versions (same name and key): one issued by a root that
    /// allows only one intermediate below it (so the chain through it breaks the limit), the other by a root without a
    /// limit. Every CA name starts with <paramref name="prefix"/>.
    /// </summary>
    private static (TestCert Leaf, TestCert Issuing, TestCert OverLimit, TestCert WithinLimit, TestCert LimitedRoot, TestCert OtherRoot)
        TwoVersionsOfAnIntermediate(string prefix)
    {
        var limitedRoot = TestPki.Root($"{prefix} Limited Root CA", pathLength: 1);
        var otherRoot = TestPki.Root($"{prefix} Other Root CA");
        var overLimit = TestPki.Intermediate(limitedRoot, $"{prefix} X CA");
        var withinLimit = TestPki.Intermediate(otherRoot, $"{prefix} X CA", reuseKey: overLimit.Key);
        var issuing = TestPki.Intermediate(overLimit, $"{prefix} Issuing CA");
        var leaf = TestPki.Leaf(issuing, "x.example.test");
        return (leaf, issuing, overLimit, withinLimit, limitedRoot, otherRoot);
    }

    /// <summary>
    /// Verifies that every version of an issuer is tried, so the chain reaches the trusted root within the limits.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IssuerChoice_TriesEveryIssuerAboveACandidate(bool unlimitedFirst)
    {
        // Two versions of the policy CA (same name, key and issuer); one allows no intermediates below it. The issuing
        // CA reaches the trusted root through the other, so it beats its copy cross-signed by an untrusted root.
        var root = TestPki.Root("CertCheck Two-Way Root CA");
        var otherRoot = TestPki.Root("CertCheck Two-Way Other Root CA");
        var limited = TestPki.Intermediate(root, "CertCheck Two-Way Policy CA", pathLength: 0);
        var unlimited = TestPki.Intermediate(root, "CertCheck Two-Way Policy CA", reuseKey: limited.Key);
        var issuing = TestPki.Intermediate(limited, "CertCheck Two-Way Issuing CA");
        var issuingCopy = TestPki.Intermediate(otherRoot, "CertCheck Two-Way Issuing CA", reuseKey: issuing.Key);
        var leaf = TestPki.Leaf(issuing, "two-way.example.test");
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");
        TestCert[] policies = unlimitedFirst ? [unlimited, limited] : [limited, unlimited];

        var analysis = Analyze([leaf, issuing, issuingCopy, .. policies, otherRoot], leaf, trustStore: store);

        Assert.True(analysis.IsTrusted);
        Assert.Equal([leaf.Sha256, issuing.Sha256, unlimited.Sha256, root.Sha256], ChainOf(analysis));
        Assert.DoesNotContain(analysis.Findings, f => f.Severity == Severity.Error);
        Assert.True(analysis.OpenSslVerified);

        // The version beyond its limit isn't "another version of a CA that can help very old clients".
        var finding = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == limited.Sha256);
        Assert.Equal(FindingCode.PathLengthExceeded, finding.Code);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Equal("Alternate CA certificate exceeds a path length limit: CertCheck Two-Way Policy CA", finding.Title);
        Assert.Contains("allows no intermediate CA certificates below it (Basic Constraints pathlen:0) and there is 1: 'CertCheck Two-Way Issuing CA'.",
            finding.Detail);
        Assert.EndsWith("It is not included in exports.", finding.Detail);
    }

    /// <summary>
    /// Verifies that of two versions of a CA (same name and key), the current one is followed and exported rather than
    /// the expired one, in either order.
    /// </summary>
    [Theory]
    [InlineData(ChainSourceKind.UserSupplied, true)]
    [InlineData(ChainSourceKind.UserSupplied, false)]
    [InlineData(ChainSourceKind.ServerSent, true)]
    [InlineData(ChainSourceKind.ServerSent, false)]
    public void IssuerChoice_PrefersTheRenewedVersionOfAnExpiredCa(ChainSourceKind source, bool expiredFirst)
    {
        var expired = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key, notAfter: DateTimeOffset.UtcNow.AddDays(-5));
        TestCert[] versions = expiredFirst ? [expired, Pki.Intermediate] : [Pki.Intermediate, expired];

        var analysis = Analyze([Pki.Leaf, .. versions], options: new ChainAnalysisOptions { SourceKind = source });

        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, Pki.Root.Sha256], ChainOf(analysis));
        Assert.Equal([Pki.Intermediate.Sha256], analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
        Assert.True(analysis.OpenSslVerified);
        Assert.DoesNotContain(analysis.Findings, f => f.Severity == Severity.Error);
    }

    /// <summary>
    /// Verifies that an expired certificate further up counts against a way up: the issuing CA whose issuer is current is
    /// followed, though the other one is supplied first.
    /// </summary>
    [Fact]
    public void IssuerChoice_LooksForExpiredCertificatesAlongTheWholePath()
    {
        var root = TestPki.Root("CertCheck Path-Wide Root CA");
        var expiredPolicy = TestPki.Intermediate(root, "CertCheck Path-Wide Old Policy CA", notAfter: DateTimeOffset.UtcNow.AddDays(-5));
        var policy = TestPki.Intermediate(root, "CertCheck Path-Wide Policy CA");
        var issuingByExpired = TestPki.Intermediate(expiredPolicy, "CertCheck Path-Wide Issuing CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck Path-Wide Issuing CA", reuseKey: issuingByExpired.Key);
        var leaf = TestPki.Leaf(issuing, "path-wide.example.test", rsa: false);
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuingByExpired, expiredPolicy, issuing, policy], trustStore: store);

        Assert.Equal([leaf.Sha256, issuing.Sha256, policy.Sha256, root.Sha256], ChainOf(analysis));
    }

    /// <summary>
    /// Verifies that of versions that are all current, or all expired, the one valid longest is followed, and the first
    /// supplied when they are valid equally long.
    /// </summary>
    [Theory]
    [InlineData(20, 900, 1)]
    [InlineData(900, 20, 0)]
    [InlineData(-900, -20, 1)]
    [InlineData(900, 900, 0)]
    public void IssuerChoice_PrefersTheVersionValidLongest(int firstDays, int secondDays, int expected)
    {
        var now = DateTimeOffset.UtcNow;
        var first = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key, notAfter: now.AddDays(firstDays));
        var second = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key, notAfter: now.AddDays(secondDays));

        var analysis = Analyze([Pki.Leaf, first, second]);

        Assert.Equal((expected == 0 ? first : second).Sha256, analysis.Chain[1].Certificate.Sha256Fingerprint);
    }

    /// <summary>
    /// Verifies that a trusted root still comes first: an expired way up to it is preferred to a current one to an
    /// untrusted root.
    /// </summary>
    [Fact]
    public void IssuerChoice_PrefersATrustedRootToACurrentPath()
    {
        var expired = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key, notAfter: DateTimeOffset.UtcNow.AddDays(-5));
        var untrusted = TestPki.Intermediate(OldRoot, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);

        var analysis = Analyze([Pki.Leaf, untrusted, OldRoot, expired]);

        Assert.Equal([Pki.Leaf.Sha256, expired.Sha256, Pki.Root.Sha256], ChainOf(analysis));
    }

    /// <summary>
    /// Returns a leaf and <paramref name="count"/> versions each of two CAs that issued each other, so nearly every
    /// certificate has <paramref name="count"/> issuers and no way up ends at a root.
    /// </summary>
    private static List<TestCert> CasThatIssueEachOther(int count)
    {
        var a = TestPki.Root("CertCheck Mutual CA A");
        var b = TestPki.Root("CertCheck Mutual CA B");
        var certificates = new List<TestCert> { TestPki.Leaf(a, "mutual.example.test", rsa: false) };
        for (var i = 0; i < count; i++)
        {
            certificates.Add(TestPki.Intermediate(b, "CertCheck Mutual CA A", reuseKey: a.Key));
            certificates.Add(TestPki.Intermediate(a, "CertCheck Mutual CA B", reuseKey: b.Key));
        }

        return certificates;
    }

    /// <summary>
    /// Verifies that a server can't keep the analysis busy with many certificates that all issue each other.
    /// </summary>
    [Fact]
    public void ManyCertificatesThatIssueEachOther_AreAnalyzedQuickly()
    {
        var certificates = CasThatIssueEachOther(14);
        using var store = InMemoryTrustStore.Empty;
        var started = Stopwatch.GetTimestamp();

        var analysis = Analyze(certificates, options: ServerSent, trustStore: store);

        // Well under a second; before the checks were kept and the search limited as a whole, over 20 seconds.
        Assert.InRange(Stopwatch.GetElapsedTime(started), TimeSpan.Zero, TimeSpan.FromSeconds(10));
        Assert.False(analysis.IsTrusted);
    }

    /// <summary>Verifies that cancelling stops the search for a chain, not only a wait for the operating system.</summary>
    [Fact]
    public void Cancellation_StopsTheSearch()
    {
        var certificates = CasThatIssueEachOther(2).Select(c => c.ToOssl()).ToList();
        using var store = InMemoryTrustStore.Empty;
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        Assert.Throws<OperationCanceledException>(() => new ChainAnalyzer(store).Analyze(certificates, null, ServerSent, cancelled.Token));
        certificates.ForEach(c => c.Dispose());
    }

    /// <summary>
    /// Verifies that a re-issued intermediate that breaks its limit is a warning to remove it, not an alternate path.
    /// </summary>
    [Fact]
    public void ReissuedIntermediateBeyondALimit_IsAWarningNotAnAlternate()
    {
        // The server sends two versions of the policy CA from the same root. OpenSSL-based clients take the first one,
        // which allows no intermediates below it.
        var root = TestPki.Root("CertCheck Reissued Root CA");
        var limited = TestPki.Intermediate(root, "CertCheck Reissued Policy CA", pathLength: 0);
        var unlimited = TestPki.Intermediate(root, "CertCheck Reissued Policy CA", reuseKey: limited.Key);
        var issuing = TestPki.Intermediate(unlimited, "CertCheck Reissued Issuing CA");
        var leaf = TestPki.Leaf(issuing, "reissued.example.test");
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, limited, unlimited], options: ServerSent, trustStore: store);

        Assert.Equal([leaf.Sha256, issuing.Sha256, unlimited.Sha256, root.Sha256], ChainOf(analysis));
        Assert.Empty(analysis.CrossSignedPaths);
        var finding = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == limited.Sha256);
        Assert.Equal(FindingCode.PathLengthExceeded, finding.Code);
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.EndsWith("Remove it from the server's chain file.", finding.Detail);
        AssertLacks(analysis, FindingCode.CrossSignedExtra);
        Assert.False(analysis.OpenSslVerified);
        Assert.Contains("path length", analysis.OpenSslVerifyResult);
    }

    /// <summary>
    /// Verifies that a cross-signed path tries every version of the copy's issuer and uses the one within its limit.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CrossSignedPath_TriesEveryIssuerAboveTheCopy(bool unlimitedFirst)
    {
        // The root's cross-signed copy was issued by 'Bridge CA', supplied in two versions; one allows no intermediates
        // below it. The path goes through the other and is exported.
        var crossRoot = TestPki.Root("CertCheck Bridge Root CA");
        var limited = TestPki.Intermediate(crossRoot, "CertCheck Bridge CA", pathLength: 0);
        var unlimited = TestPki.Intermediate(crossRoot, "CertCheck Bridge CA", reuseKey: limited.Key);
        var copy = TestPki.Intermediate(limited, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = new InMemoryTrustStore([Pki.Root.ToOssl(), crossRoot.ToOssl()], "Test trust store");
        TestCert[] bridges = unlimitedFirst ? [unlimited, limited] : [limited, unlimited];

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, copy, .. bridges], Pki.Leaf, trustStore: store);

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.Equal([copy.Sha256, unlimited.Sha256], path.Certificates.Select(c => c.Sha256Fingerprint));
        Assert.True(path.IsUsable);
        Assert.True(path.IsIncluded);
        Assert.Equal([Pki.Intermediate.Sha256, copy.Sha256, unlimited.Sha256],
            analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
        var finding = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == limited.Sha256);
        Assert.Equal(FindingCode.PathLengthExceeded, finding.Code);
        Assert.Equal(Severity.Warning, finding.Severity);
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
    }

    /// <summary>
    /// Verifies that two cross-signed copies with the same issuer each form a path, and the valid one is exported.
    /// </summary>
    [Fact]
    public void CrossSignedCopiesWithTheSameIssuer_BothGoThroughIt()
    {
        // Two versions of the root's cross-signed copy, both issued by the bridge CA; the first allows no intermediates
        // below it. The second still leads through the bridge CA to a trusted root, and is exported.
        var crossRoot = TestPki.Root("CertCheck Shared Bridge Root CA");
        var bridge = TestPki.Intermediate(crossRoot, "CertCheck Shared Bridge CA");
        var limitedCopy = TestPki.Intermediate(bridge, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0);
        var copy = TestPki.Intermediate(bridge, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = new InMemoryTrustStore([Pki.Root.ToOssl(), crossRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, limitedCopy, copy, bridge], Pki.Leaf, trustStore: store);

        Assert.Equal(2, analysis.CrossSignedPaths.Count);
        Assert.Equal([limitedCopy.Sha256, bridge.Sha256], analysis.CrossSignedPaths[0].Certificates.Select(c => c.Sha256Fingerprint));
        Assert.True(analysis.CrossSignedPaths[0].ExceedsPathLength);
        var included = Assert.Single(analysis.CrossSignedPaths, p => p.IsIncluded);
        Assert.Equal([copy.Sha256, bridge.Sha256], included.Certificates.Select(c => c.Sha256Fingerprint));
        Assert.Equal(crossRoot.Sha256, included.Root?.Sha256Fingerprint);
        Assert.Equal([Pki.Intermediate.Sha256, copy.Sha256, bridge.Sha256],
            analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));

        // The shared certificate is reported once, as exported.
        var bridgeFinding = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == bridge.Sha256);
        Assert.EndsWith("It is included in exports.", bridgeFinding.Detail);
        AssertLacks(analysis, FindingCode.UnrelatedCertificate);
    }

    /// <summary>
    /// Verifies that a supplied copy of a root in Mozilla's list is checked with the limit of Mozilla's copy.
    /// </summary>
    [Theory]
    [InlineData(1, null)]
    [InlineData(null, 1)]
    public void SuppliedCopyOfAMozillaRoot_IsCheckedWithMozillasLimit(int? suppliedLimit, int? mozillaLimit)
    {
        // Clients anchor the chain at their own copy of the root (same name and key), whatever copy the server sends.
        var mozillaRoot = TestPki.Root("CertCheck Public Root CA", pathLength: mozillaLimit);
        var suppliedRoot = TestPki.Root("CertCheck Public Root CA", reuseKey: mozillaRoot.Key, pathLength: suppliedLimit);
        var policy = TestPki.Intermediate(mozillaRoot, "CertCheck Public Policy CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck Public Issuing CA");
        var leaf = TestPki.Leaf(issuing, "public.example.test");
        using var store = new InMemoryTrustStore([], "Test trust store");
        using var list = TestBundles.List(mozillaRoot);
        store.UsePublicRoots(list);

        var analysis = Analyze([leaf, issuing, policy, suppliedRoot], options: ServerSent, trustStore: store);

        Assert.Equal(suppliedRoot.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        if (mozillaLimit is null)
        {
            AssertLacks(analysis, FindingCode.PathLengthExceeded);
        }
        else
        {
            var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded);
            Assert.Equal(Severity.Error, finding.Severity);
            Assert.Equal(suppliedRoot.Sha256, finding.CertificateFingerprint);
            Assert.Contains("(Basic Constraints pathlen:1 in the copy in Mozilla's root list", finding.Detail);
        }
    }

    /// <summary>
    /// Verifies that a version leading to a trusted root beyond its limit is skipped; OpenSSL checks what is exported.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IssuerChoice_SkipsATrustedRootBeyondItsLimit_AndOpenSslChecksTheExportedChain(bool overLimitFirst)
    {
        // Both versions of 'X CA' lead to a trusted root, but one root's limit is broken. For supplied certificates,
        // OpenSSL checks the chain CertCheck exports, so the version that comes first does not change the verdict.
        var pki = TwoVersionsOfAnIntermediate("CertCheck Verify");
        using var store = new InMemoryTrustStore([pki.LimitedRoot.ToOssl(), pki.OtherRoot.ToOssl()], "Test trust store");
        TestCert[] versions = overLimitFirst ? [pki.OverLimit, pki.WithinLimit] : [pki.WithinLimit, pki.OverLimit];

        var analysis = Analyze([pki.Leaf, pki.Issuing, .. versions], pki.Leaf, trustStore: store);

        Assert.Equal([pki.Leaf.Sha256, pki.Issuing.Sha256, pki.WithinLimit.Sha256, pki.OtherRoot.Sha256], ChainOf(analysis));
        Assert.True(Assert.Single(analysis.CrossSignedPaths).ExceedsPathLength);
        Assert.True(analysis.OpenSslVerified);
        Assert.Equal(Severity.Warning, analysis.OverallSeverity);

        // A copy of an intermediate: clients don't "trust" it, and OpenSSL-based clients take it when it comes first.
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded);
        Assert.Equal(pki.OverLimit.Sha256, finding.CertificateFingerprint);
        Assert.DoesNotContain("Clients that trust", finding.Detail);
        Assert.Contains("Clients that build the chain through it reject the chain, as OpenSSL-based clients", finding.Detail);
    }

    /// <summary>
    /// Verifies that an OpenSSL failure names the certificate OpenSSL reports, even one outside CertCheck's chain.
    /// </summary>
    [Fact]
    public void OpenSslFailure_NamesTheCertificateOpenSslReports()
    {
        // The server sends the version beyond the limit first: OpenSSL builds the chain through it and fails at its
        // root, which isn't in CertCheck's chain.
        var pki = TwoVersionsOfAnIntermediate("CertCheck Depth");
        using var store = new InMemoryTrustStore([pki.LimitedRoot.ToOssl(), pki.OtherRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([pki.Leaf, pki.Issuing, pki.OverLimit, pki.WithinLimit], options: ServerSent, trustStore: store);

        Assert.Equal(pki.OtherRoot.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.OpenSslVerifyFailed);
        Assert.Contains("(depth 3 at 'CertCheck Depth Limited Root CA')", finding.Detail);
    }

    /// <summary>
    /// Verifies that the version leading to a Mozilla root beyond its limit is skipped when neither root is trusted.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IssuerChoice_SkipsAMozillaRootBeyondItsLimit(bool overLimitFirst)
    {
        // Neither root is trusted here; both are in Mozilla's list.
        var pki = TwoVersionsOfAnIntermediate("CertCheck Mozilla");
        using var store = new InMemoryTrustStore([], "Test trust store");
        using var list = TestBundles.List(pki.LimitedRoot, pki.OtherRoot);
        store.UsePublicRoots(list);
        TestCert[] versions = overLimitFirst ? [pki.OverLimit, pki.WithinLimit] : [pki.WithinLimit, pki.OverLimit];

        var analysis = Analyze([pki.Leaf, pki.Issuing, .. versions], pki.Leaf, trustStore: store);

        Assert.Equal([pki.Leaf.Sha256, pki.Issuing.Sha256, pki.WithinLimit.Sha256, pki.OtherRoot.Sha256], ChainOf(analysis));
        Assert.Equal(CertificateSource.PublicRootList, analysis.Chain[^1].Source);
        AssertNoPathLengthError(analysis);
    }

    /// <summary>
    /// Verifies that an unresolved issuer is preferred to one whose path breaks a limit, whatever the order.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void IssuerChoice_PrefersAnUnresolvedIssuerToOneBeyondALimit(bool unresolvedFirst)
    {
        // Two copies of the new root: one from a CA that wasn't supplied and isn't trusted, one from the trusted old
        // root that allows no intermediates below it. Whatever the order, the chain goes through the first: clients
        // reject the second.
        var unknownCa = TestPki.Root("CertCheck Unknown Cross-Signing CA");
        var unresolved = TestPki.Intermediate(unknownCa, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var overLimit = TestPki.Intermediate(OldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0);
        using var store = new InMemoryTrustStore([OldRoot.ToOssl()], "Test trust store");
        TestCert[] copies = unresolvedFirst ? [unresolved, overLimit] : [overLimit, unresolved];

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, .. copies], options: ServerSent, trustStore: store);

        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, unresolved.Sha256], ChainOf(analysis));
        Assert.Contains(analysis.Findings, f => f.Code == FindingCode.MissingIntermediate && f.Title.EndsWith("CertCheck Unknown Cross-Signing CA", StringComparison.Ordinal));
        Assert.True(Assert.Single(analysis.CrossSignedPaths).ExceedsPathLength);
        AssertNoPathLengthError(analysis);
    }

    /// <summary>
    /// Verifies that a store with two versions of a root anchors the chain at the current one, not an expired one.
    /// </summary>
    [Fact]
    public void TrustStoreWithTwoVersionsOfARoot_AnchorsAtTheCurrentOne()
    {
        // Like OpenSSL's issuer lookup: the current version of the root, not an expired one listed first, whose limit
        // the chain would break.
        var expired = TestPki.Root("CertCheck Versioned Root CA", notBefore: TestPki.LongAgo, notAfter: DateTimeOffset.UtcNow.AddDays(-10), pathLength: 1);
        var current = TestPki.Root("CertCheck Versioned Root CA", reuseKey: expired.Key);
        var policy = TestPki.Intermediate(current, "CertCheck Versioned Policy CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck Versioned Issuing CA");
        var leaf = TestPki.Leaf(issuing, "versioned.example.test");
        using var store = new InMemoryTrustStore([expired.ToOssl(), current.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, policy], leaf, trustStore: store);

        Assert.Equal(current.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        AssertLacks(analysis, FindingCode.PathLengthExceeded);
        AssertLacks(analysis, FindingCode.Expired);
        AssertHas(analysis, FindingCode.OpenSslVerifyOk, Severity.Ok);
    }

    /// <summary>
    /// Verifies that a trusted root whose limit the chain breaks is an error that names the cross-signed copy clients
    /// can use instead.
    /// </summary>
    [Fact]
    public void TrustedRootBeyondALimit_NamesTheCrossSignedCopyClientsCanUse()
    {
        var limitedRoot = TestPki.Root("CertCheck Limited New Root CA", pathLength: 0);
        var issuing = TestPki.Intermediate(limitedRoot, "CertCheck Limited Issuing CA");
        var leaf = TestPki.Leaf(issuing, "limited.example.test");
        var copy = TestPki.Intermediate(OldRoot, "CertCheck Limited New Root CA", reuseKey: limitedRoot.Key);
        using var store = new InMemoryTrustStore([limitedRoot.ToOssl(), OldRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, copy], leaf, trustStore: store);

        // Trusted-first, as OpenSSL does: the chain ends at the trusted root, which allows no intermediates below it.
        Assert.Equal(limitedRoot.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.PathLengthExceeded);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.Contains("through the cross-signed 'CertCheck Limited New Root CA' (position #3, issued by 'CertCheck Old Root CA') instead",
            finding.Detail);
        Assert.DoesNotContain("has to reissue", finding.Detail);
        Assert.True(Assert.Single(analysis.CrossSignedPaths).IsIncluded);
    }

    /// <summary>
    /// Verifies that the limit of a cross-signed copy of an intermediate counts only the intermediates below it.
    /// </summary>
    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    public void CrossSignedCopyOfAnIntermediate_IsCheckedAtItsOwnPosition(int copyLimit, bool exceeds)
    {
        // The copy takes the policy CA's place: one intermediate (the issuing CA) is below it, not two.
        var root = TestPki.Root("CertCheck At-Limit Root CA");
        var otherRoot = TestPki.Root("CertCheck At-Limit Other Root CA");
        var policy = TestPki.Intermediate(root, "CertCheck At-Limit Policy CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck At-Limit Issuing CA");
        var leaf = TestPki.Leaf(issuing, "at-limit.example.test");
        var copy = TestPki.Intermediate(otherRoot, "CertCheck At-Limit Policy CA", reuseKey: policy.Key, pathLength: copyLimit);
        using var store = new InMemoryTrustStore([root.ToOssl(), otherRoot.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, policy, copy], leaf, trustStore: store);

        Assert.Equal([leaf.Sha256, issuing.Sha256, policy.Sha256, root.Sha256], ChainOf(analysis));
        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.Equal(2, path.ChainIndex);
        Assert.Equal(exceeds, path.ExceedsPathLength);
        Assert.Equal(exceeds, analysis.Findings.Any(f => f.Code == FindingCode.PathLengthExceeded));
    }

    /// <summary>
    /// Verifies that the operating system is not asked about the root of a cross-signed path that breaks a limit.
    /// </summary>
    [Theory]
    [InlineData(null, true)]
    [InlineData(0, true)]
    [InlineData(null, false)]
    [InlineData(0, false)]
    public void CrossSignedPathBeyondALimit_DoesNotAskTheOperatingSystemAboutItsRoot(int? copyLimit, bool onDemand)
    {
        // Asking is slow and may use the network, and clients can't use the path anyway. Where the operating system
        // could trust the root on demand (Windows), whether it does then stays unknown rather than "not trusted".
        var crossRoot = TestPki.Root("CertCheck Guard Root CA");
        var copy = TestPki.Intermediate(crossRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: copyLimit);
        var source = new RecordingRootSource(crossRoot);
        using InMemoryTrustStore store = onDemand
            ? new SystemTrustStore([Pki.Root.ToOssl()], [], "Test system store", source)
            : new InMemoryTrustStore([Pki.Root.ToOssl()], "Test trust store");

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, copy, crossRoot], Pki.Leaf, trustStore: store);

        var path = Assert.Single(analysis.CrossSignedPaths);
        var asked = onDemand && copyLimit is null;
        Assert.Equal(copyLimit is not null, path.ExceedsPathLength);
        Assert.Equal(asked, source.Queried.Contains(crossRoot.Sha256));
        Assert.Equal(asked, path.RootTrusted);
        Assert.Equal(!(onDemand && copyLimit is not null), path.RootTrustChecked);
    }

    /// <summary>
    /// Verifies that a copy signed by the chain's trusted root joins the chain at that root, not at a root of its own.
    /// </summary>
    [Fact]
    public void CopyOfAnIntermediateSignedByTheChainsTrustedRoot_ContinuesThroughTheChain()
    {
        // Like a copy signed by a supplied root higher up in the chain: the path joins the chain at its root, which
        // isn't a root of its own (that would show the chain's root twice).
        var root = TestPki.Root("CertCheck Trusted Join Root CA");
        var policy = TestPki.Intermediate(root, "CertCheck Trusted Join Policy CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck Trusted Join Issuing CA");
        var leaf = TestPki.Leaf(issuing, "trusted-join.example.test");
        var copy = TestPki.Intermediate(root, "CertCheck Trusted Join Issuing CA", reuseKey: issuing.Key);
        using var store = new InMemoryTrustStore([root.ToOssl()], "Test trust store");

        var analysis = Analyze([leaf, issuing, policy, copy], leaf, trustStore: store);

        Assert.Equal([leaf.Sha256, issuing.Sha256, policy.Sha256, root.Sha256], ChainOf(analysis));
        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.Equal(3, path.JoinsChainAt);
        Assert.Equal(root.Sha256, path.Root?.Sha256Fingerprint);
        Assert.Equal(CertificateSource.TrustStore, path.RootSource);
        Assert.True(path.RootTrusted);
        Assert.Equal([copy.Sha256, root.Sha256], analysis.CrossSignedPathCertificates(path).Select(c => c.Sha256Fingerprint));
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra);
        Assert.Contains("through it to 'CertCheck Trusted Join Root CA', which this computer trusts", finding.Detail);
    }

    /// <summary>
    /// Verifies that a cross-signed copy that is both expired and beyond a limit gets a finding for each problem.
    /// </summary>
    [Fact]
    public void ExpiredCrossSignedPathBeyondALimit_ReportsBoth()
    {
        var copy = TestPki.Intermediate(OldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0,
            notBefore: TestPki.LongAgo, notAfter: DateTimeOffset.UtcNow.AddDays(-10));
        using var store = BothRoots();

        var analysis = Analyze([Pki.Leaf, Pki.Intermediate, copy], options: ServerSent, trustStore: store);

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.False(path.IsCurrent);
        Assert.True(path.ExceedsPathLength);
        var findings = analysis.Findings.Where(f => f.CertificateFingerprint == copy.Sha256).ToList();
        Assert.Contains(findings, f => f.Code == FindingCode.CrossSignedExtra && f.Title.StartsWith("Expired cross-signed path", StringComparison.Ordinal));
        var tooLong = Assert.Single(findings, f => f.Code == FindingCode.PathLengthExceeded);
        Assert.Contains("Renewing it with the same Basic Constraints would not help.", tooLong.Detail);
    }

    /// <summary>
    /// An <see cref="IOnDemandRootSource"/> that trusts the given root for any certificate and records the queries.
    /// </summary>
    /// <param name="root">The root returned for every certificate.</param>
    private sealed class RecordingRootSource(TestCert root) : IOnDemandRootSource
    {
        private readonly List<string> _queried = [];

        /// <summary>Gets a snapshot of the fingerprints of the certificates asked about, in order.</summary>
        public IReadOnlyList<string> Queried
        {
            get
            {
                lock (_queried)
                {
                    return _queried.ToList();
                }
            }
        }

        /// <inheritdoc />
        public byte[]? FindTrustedRoot(OsslCertificate certificate)
        {
            lock (_queried)
            {
                _queried.Add(certificate.Sha256Fingerprint);
            }

            return root.Certificate.RawData;
        }
    }

    /// <summary>
    /// Verifies that a copy signed by the chain's supplied, untrusted root joins the chain at that root.
    /// </summary>
    [Fact]
    public void CopyOfAnIntermediateSignedByTheChainsRoot_ContinuesThroughTheChain()
    {
        var root = TestPki.Root("CertCheck Join Root CA");
        var policy = TestPki.Intermediate(root, "CertCheck Join Policy CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck Join Issuing CA");
        var leaf = TestPki.Leaf(issuing, "join.example.test");
        var copy = TestPki.Intermediate(root, "CertCheck Join Issuing CA", reuseKey: issuing.Key);

        var analysis = Analyze([leaf, issuing, policy, root, copy], leaf);

        Assert.Equal([leaf.Sha256, issuing.Sha256, policy.Sha256, root.Sha256], analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.Equal(3, path.JoinsChainAt);
        Assert.Equal(root.Sha256, path.Root?.Sha256Fingerprint);
        Assert.Equal(CertificateSource.Provided, path.RootSource);
        Assert.Equal([copy.Sha256, root.Sha256], analysis.CrossSignedPathCertificates(path).Select(c => c.Sha256Fingerprint));
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra);
        Assert.Contains("through it to 'CertCheck Join Root CA', which is not trusted on this computer", finding.Detail);
        Assert.DoesNotContain("was not supplied", finding.Detail);
    }

    /// <summary>
    /// Verifies that a root that cannot be linked to the leaf is explained as a missing link to the missing issuer.
    /// </summary>
    [Fact]
    public void RootThatCannotBeLinked_IsExplainedAsMissingLink()
    {
        var analysis = Analyze([Pki.Leaf, Pki.Root], options: new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent });

        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.UnrelatedCertificate);
        Assert.StartsWith("Not linked", finding.Title);
        Assert.Contains("CertCheck Test Issuing CA", finding.Detail);
    }

    /// <summary>Verifies that analyzing no certificates at all is an error.</summary>
    [Fact]
    public void NoCertificates_IsAnError()
    {
        var analysis = Analyze([]);

        AssertHas(analysis, FindingCode.NoCertificates, Severity.Error);
        Assert.Empty(analysis.Chain);
    }

    /// <summary>Verifies that each chain element carries its own findings and severity.</summary>
    [Fact]
    public void ChainElements_CarryTheirOwnFindings()
    {
        var now = DateTimeOffset.UtcNow;
        var expiringIntermediate = TestPki.Intermediate(Pki.Root, "Short Lived CA", notBefore: now.AddDays(-100), notAfter: now.AddDays(20));
        var leaf = TestPki.Leaf(expiringIntermediate, "short.example.test", rsa: false, notBefore: now.AddDays(-1), notAfter: now.AddDays(19));

        var analysis = Analyze([leaf, expiringIntermediate]);

        Assert.Equal(Severity.Warning, analysis.Chain[1].Severity);
        Assert.Contains(analysis.Chain[1].Findings, f => f.Code == FindingCode.ExpiringSoon);
    }
}
