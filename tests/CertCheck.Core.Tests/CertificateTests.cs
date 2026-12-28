using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Interop;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="OsslCertificate"/> and the OpenSSL library it is built on.</summary>
public class CertificateTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>Verifies that OpenSSL 3 or later is loaded and its version and library path are reported.</summary>
    [Fact]
    public void OpenSsl_IsAvailableAndVersion3OrLater()
    {
        var status = OpenSsl.Status;

        Assert.True(status.IsAvailable, status.Error);
        Assert.True(status.MajorVersion >= 3);
        Assert.StartsWith("OpenSSL", status.VersionText);
        Assert.False(string.IsNullOrEmpty(status.CryptoLibraryPath));
    }

    /// <summary>Verifies that an exception thrown while loading OpenSSL is reported as a failure message.</summary>
    [Fact]
    public void LibraryResolver_ReportsACrashWhileLoadingAsAFailure()
    {
        // A load that throws must not pass for success with no library loaded.
        Assert.Equal("OpenSSL could not be loaded: boom",
            Interop.NativeLibraryResolver.Attempt(() => throw new InvalidOperationException("boom")));
        Assert.Equal("not found", Interop.NativeLibraryResolver.Attempt(() => "not found"));
        Assert.Null(Interop.NativeLibraryResolver.Attempt(() => null));
    }

    /// <summary>
    /// Verifies that the subject, issuer, serial, dates and fingerprints OpenSSL reports agree with .NET's.
    /// </summary>
    [Fact]
    public void Info_MatchesDotNetView()
    {
        using var certificate = Pki.Leaf.ToOssl();
        var info = certificate.Info;
        var expected = Pki.Leaf.Certificate;

        Assert.Equal("www.example.test", info.CommonName);
        Assert.Equal("CertCheck Test", info.Organization);
        Assert.Equal("CertCheck Test Issuing CA", info.IssuerCommonName);
        Assert.Equal(expected.SerialNumber.TrimStart('0'), info.SerialNumber.TrimStart('0'));
        Assert.Equal(new DateTimeOffset(expected.NotBefore.ToUniversalTime()), info.NotBefore);
        Assert.Equal(new DateTimeOffset(expected.NotAfter.ToUniversalTime()), info.NotAfter);
        Assert.Equal(Pki.Leaf.Sha256, info.Sha256Fingerprint);
        Assert.Equal(expected.Thumbprint, info.Sha1Fingerprint.Replace(":", string.Empty));
        Assert.Equal(3, info.Version);
        Assert.Equal("ecdsa-with-SHA256", info.SignatureAlgorithm, ignoreCase: true); // Issued by an EC CA.
    }

    /// <summary>
    /// Verifies that SANs, AIA URLs, basic constraints, key identifiers and key usages are read from the extensions.
    /// </summary>
    [Fact]
    public void Info_ReadsExtensions()
    {
        using var certificate = Pki.Leaf.ToOssl();
        var info = certificate.Info;

        Assert.Equal(["www.example.test", "example.test", "*.api.example.test"], info.DnsNames);
        Assert.Contains("IP:127.0.0.1", info.SubjectAlternativeNames);
        Assert.Equal(["http://aia.test.invalid/issuing.crt"], info.CaIssuerUrls);
        Assert.Equal(["http://ocsp.test.invalid"], info.OcspUrls);
        Assert.False(info.IsCertificateAuthority);
        Assert.False(info.IsSelfSigned);
        Assert.True(info.AllowsServerAuthentication);
        Assert.NotNull(info.SubjectKeyIdentifier);
        Assert.NotNull(info.AuthorityKeyIdentifier);
        Assert.Contains("Digital Signature", info.KeyUsage);
        Assert.Contains("Server Authentication", info.ExtendedKeyUsage);
    }

    /// <summary>
    /// Verifies that the RSA key size, modulus, modulus MD5 and public key SHA-256 match the values .NET computes.
    /// </summary>
    [Fact]
    public void Info_RsaModulusMatchesDotNetParameters()
    {
        using var certificate = Pki.Leaf.ToOssl();
        var key = certificate.Info.PublicKey;
        var modulus = ((RSA)Pki.Leaf.Key).ExportParameters(false).Modulus!;

        Assert.Equal("RSA", key.Algorithm);
        Assert.Equal(2048, key.Bits);
        Assert.Equal(Convert.ToHexString(modulus).TrimStart('0'), key.ModulusHex);
        Assert.Equal(
            Convert.ToHexStringLower(MD5.HashData(System.Text.Encoding.ASCII.GetBytes($"Modulus={key.ModulusHex}\n"))),
            key.ModulusMd5);
        Assert.Equal(
            Convert.ToHexStringLower(SHA256.HashData(Pki.Leaf.Certificate.PublicKey.ExportSubjectPublicKeyInfo())),
            key.PublicKeySha256);
    }

    /// <summary>Verifies that an EC public key is described by algorithm, size and curve, without a modulus.</summary>
    [Fact]
    public void Info_DescribesEcKeys()
    {
        using var certificate = Pki.Intermediate.ToOssl();
        var key = certificate.Info.PublicKey;

        Assert.Equal("EC", key.Algorithm);
        Assert.Equal(256, key.Bits);
        Assert.Equal("P-256", key.CurveName);
        Assert.Null(key.ModulusHex);
        Assert.True(certificate.Info.IsCertificateAuthority);
    }

    /// <summary>Verifies that the root is reported as self-signed, self-issued and a certificate authority.</summary>
    [Fact]
    public void Root_IsSelfSigned()
    {
        using var root = Pki.Root.ToOssl();

        Assert.True(root.Info.IsSelfSigned);
        Assert.True(root.Info.IsSelfIssued);
        Assert.True(root.Info.IsCertificateAuthority);
    }

    /// <summary>Verifies that the basic constraints path length is read when present and is null when absent.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData(0)]
    [InlineData(2)]
    public void PathLength_IsReadFromBasicConstraints(int? pathLength)
    {
        using var ca = TestPki.Intermediate(Pki.Root, "CertCheck Path Length CA", pathLength: pathLength).ToOssl();
        using var leaf = Pki.Leaf.ToOssl();

        Assert.Equal(pathLength, ca.Info.PathLength);
        Assert.Null(leaf.Info.PathLength);
    }

    /// <summary>
    /// Verifies that a path length too large for <see cref="int"/> means no limit instead of wrapping to a small one.
    /// </summary>
    [Theory]
    [InlineData(2147483648L)]
    [InlineData(4294967296L)]
    public void PathLengthBeyondIntRange_IsNoLimitInPractice(long pathLength)
    {
        // OpenSSL's long is 64-bit on Linux and macOS (the value must not wrap to 0 or a negative limit) and 32-bit on
        // Windows (where OpenSSL itself reads it as no limit).
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=CertCheck Huge Path Length CA", key, HashAlgorithmName.SHA256);
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteBoolean(true);
            writer.WriteInteger(pathLength);
        }

        request.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509Extension("2.5.29.19", writer.Encode(), true));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var ca = OsslCertificate.FromDer(created.RawData);

        Assert.Equal(OperatingSystem.IsWindows() ? null : int.MaxValue, ca.Info.PathLength);
    }

    /// <summary>
    /// Creates a root whose signature OpenSSL can't check: MD4 is only in its legacy provider, as SHA-1 signatures are
    /// disabled by the crypto policy of Fedora and RHEL. With <paramref name="otherKey"/>, the authority key identifier
    /// is another key's.
    /// </summary>
    private static TestCert Md4Root(bool otherKey)
    {
        var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=CertCheck MD4 Root CA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var keyId = new X509SubjectKeyIdentifierExtension(request.PublicKey, false);
        request.CertificateExtensions.Add(keyId);
        request.CertificateExtensions.Add(otherKey
            ? X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(new byte[20])
            : X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(keyId));
        return new TestCert(request.Create(request.SubjectName, new Md4LabelGenerator(key), TestPki.LongAgo, TestPki.FarFuture, [1, 2, 3]), key);
    }

    /// <summary>
    /// Verifies that a root whose signature can't be checked because OpenSSL can't use its digest still counts as
    /// self-signed when its key identifiers match, so it ends the chain as a root.
    /// </summary>
    [Fact]
    public void SelfSignedRootWithAnUnusableDigest_IsARoot()
    {
        var root = Md4Root(otherKey: false);
        var intermediate = TestPki.Intermediate(root, "CertCheck MD4 Issuing CA");
        using var leaf = TestPki.Leaf(intermediate, "md4.example.test", rsa: false).ToOssl();
        using var issuer = intermediate.ToOssl();
        using var supplied = root.ToOssl();
        using var trusting = new InMemoryTrustStore([root.ToOssl()], "Test trust store");
        using var empty = InMemoryTrustStore.Empty;

        Assert.True(supplied.Info.IsSelfSigned);
        var trusted = new ChainAnalyzer(trusting).Analyze([leaf, issuer], null, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(trusted.IsTrusted);
        Assert.Equal(ChainRole.Root, trusted.Chain[^1].Role);
        Assert.Equal([intermediate.Sha256], trusted.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
        Assert.DoesNotContain(trusted.Findings, f => f.Severity >= Severity.Warning);

        // Not trusted because of it: without the root in the trust store, the chain is only complete.
        var untrusted = new ChainAnalyzer(empty).Analyze([leaf, issuer, supplied], null, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(untrusted.IsComplete);
        Assert.False(untrusted.IsTrusted);
        Assert.False(untrusted.OpenSslVerified);
    }

    /// <summary>
    /// Verifies that a self-issued certificate isn't self-signed when its signature doesn't verify, or can't be checked
    /// and another key's identifier says who signed it.
    /// </summary>
    [Fact]
    public void SelfIssuedCertificateSignedByAnotherKey_IsNotSelfSigned()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=CertCheck Rollover CA", key, HashAlgorithmName.SHA256);
        using var created = request.Create(request.SubjectName, X509SignatureGenerator.CreateForECDsa(otherKey), TestPki.LongAgo, TestPki.FarFuture, [1, 2, 3]);
        using var mismatch = OsslCertificate.FromDer(created.RawData);
        using var unchecked_ = Md4Root(otherKey: true).ToOssl();

        Assert.True(mismatch.Info.IsSelfIssued);
        Assert.False(mismatch.Info.IsSelfSigned);
        Assert.True(unchecked_.Info.IsSelfIssued);
        Assert.False(unchecked_.Info.IsSelfSigned);
    }

    /// <summary>
    /// Verifies that a certificate block with encryption headers is refused without OpenSSL asking for a passphrase on
    /// the console.
    /// </summary>
    [Fact]
    public async Task EncryptedCertificateBlock_IsRefusedWithoutAPrompt()
    {
        var pem = Pki.Leaf.CertPem.Replace("-----BEGIN CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n");

        // A prompt waits for input that never comes.
        var read = Task.Run(() => OsslCertificate.FromPem(pem), TestContext.Current.CancellationToken);
        var exception = await Assert.ThrowsAsync<OpenSslException>(() => read.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        // The empty passphrase was used; a prompt that fails without a terminal gives "problems getting password".
        Assert.DoesNotContain(exception.OpenSslErrors, e => e.Contains("password", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Labels signatures md4WithRSAEncryption; what they are made of doesn't matter, as nothing can check them.</summary>
    /// <param name="key">The signing key.</param>
    private sealed class Md4LabelGenerator(RSA key) : X509SignatureGenerator
    {
        private readonly X509SignatureGenerator _rsa = CreateForRSA(key, RSASignaturePadding.Pkcs1);

        /// <inheritdoc />
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) =>
            [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x03, 0x05, 0x00];

        /// <inheritdoc />
        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => _rsa.SignData(data, HashAlgorithmName.SHA256);

        /// <inheritdoc />
        protected override PublicKey BuildPublicKey() => _rsa.PublicKey;
    }

    /// <summary>
    /// Verifies that exporting to DER and loading it again gives an equal certificate with the original bytes.
    /// </summary>
    [Fact]
    public void DerRoundTrip_PreservesCertificate()
    {
        using var certificate = Pki.Leaf.ToOssl();
        using var copy = OsslCertificate.FromDer(certificate.ToDer());

        Assert.Equal(certificate, copy);
        Assert.Equal(Pki.Leaf.Certificate.RawData, copy.ToDer());
    }

    /// <summary>Verifies that both a PEM bundle of several certificates and a single DER certificate load.</summary>
    [Fact]
    public void LoadAll_ReadsPemBundlesAndDer()
    {
        var bundle = System.Text.Encoding.UTF8.GetBytes(Pki.Leaf.CertPem + Pki.Intermediate.CertPem);

        var fromPem = OsslCertificate.LoadAll(bundle);
        var fromDer = OsslCertificate.LoadAll(Pki.Root.Certificate.RawData);

        Assert.Equal(2, fromPem.Count);
        Assert.Equal("CertCheck Test Root CA", Assert.Single(fromDer).Info.CommonName);
    }

    /// <summary>
    /// Verifies that the leaf is linked to its intermediate but not to the root, and the intermediate to the root.
    /// </summary>
    [Fact]
    public void CheckIssuedBy_LinksCorrectIssuerOnly()
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var intermediate = Pki.Intermediate.ToOssl();
        using var root = Pki.Root.ToOssl();

        var good = leaf.CheckIssuedBy(intermediate);
        var bad = leaf.CheckIssuedBy(root);

        Assert.True(good.IsIssuer);
        Assert.True(good.KeyIdentifierMatches);
        Assert.True(good.IssuerMaySignCertificates);
        Assert.False(bad.NameMatches);
        Assert.False(bad.IsIssuer);
        Assert.True(intermediate.CheckIssuedBy(root).IsIssuer);
    }

    /// <summary>
    /// Verifies that an issuer with the right name but a different key fails the signature and key identifier checks.
    /// </summary>
    [Fact]
    public void CheckIssuedBy_DetectsSameNameDifferentKey()
    {
        var impostor = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA");
        using var leaf = Pki.Leaf.ToOssl();
        using var wrong = impostor.ToOssl();

        var check = leaf.CheckIssuedBy(wrong);

        Assert.True(check.NameMatches);
        Assert.False(check.SignatureValid);
        Assert.False(check.KeyIdentifierMatches);
    }

    /// <summary>
    /// Verifies that host names and IP addresses match the SANs by RFC 6125 rules, with a wildcard covering one label.
    /// </summary>
    [Theory]
    [InlineData("www.example.test", true)]
    [InlineData("WWW.EXAMPLE.TEST", true)]
    [InlineData("example.test", true)]
    [InlineData("v1.api.example.test", true)]
    [InlineData("a.b.api.example.test", false)]
    [InlineData("mail.example.test", false)]
    [InlineData("127.0.0.1", true)]
    [InlineData("10.0.0.1", false)]
    public void MatchesHost_UsesRfc6125Rules(string host, bool expected)
    {
        using var leaf = Pki.Leaf.ToOssl();

        Assert.Equal(expected, leaf.MatchesHost(host));
    }

    /// <summary>
    /// Verifies that internationalized host names are compared as punycode, including against a wildcard SAN.
    /// </summary>
    [Theory]
    [InlineData("münchen.de", true)]
    [InlineData("MÜNCHEN.DE.", true)]
    [InlineData("xn--mnchen-3ya.de", true)]
    [InlineData("www.münchen.de", true)]
    [InlineData("a.b.münchen.de", false)]
    [InlineData("munchen.de", false)]
    public void MatchesHost_ComparesInternationalisedNamesAsPunycode(string host, bool expected)
    {
        using var leaf = TestPki.Leaf(Pki.Intermediate, "xn--mnchen-3ya.de", ["xn--mnchen-3ya.de", "*.xn--mnchen-3ya.de"], rsa: false).ToOssl();

        Assert.Equal(expected, leaf.MatchesHost(host));
    }

    /// <summary>
    /// Verifies that a host name that cannot be converted to punycode does not match instead of throwing.
    /// </summary>
    [Fact]
    public void MatchesHost_InvalidInternationalisedName_DoesNotMatch()
    {
        using var leaf = Pki.Leaf.ToOssl();

        // Longer than the 63 characters a label may have once converted to punycode: IdnMapping rejects it.
        Assert.False(leaf.MatchesHost(new string('ü', 70) + ".example.test"));
    }

    /// <summary>
    /// Verifies that text without a certificate, or a certificate block with invalid content, is rejected.
    /// </summary>
    [Fact]
    public void FromPem_RejectsGarbage()
    {
        Assert.Throws<FormatException>(() => OsslCertificate.FromPem("hello"));
        Assert.ThrowsAny<Exception>(() => OsslCertificate.FromPem("-----BEGIN CERTIFICATE-----\nQUJDREVG\n-----END CERTIFICATE-----"));
    }

    /// <summary>
    /// Verifies that dates before, during, near the end of and after the validity period are classified correctly.
    /// </summary>
    [Fact]
    public void Validity_ClassifiesDates()
    {
        using var leaf = Pki.Leaf.ToOssl();
        var info = leaf.Info;

        Assert.Equal(ValidityState.Valid, info.GetValidity(DateTimeOffset.UtcNow));
        Assert.Equal(ValidityState.ExpiringSoon, info.GetValidity(info.NotAfter.AddDays(-5)));
        Assert.Equal(ValidityState.Expired, info.GetValidity(info.NotAfter.AddDays(1)));
        Assert.Equal(ValidityState.NotYetValid, info.GetValidity(info.NotBefore.AddDays(-1)));
    }

    /// <summary>
    /// Verifies that one DNS entry containing text that looks like a second entry is read, and displayed, as one name.
    /// </summary>
    [Fact]
    public void Info_DnsNameContainingASeparator_StaysOneName()
    {
        const string crafted = "evil.test, DNS:www.bank.example";
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=evil.test", key, HashAlgorithmName.SHA256);
        // GeneralNames ::= SEQUENCE OF GeneralName, with one dNSName ([2] IA5String).
        var name = System.Text.Encoding.ASCII.GetBytes(crafted);
        request.CertificateExtensions.Add(new X509Extension("2.5.29.17", [0x30, (byte)(name.Length + 2), 0x82, (byte)name.Length, .. name], false));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var certificate = OsslCertificate.FromDer(created.RawData);

        Assert.Equal([crafted], certificate.Info.DnsNames);
        Assert.Equal(["DNS:" + crafted], certificate.Info.SubjectAlternativeNames);
        Assert.Equal($"\"{crafted}\"", GeneralNames.Display(certificate.Info.SubjectAlternativeNames[0]));
        Assert.False(certificate.MatchesHost("www.bank.example"));
    }

    /// <summary>Verifies how alternative names are displayed.</summary>
    [Theory]
    [InlineData("DNS:*.example.com", true, "*.example.com")]
    [InlineData("IP:2001:DB8:0:0:0:0:0:1", true, "IP:2001:DB8:0:0:0:0:0:1")]
    [InlineData("IP:192.0.2.1", false, "192.0.2.1")]
    [InlineData("DirName:CN = Other", true, "DirName:CN = Other")]
    [InlineData("DNS:a b", true, "\"a b\"")]
    [InlineData("DNS:a\n\"b", true, "\"a\\n\\\"b\"")]
    public void GeneralNames_Display(string entry, bool includeType, string expected) =>
        Assert.Equal(expected, GeneralNames.Display(entry, includeType));
}
