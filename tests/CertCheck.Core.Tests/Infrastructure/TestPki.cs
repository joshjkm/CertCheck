using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CertCheck.Core.Tests.Infrastructure;

/// <summary>A certificate and its private key, created with .NET's own cryptography (independent of OpenSSL).</summary>
/// <param name="certificate">The certificate.</param>
/// <param name="key">The certificate's private key (RSA or ECDSA).</param>
public sealed class TestCert(X509Certificate2 certificate, AsymmetricAlgorithm key)
{
    /// <summary>Gets the certificate.</summary>
    public X509Certificate2 Certificate { get; } = certificate;

    /// <summary>Gets the certificate's private key (RSA or ECDSA).</summary>
    public AsymmetricAlgorithm Key { get; } = key;

    /// <summary>Gets the certificate in PEM form, ending with a newline.</summary>
    public string CertPem => Certificate.ExportCertificatePem() + "\n";

    /// <summary>Gets the private key as unencrypted PKCS #8 PEM.</summary>
    public string KeyPem => Key switch
    {
        RSA rsa => rsa.ExportPkcs8PrivateKeyPem(),
        ECDsa ec => ec.ExportPkcs8PrivateKeyPem(),
        _ => throw new NotSupportedException(),
    };

    /// <summary>Gets the certificate's subject distinguished name.</summary>
    public string Subject => Certificate.Subject;

    /// <summary>Gets the certificate's SHA-256 fingerprint as colon-separated pairs of uppercase hex digits.</summary>
    public string Sha256 => string.Join(":", Convert.ToHexString(Certificate.GetCertHash(HashAlgorithmName.SHA256)).Chunk(2).Select(c => new string(c)));

    /// <summary>Loads the certificate into OpenSSL.</summary>
    /// <returns>A new OpenSSL certificate, which the caller disposes.</returns>
    public OsslCertificate ToOssl() => OsslCertificate.FromPem(CertPem);

    /// <summary>Loads the private key into OpenSSL.</summary>
    /// <returns>A new OpenSSL private key, which the caller disposes.</returns>
    public OsslPrivateKey ToOsslKey() => OsslPrivateKey.FromPem(KeyPem);
}

/// <summary>Builds throw-away PKI hierarchies for tests.</summary>
public static class TestPki
{
    /// <summary>The default start of validity of test CAs: 2000-01-01 UTC.</summary>
    public static readonly DateTimeOffset LongAgo = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    /// <summary>The default end of validity of test CAs: 2099-12-31 UTC.</summary>
    public static readonly DateTimeOffset FarFuture = new(2099, 12, 31, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Creates a self-signed root CA certificate that may sign certificates and CRLs.</summary>
    /// <param name="commonName">The subject common name; the organization is always "CertCheck Test".</param>
    /// <param name="rsa">true for an RSA 2048 key, false for ECDSA P-256.</param>
    /// <param name="notBefore">The start of validity (default <see cref="LongAgo"/>).</param>
    /// <param name="notAfter">The end of validity (default <see cref="FarFuture"/>).</param>
    /// <param name="reuseKey">A key to use instead of a new one, e.g. to re-issue a root with the same key.</param>
    /// <param name="pathLength">The basic constraints path length limit, or null for none.</param>
    /// <returns>The root with its key.</returns>
    public static TestCert Root(string commonName, bool rsa = false, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null,
        AsymmetricAlgorithm? reuseKey = null, int? pathLength = null)
    {
        var key = reuseKey ?? CreateKey(rsa);
        var request = CreateRequest($"CN={commonName}, O=CertCheck Test", key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, pathLength is not null, pathLength ?? 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var certificate = request.CreateSelfSigned(notBefore ?? LongAgo, notAfter ?? FarFuture);
        return new TestCert(certificate, key);
    }

    /// <summary>
    /// Creates a certificate issued by <paramref name="issuer"/>: by default an intermediate CA, valid from a day after
    /// <see cref="LongAgo"/> to a day before <see cref="FarFuture"/>.
    /// </summary>
    /// <param name="issuer">The issuing CA.</param>
    /// <param name="commonName">The subject common name; the organization is always "CertCheck Test".</param>
    /// <param name="caIssuersUrl">The CA Issuers URL for the authority information access extension, or null.</param>
    /// <param name="isCa">false to make an end-entity certificate (digital signature only) instead of a CA.</param>
    /// <param name="rsa">true for an RSA 2048 key, false for ECDSA P-256.</param>
    /// <param name="notBefore">The start of validity.</param>
    /// <param name="notAfter">The end of validity.</param>
    /// <param name="reuseKey">A key to use instead of a new one, e.g. to cross-sign an existing CA.</param>
    /// <param name="ocspUrl">The OCSP responder URL for the authority information access extension, or null.</param>
    /// <param name="crlUrl">The CRL distribution point URL, or null.</param>
    /// <param name="pathLength">The basic constraints path length limit, or null for none; only used for a CA.</param>
    /// <returns>The certificate with its key.</returns>
    public static TestCert Intermediate(TestCert issuer, string commonName, string? caIssuersUrl = null, bool isCa = true,
        bool rsa = false, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, AsymmetricAlgorithm? reuseKey = null,
        string? ocspUrl = null, string? crlUrl = null, int? pathLength = null)
    {
        var key = reuseKey ?? CreateKey(rsa);
        var request = CreateRequest($"CN={commonName}, O=CertCheck Test", key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, isCa && pathLength is not null, pathLength ?? 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            isCa ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature : X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer.Certificate, true, false));
        if (caIssuersUrl is not null || ocspUrl is not null)
        {
            request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
                ocspUrl is null ? null : [ocspUrl], caIssuersUrl is null ? null : [caIssuersUrl]));
        }

        AddRevocationPointers(request, crlUrl, null);
        return Issue(issuer, request, key, notBefore ?? LongAgo.AddDays(1), notAfter ?? FarFuture.AddDays(-1));
    }

    /// <summary>
    /// Creates an end-entity certificate issued by <paramref name="issuer"/>, by default a TLS server certificate valid
    /// from 10 days ago until a year from now.
    /// </summary>
    /// <param name="issuer">The issuing CA.</param>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="dnsNames">
    /// The DNS names in the subject alternative name extension (default: <paramref name="commonName"/>).
    /// </param>
    /// <param name="ipAddresses">The IP addresses in the subject alternative name extension.</param>
    /// <param name="rsa">true (the default) for an RSA 2048 key, false for ECDSA P-256.</param>
    /// <param name="notBefore">The start of validity.</param>
    /// <param name="notAfter">The end of validity.</param>
    /// <param name="serverAuth">
    /// true for the server authentication extended key usage, false for client authentication.
    /// </param>
    /// <param name="caIssuersUrl">
    /// The CA Issuers URL, or null. When this or <paramref name="ocspUrl"/> is set, the authority information access
    /// extension is added, with <c>http://ocsp.test.invalid</c> as the OCSP URL if <paramref name="ocspUrl"/> is null.
    /// </param>
    /// <param name="includeSan">false to leave out the subject alternative name extension.</param>
    /// <param name="ocspUrl">The OCSP responder URL, or null.</param>
    /// <param name="crlUrl">The CRL distribution point URL, or null.</param>
    /// <param name="deltaCrlUrl">The freshest CRL (delta CRL) URL, or null.</param>
    /// <returns>The certificate with its key.</returns>
    public static TestCert Leaf(TestCert issuer, string commonName, string[]? dnsNames = null, string[]? ipAddresses = null,
        bool rsa = true, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, bool serverAuth = true,
        string? caIssuersUrl = null, bool includeSan = true, string? ocspUrl = null, string? crlUrl = null, string? deltaCrlUrl = null)
    {
        var key = CreateKey(rsa);
        var request = CreateRequest($"CN={commonName}, O=CertCheck Test, C=US", key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | (rsa ? X509KeyUsageFlags.KeyEncipherment : 0), true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(serverAuth ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.4")], false));
        if (includeSan)
        {
            var san = new SubjectAlternativeNameBuilder();
            foreach (var dns in dnsNames ?? [commonName])
            {
                san.AddDnsName(dns);
            }

            foreach (var ip in ipAddresses ?? [])
            {
                san.AddIpAddress(System.Net.IPAddress.Parse(ip));
            }

            request.CertificateExtensions.Add(san.Build());
        }

        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer.Certificate, true, false));
        if (caIssuersUrl is not null || ocspUrl is not null)
        {
            request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
                [ocspUrl ?? "http://ocsp.test.invalid"], caIssuersUrl is null ? null : [caIssuersUrl]));
        }

        AddRevocationPointers(request, crlUrl, deltaCrlUrl);
        var now = DateTimeOffset.UtcNow;
        return Issue(issuer, request, key, notBefore ?? now.AddDays(-10), notAfter ?? now.AddDays(365));
    }

    /// <summary>
    /// Creates a delegated OCSP responder certificate (RFC 6960 §4.2.2.2) issued by <paramref name="issuer"/>, with the
    /// id-pkix-ocsp-nocheck extension, valid from a day ago for 30 days.
    /// </summary>
    /// <param name="issuer">The CA whose OCSP responses the certificate signs.</param>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="ocspSigningEku">
    /// false to give it the server authentication extended key usage instead of OCSP signing, so it isn't authorized
    /// to sign responses.
    /// </param>
    /// <returns>The responder certificate with its ECDSA P-256 key.</returns>
    public static TestCert OcspSigner(TestCert issuer, string commonName = "CertCheck Test OCSP Responder", bool ocspSigningEku = true)
    {
        var key = CreateKey(false);
        var request = CreateRequest($"CN={commonName}, O=CertCheck Test", key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(ocspSigningEku ? "1.3.6.1.5.5.7.3.9" : "1.3.6.1.5.5.7.3.1")], false));
        request.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.48.1.5", [0x05, 0x00], false)); // id-pkix-ocsp-nocheck
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer.Certificate, true, false));
        var now = DateTimeOffset.UtcNow;
        return Issue(issuer, request, key, now.AddDays(-1), now.AddDays(30));
    }

    /// <summary>Adds the CRL distribution points and freshest CRL extensions for the URLs that are set.</summary>
    private static void AddRevocationPointers(CertificateRequest request, string? crlUrl, string? deltaCrlUrl)
    {
        if (crlUrl is not null)
        {
            request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crlUrl]));
        }

        if (deltaCrlUrl is not null)
        {
            // The freshest CRL extension (RFC 5280 §4.2.1.15) has the same syntax as CRL distribution points.
            var points = CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([deltaCrlUrl]);
            request.CertificateExtensions.Add(new X509Extension("2.5.29.46", points.RawData, false));
        }
    }

    /// <summary>
    /// Creates a self-signed ECDSA server certificate with <paramref name="commonName"/> as its only DNS name, like
    /// <c>openssl req -x509</c> makes, valid from a day ago for 90 days.
    /// </summary>
    /// <param name="commonName">The subject common name and DNS name.</param>
    /// <returns>The certificate with its key.</returns>
    public static TestCert SelfSignedLeaf(string commonName)
    {
        var key = CreateKey(false);
        var request = CreateRequest($"CN={commonName}", key);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(commonName);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        var now = DateTimeOffset.UtcNow;
        return new TestCert(request.CreateSelfSigned(now.AddDays(-1), now.AddDays(90)), key);
    }

    /// <summary>
    /// Signs <paramref name="request"/> with the issuer's key, using a random 16-byte serial number, and attaches
    /// <paramref name="key"/> to the result.
    /// </summary>
    private static TestCert Issue(TestCert issuer, CertificateRequest request, AsymmetricAlgorithm key, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        var serial = RandomNumberGenerator.GetBytes(16);
        // Positive (top bit clear) and without a leading zero byte, so the serial number stays 16 bytes in DER.
        serial[0] &= 0x7F;
        serial[0] |= 0x01;
        // The generator overload skips .NET's issuer sanity checks so tests can build deliberately broken chains.
        var generator = issuer.Key switch
        {
            RSA rsaIssuer => X509SignatureGenerator.CreateForRSA(rsaIssuer, RSASignaturePadding.Pkcs1),
            ECDsa ecIssuer => X509SignatureGenerator.CreateForECDsa(ecIssuer),
            _ => throw new NotSupportedException(),
        };
        using var issued = request.Create(issuer.Certificate.SubjectName, generator, notBefore, notAfter, serial);
        var withKey = key switch
        {
            RSA rsa => issued.CopyWithPrivateKey(rsa),
            ECDsa ec => issued.CopyWithPrivateKey(ec),
            _ => throw new NotSupportedException(),
        };
        return new TestCert(withKey, key);
    }

    /// <summary>Creates a request for <paramref name="subject"/>, signed with SHA-256 (PKCS #1 v1.5 for RSA).</summary>
    private static CertificateRequest CreateRequest(string subject, AsymmetricAlgorithm key) => key switch
    {
        RSA rsa => new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        ECDsa ec => new CertificateRequest(subject, ec, HashAlgorithmName.SHA256),
        _ => throw new NotSupportedException(),
    };

    /// <summary>Creates an RSA 2048 or an ECDSA P-256 key.</summary>
    private static AsymmetricAlgorithm CreateKey(bool rsa) => rsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);
}

/// <summary>
/// The standard hierarchy shared by many tests: root, intermediate and leaf (www.example.test). It is created once
/// because RSA key generation is slow.
/// </summary>
public sealed class StandardPki
{
    private static readonly Lazy<StandardPki> LazyInstance = new(() => new StandardPki());

    /// <summary>Initializes a new instance of the <see cref="StandardPki"/> class, creating its certificates.</summary>
    private StandardPki()
    {
        Root = TestPki.Root("CertCheck Test Root CA");
        Intermediate = TestPki.Intermediate(Root, "CertCheck Test Issuing CA", caIssuersUrl: "http://aia.test.invalid/root.crt");
        Leaf = TestPki.Leaf(Intermediate, "www.example.test", ["www.example.test", "example.test", "*.api.example.test"],
            ["127.0.0.1"], caIssuersUrl: "http://aia.test.invalid/issuing.crt");
        OtherLeaf = TestPki.Leaf(Intermediate, "other.example.test", rsa: false);
    }

    /// <summary>Gets the shared hierarchy, created on first use.</summary>
    public static StandardPki Instance => LazyInstance.Value;

    /// <summary>Gets the self-signed root CA.</summary>
    public TestCert Root { get; }
    /// <summary>Gets the issuing CA, signed by <see cref="Root"/>, whose CA Issuers URL points at the root.</summary>
    public TestCert Intermediate { get; }
    /// <summary>
    /// Gets the RSA server certificate for www.example.test, example.test, *.api.example.test and 127.0.0.1, issued by
    /// <see cref="Intermediate"/>.
    /// </summary>
    public TestCert Leaf { get; }
    /// <summary>Gets an ECDSA certificate for other.example.test, issued by <see cref="Intermediate"/>.</summary>
    public TestCert OtherLeaf { get; }

    /// <summary>Creates a trust store holding only <see cref="Root"/>.</summary>
    /// <returns>A new trust store.</returns>
    public InMemoryTrustStore TrustStore() => new([Root.ToOssl()], "Test trust store");
}
