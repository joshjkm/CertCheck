using System.Formats.Asn1;
using System.Security.Cryptography;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="OsslPrivateKey"/>: loading, generating, exporting and matching private keys.</summary>
public class PrivateKeyTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>
    /// Verifies that a PKCS#8 RSA key matches its own certificate only and reports the same public key hashes.
    /// </summary>
    [Fact]
    public void Pkcs8RsaKey_MatchesItsCertificateOnly()
    {
        using var key = Pki.Leaf.ToOsslKey();
        using var leaf = Pki.Leaf.ToOssl();
        using var other = Pki.OtherLeaf.ToOssl();

        Assert.True(leaf.MatchesPrivateKey(key));
        Assert.False(other.MatchesPrivateKey(key));
        Assert.Equal(leaf.Info.PublicKey.ModulusMd5, key.Details.ModulusMd5);
        Assert.Equal(leaf.Info.PublicKey.PublicKeySha256, key.Details.PublicKeySha256);
        Assert.True(key.CheckConsistency());
    }

    /// <summary>
    /// Verifies that traditional (PKCS#1 RSA and SEC 1 EC) private keys load and match their certificates.
    /// </summary>
    [Fact]
    public void TraditionalRsaAndEcKeys_AreSupported()
    {
        var rsaPem = ((RSA)Pki.Leaf.Key).ExportRSAPrivateKeyPem();
        var ecPem = ((ECDsa)Pki.OtherLeaf.Key).ExportECPrivateKeyPem();

        using var rsa = OsslPrivateKey.FromPem(rsaPem);
        using var ec = OsslPrivateKey.FromPem(ecPem);
        using var leaf = Pki.Leaf.ToOssl();
        using var otherLeaf = Pki.OtherLeaf.ToOssl();

        Assert.True(leaf.MatchesPrivateKey(rsa));
        Assert.True(otherLeaf.MatchesPrivateKey(ec));
        Assert.Equal("EC", ec.Details.Algorithm);
        Assert.Equal("P-256", ec.Details.CurveName);
    }

    /// <summary>
    /// Verifies that an encrypted PKCS#8 key reports whether a passphrase was supplied and opens with the correct one.
    /// </summary>
    [Fact]
    public void EncryptedPkcs8_RequiresCorrectPassphrase()
    {
        var pem = ((RSA)Pki.Leaf.Key).ExportEncryptedPkcs8PrivateKeyPem("s3cret!",
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 10_000));

        var missing = Assert.Throws<PassphraseRequiredException>(() => OsslPrivateKey.FromPem(pem));
        var wrong = Assert.Throws<PassphraseRequiredException>(() => OsslPrivateKey.FromPem(pem, "nope"));
        using var key = OsslPrivateKey.FromPem(pem, "s3cret!");
        using var leaf = Pki.Leaf.ToOssl();

        Assert.False(missing.PassphraseWasSupplied);
        Assert.True(wrong.PassphraseWasSupplied);
        Assert.True(leaf.MatchesPrivateKey(key));
    }

    /// <summary>
    /// Verifies that a key encrypted with a cipher OpenSSL doesn't have (old, such as DES and RC2, or unknown) is reported
    /// as such, not as a wrong passphrase.
    /// </summary>
    [Theory]
    [InlineData("1.2.840.113549.1.5.3")] // pbeWithMD5AndDES-CBC
    [InlineData("1.2.840.113549.1.12.1.6")] // pbeWithSHA1And40BitRC2-CBC
    [InlineData("1.2.3.4.5")]
    public void EncryptedPkcs8_UnsupportedCipher_IsNotCalledAWrongPassphrase(string scheme)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(scheme);
                using (writer.PushSequence())
                {
                    writer.WriteOctetString(new byte[8]);
                    writer.WriteInteger(2048);
                }
            }

            writer.WriteOctetString(new byte[64]);
        }

        AssertUnsupportedCipher(PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", writer.Encode()));
    }

    /// <summary>
    /// Verifies that a traditional key encrypted with an old or unknown cipher is reported as such, not as a wrong
    /// passphrase.
    /// </summary>
    [Theory]
    [InlineData("DES-CBC,0011223344556677")]
    [InlineData("NO-SUCH-CIPHER,0011223344556677")]
    public void EncryptedTraditionalKey_UnsupportedCipher_IsNotCalledAWrongPassphrase(string dekInfo) =>
        AssertUnsupportedCipher($"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: {dekInfo}\n\n" +
                                $"{Convert.ToBase64String(new byte[48])}\n-----END RSA PRIVATE KEY-----\n");

    /// <summary>
    /// Verifies that a traditional key with a supported cipher that the passphrase doesn't decrypt is still reported as a
    /// wrong passphrase.
    /// </summary>
    [Fact]
    public void EncryptedTraditionalKey_WrongPassphrase_IsReportedAsWrong()
    {
        var pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566770011223344556677\n\n" +
                  $"{Convert.ToBase64String(new byte[48])}\n-----END RSA PRIVATE KEY-----\n";

        Assert.True(Assert.Throws<PassphraseRequiredException>(() => OsslPrivateKey.FromPem(pem, "secret")).PassphraseWasSupplied);
    }

    /// <summary>Asserts that reading the key with a passphrase says its cipher isn't supported and how to convert it.</summary>
    private static void AssertUnsupportedCipher(string pem)
    {
        var error = Assert.Throws<FormatException>(() => OsslPrivateKey.FromPem(pem, "secret"));
        Assert.Contains("encrypted with a cipher", error.Message);
        Assert.Contains("openssl pkcs8", error.Message);

        using var input = InputParser.Parse(null, null, pem, "secret");
        Assert.False(input.PassphraseRequired);
        Assert.True(input.KeyIsEncrypted);
        var finding = Assert.Single(input.Findings);
        Assert.Equal(FindingCode.InputParseError, finding.Code);
        Assert.Contains("encrypted with a cipher", finding.Detail);
    }

    /// <summary>
    /// Verifies that every wrong passphrase is reported as one, also when the garbage it decrypts to has valid padding (about
    /// 1 in 256), so OpenSSL fails later with another error.
    /// </summary>
    [Fact]
    public void EncryptedPkcs8_AnyWrongPassphrase_IsReportedAsWrong()
    {
        var pem = ((ECDsa)Pki.OtherLeaf.Key).ExportEncryptedPkcs8PrivateKeyPem("right",
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1));

        for (var i = 0; i < 2000; i++)
        {
            Assert.Throws<PassphraseRequiredException>(() => OsslPrivateKey.FromPem(pem, $"wrong {i}"));
        }
    }

    /// <summary>
    /// Verifies that each key algorithm generates a consistent key of the expected type, size and curve.
    /// </summary>
    [Theory]
    [InlineData(KeyAlgorithm.Rsa2048, "RSA", 2048, null)]
    [InlineData(KeyAlgorithm.Rsa3072, "RSA", 3072, null)]
    [InlineData(KeyAlgorithm.EcdsaP256, "EC", 256, "P-256")]
    [InlineData(KeyAlgorithm.EcdsaP384, "EC", 384, "P-384")]
    public void Generate_CreatesRequestedKey(KeyAlgorithm algorithm, string type, int bits, string? curve)
    {
        using var key = OsslPrivateKey.Generate(algorithm);

        Assert.Equal(type, key.Details.Algorithm);
        Assert.Equal(bits, key.Details.Bits);
        Assert.Equal(curve, key.Details.CurveName);
        Assert.True(key.CheckConsistency());
    }

    /// <summary>
    /// Verifies that plain and encrypted PEM exports read back as the same key, in both OpenSSL and .NET.
    /// </summary>
    [Fact]
    public void ToPem_RoundTripsPlainAndEncrypted()
    {
        using var key = OsslPrivateKey.Generate(KeyAlgorithm.EcdsaP256);

        var plain = key.ToPem();
        var encrypted = key.ToPem("correct horse");

        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", plain);
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", encrypted);
        using var fromPlain = OsslPrivateKey.FromPem(plain);
        using var fromEncrypted = OsslPrivateKey.FromPem(encrypted, "correct horse");
        Assert.Equal(key.Details.PublicKeySha256, fromPlain.Details.PublicKeySha256);
        Assert.Equal(key.Details.PublicKeySha256, fromEncrypted.Details.PublicKeySha256);

        // .NET can read the OpenSSL output too.
        using var dotnet = ECDsa.Create();
        dotnet.ImportFromEncryptedPem(encrypted, "correct horse");
        Assert.Equal(key.Details.PublicKeySha256, Convert.ToHexStringLower(SHA256.HashData(dotnet.ExportSubjectPublicKeyInfo())));
    }

    /// <summary>Verifies that text without a private key, or a key block with invalid content, is rejected.</summary>
    [Fact]
    public void FromPem_RejectsMissingOrBrokenKeys()
    {
        Assert.Throws<FormatException>(() => OsslPrivateKey.FromPem(Pki.Leaf.CertPem));
        Assert.ThrowsAny<Exception>(() => OsslPrivateKey.FromPem("-----BEGIN PRIVATE KEY-----\nQUJDREVG\n-----END PRIVATE KEY-----"));
    }
}
