using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="InputParser"/>, which decodes the pasted certificate, chain and key inputs.</summary>
public class InputParserTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>
    /// Verifies that certificates from the certificate and chain boxes are combined in order and the key is read.
    /// </summary>
    [Fact]
    public void SeparateBoxes_AreCombinedInOrder()
    {
        using var input = InputParser.Parse(Pki.Leaf.CertPem, Pki.Intermediate.CertPem + Pki.Root.CertPem, Pki.Leaf.KeyPem, null);

        Assert.Empty(input.Findings);
        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, Pki.Root.Sha256], input.Certificates.Select(c => c.Sha256Fingerprint));
        Assert.NotNull(input.PrivateKey);
        Assert.False(input.KeyIsEncrypted);
    }

    /// <summary>Verifies that a key and certificates pasted together into one box are each classified.</summary>
    [Fact]
    public void EverythingInOneBox_IsClassified()
    {
        using var input = InputParser.Parse(Pki.Leaf.KeyPem + Pki.Intermediate.CertPem + Pki.Leaf.CertPem, null, null, null);

        Assert.Equal(2, input.Certificates.Count);
        Assert.NotNull(input.PrivateKey);
    }

    /// <summary>
    /// Verifies that an encrypted key reports a missing or wrong passphrase and opens with the correct one.
    /// </summary>
    [Fact]
    public void EncryptedKey_ReportsPassphraseRequirement()
    {
        var encrypted = ((RSA)Pki.Leaf.Key).ExportEncryptedPkcs8PrivateKeyPem("pw1234",
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 2048));

        using var missing = InputParser.Parse(Pki.Leaf.CertPem, null, encrypted, null);
        using var wrong = InputParser.Parse(Pki.Leaf.CertPem, null, encrypted, "bad");
        using var ok = InputParser.Parse(Pki.Leaf.CertPem, null, encrypted, "pw1234");

        Assert.True(missing.PassphraseRequired);
        Assert.Contains(missing.Findings, f => f.Code == FindingCode.PassphraseRequired && f.Title.Contains("encrypted"));
        Assert.Contains(wrong.Findings, f => f.Code == FindingCode.PassphraseRequired && f.Title.Contains("Wrong"));
        Assert.NotNull(ok.PrivateKey);
        Assert.True(ok.KeyIsEncrypted);
        Assert.Empty(ok.Findings);
    }

    /// <summary>Verifies that non-PEM text and a truncated PEM block are both reported as parse errors.</summary>
    [Fact]
    public void Garbage_And_TruncatedInput_AreReported()
    {
        var truncated = Pki.Leaf.CertPem[..200];

        using var input = InputParser.Parse("not a certificate", truncated, null, null);

        Assert.Contains(input.Findings, f => f.Code == FindingCode.InputParseError && f.Title.StartsWith("Certificate:", StringComparison.Ordinal));
        Assert.Contains(input.Findings, f => f.Code == FindingCode.InputParseError && f.Title.Contains("incomplete"));
        Assert.Empty(input.Certificates);
    }

    /// <summary>Verifies that a certificate whose base64 content is damaged is reported as a parse error.</summary>
    [Fact]
    public void CorruptCertificate_IsReported()
    {
        var pem = Pki.Leaf.CertPem;
        var lines = pem.Split('\n');
        lines[3] = new string('A', lines[3].Length);
        var corrupt = string.Join('\n', lines);

        using var input = InputParser.Parse(corrupt, null, null, null);

        Assert.Contains(input.Findings, f => f.Code == FindingCode.InputParseError);
    }

    /// <summary>
    /// Verifies that a CSR is noted as ignored, a second key is flagged and the first key is the one used.
    /// </summary>
    [Fact]
    public void CsrAndMultipleKeys_AreNoted()
    {
        using var other = OsslPrivateKey.Generate(KeyAlgorithm.EcdsaP256);
        var csr = Generation.CsrGenerator.Generate(new Generation.CsrRequest { CommonName = "x.example.test", KeyAlgorithm = KeyAlgorithm.EcdsaP256 });

        using var input = InputParser.Parse(Pki.Leaf.CertPem + csr.CsrPem, null, Pki.Leaf.KeyPem + other.ToPem(), null);

        Assert.Contains(input.Findings, f => f.Code == FindingCode.InputIgnored && f.Severity == Severity.Info);
        Assert.Contains(input.Findings, f => f.Code == FindingCode.MultipleKeys);
        using var leaf = Pki.Leaf.ToOssl();
        Assert.True(leaf.MatchesPrivateKey(input.PrivateKey!));
    }

    /// <summary>Verifies that a PEM PKCS#7 bundle in the chain box is expanded into its certificates.</summary>
    [Fact]
    public void Pkcs7Bundle_IsExpanded()
    {
        var collection = new X509Certificate2Collection { Pki.Intermediate.Certificate, Pki.Root.Certificate };
        var p7b = collection.Export(X509ContentType.Pkcs7)!;
        var pem = PemParser.ToPem("PKCS7", p7b);

        using var input = InputParser.Parse(Pki.Leaf.CertPem, pem, null, null);

        Assert.Equal(3, input.Certificates.Count);
        Assert.Contains(input.Certificates, c => c.Sha256Fingerprint == Pki.Root.Sha256);
    }

    /// <summary>
    /// Verifies that <see cref="Pkcs7Certificates"/> reads a DER bundle and does not treat a lone certificate as one.
    /// </summary>
    [Fact]
    public void Pkcs7Certificates_ReadsDerBundles()
    {
        var collection = new X509Certificate2Collection { Pki.Intermediate.Certificate, Pki.Root.Certificate };
        var p7b = collection.Export(X509ContentType.Pkcs7)!;

        var certificates = Pkcs7Certificates.Load(p7b);

        Assert.Equal(2, certificates.Count);
        Assert.False(Pkcs7Certificates.TryExtract(Pki.Root.Certificate.RawData, out _));
    }
}
