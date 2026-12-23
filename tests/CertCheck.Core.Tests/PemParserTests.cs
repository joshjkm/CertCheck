using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="PemParser"/>, which extracts PEM blocks from free-form pasted text.</summary>
public class PemParserTests
{
    /// <summary>Verifies that every block is found and classified in order, ignoring text between blocks.</summary>
    [Fact]
    public void Parse_ClassifiesEveryBlockInOrder()
    {
        var pki = StandardPki.Instance;
        var text = $"subject=CN = www.example.test\n{pki.Leaf.CertPem}\nsome junk\n{pki.Intermediate.CertPem}{pki.Leaf.KeyPem}\n";

        var blocks = PemParser.Parse(text);

        Assert.Equal(3, blocks.Count);
        Assert.Equal(PemKind.Certificate, blocks[0].Kind);
        Assert.Equal(PemKind.Certificate, blocks[1].Kind);
        Assert.Equal(PemKind.PrivateKey, blocks[2].Kind);
        Assert.Equal([0, 1, 2], blocks.Select(b => b.Index));
    }

    /// <summary>
    /// Verifies that CRLF line endings, indentation and unwrapped base64 are repaired into canonical PEM.
    /// </summary>
    [Fact]
    public void Parse_RepairsCrLfIndentationAndUnwrappedBase64()
    {
        var pem = StandardPki.Instance.Leaf.CertPem;
        var body = string.Concat(pem.Split('\n').Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal)));
        var mangled = "   -----BEGIN CERTIFICATE-----\r\n" + "\t" + body + "  \r\n   -----END CERTIFICATE-----   ";

        var block = Assert.Single(PemParser.Parse(mangled));

        Assert.Equal(pem.Replace("\r\n", "\n"), block.Pem);
        using var certificate = OsslCertificate.FromPemBlock(block);
        Assert.Equal("www.example.test", certificate.Info.CommonName);
    }

    /// <summary>
    /// Verifies that blocks are classified by label, including a traditional encrypted RSA key and an unknown label.
    /// </summary>
    [Fact]
    public void Parse_DetectsKindsByLabel()
    {
        const string text = """
            -----BEGIN ENCRYPTED PRIVATE KEY-----
            AAAA
            -----END ENCRYPTED PRIVATE KEY-----
            -----BEGIN RSA PRIVATE KEY-----
            Proc-Type: 4,ENCRYPTED
            DEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF

            AAAA
            -----END RSA PRIVATE KEY-----
            -----BEGIN CERTIFICATE REQUEST-----
            AAAA
            -----END CERTIFICATE REQUEST-----
            -----BEGIN PKCS7-----
            AAAA
            -----END PKCS7-----
            -----BEGIN DH PARAMETERS-----
            AAAA
            -----END DH PARAMETERS-----
            """;

        var kinds = PemParser.Parse(text).Select(b => b.Kind).ToList();

        Assert.Equal([PemKind.EncryptedPrivateKey, PemKind.EncryptedPrivateKey, PemKind.CertificateRequest, PemKind.Pkcs7, PemKind.Other], kinds);
    }

    /// <summary>
    /// Verifies that the <c>Proc-Type</c> and <c>DEK-Info</c> headers of a traditional encrypted key are kept.
    /// </summary>
    [Fact]
    public void Parse_PreservesEncryptedKeyHeaders()
    {
        const string text = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nQUJD\n-----END RSA PRIVATE KEY-----";

        var block = Assert.Single(PemParser.Parse(text));

        Assert.Contains("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nQUJD\n", block.Pem);
    }

    /// <summary>Verifies that null, empty, whitespace-only and non-PEM text yield no blocks.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   \n  ")]
    [InlineData("no pem here")]
    public void Parse_ReturnsEmptyForNonPem(string? text) => Assert.Empty(PemParser.Parse(text));

    /// <summary>
    /// Verifies that a block cut off before its END line is detected with either LF or CR line endings.
    /// </summary>
    [Fact]
    public void HasUnterminatedBlock_DetectsTruncatedPaste()
    {
        var pem = StandardPki.Instance.Leaf.CertPem;
        var truncated = pem[..(pem.Length / 2)];

        Assert.True(PemParser.HasUnterminatedBlock(truncated));
        Assert.True(PemParser.HasUnterminatedBlock(truncated.Replace("\n", "\r")));
        Assert.False(PemParser.HasUnterminatedBlock(pem));
        Assert.False(PemParser.HasUnterminatedBlock(pem.Replace("\n", "\r")));
    }

    /// <summary>
    /// Verifies that a BEGIN line without an END line does not swallow the complete block that follows it.
    /// </summary>
    [Fact]
    public void Parse_UnclosedBlock_DoesNotSwallowTheNextBlock()
    {
        var pem = StandardPki.Instance.Leaf.CertPem;
        var text = "-----BEGIN CERTIFICATE-----\nAAAA\n" + pem;

        var block = Assert.Single(PemParser.Parse(text));

        Assert.Equal(pem, block.Pem);
        Assert.True(PemParser.HasUnterminatedBlock(text));
        using var certificate = OsslCertificate.FromPemBlock(block);
        Assert.Equal("www.example.test", certificate.Info.CommonName);
    }

    /// <summary>
    /// Verifies that an END line without its BEGIN line is detected, both before and after a complete block.
    /// </summary>
    [Fact]
    public void HasUnterminatedBlock_DetectsBlockWithoutItsBeginLine()
    {
        var pem = StandardPki.Instance.Leaf.CertPem;
        var text = "AAAA\n-----END CERTIFICATE-----\n" + pem;

        Assert.Equal(pem, Assert.Single(PemParser.Parse(text)).Pem);
        Assert.True(PemParser.HasUnterminatedBlock(text));
        Assert.True(PemParser.HasUnterminatedBlock(pem + "AAAA\n-----END CERTIFICATE-----\n"));
        Assert.False(PemParser.HasUnterminatedBlock(pem + pem));
    }

    /// <summary>Verifies that the base64 body is wrapped at 64 characters between the BEGIN and END lines.</summary>
    [Fact]
    public void ToPem_WrapsAt64Characters()
    {
        var pem = PemParser.ToPem("CERTIFICATE", new byte[100]);

        var lines = pem.TrimEnd('\n').Split('\n');
        Assert.Equal("-----BEGIN CERTIFICATE-----", lines[0]);
        Assert.Equal("-----END CERTIFICATE-----", lines[^1]);
        Assert.All(lines[1..^1], line => Assert.True(line.Length <= 64));
    }
}
