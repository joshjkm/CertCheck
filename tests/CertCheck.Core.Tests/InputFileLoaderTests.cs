using System.Security.Cryptography.X509Certificates;
using System.Text;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="InputFileLoader"/>, which normalizes certificate and key files to PEM.</summary>
public class InputFileLoaderTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>Verifies that PEM, DER and PKCS#7 certificate files and a PEM key file all load cleanly.</summary>
    [Fact]
    public void LoadsPemDerPkcs7AndKeys()
    {
        var p7b = new X509Certificate2Collection { Pki.Intermediate.Certificate, Pki.Root.Certificate }.Export(X509ContentType.Pkcs7)!;
        var files = new List<(string, byte[])>
        {
            ("site.crt", Encoding.ASCII.GetBytes(Pki.Leaf.CertPem)),
            ("site.key", Encoding.ASCII.GetBytes(Pki.Leaf.KeyPem)),
            ("root.cer", Pki.Root.Certificate.RawData),
            ("bundle.p7b", p7b),
        };

        var loaded = InputFileLoader.Load(files);

        Assert.Equal(4, loaded.CertificatePems.Count);
        Assert.Single(loaded.KeyPems);
        Assert.Empty(loaded.Messages);
        using var first = OsslCertificate.FromPem(loaded.CertificatePems[0]);
        Assert.Equal(Pki.Leaf.Sha256, first.Sha256Fingerprint);
    }

    /// <summary>Verifies that PFX, text and unrecognized binary files each produce an explanatory message.</summary>
    [Fact]
    public void ExplainsUnsupportedFiles()
    {
        var loaded = InputFileLoader.Load([("site.pfx", new byte[] { 1, 2, 3 }), ("notes.txt", Encoding.ASCII.GetBytes("hello")), ("junk.bin", new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 })]);

        Assert.Empty(loaded.CertificatePems);
        Assert.Equal(3, loaded.Messages.Count);
        Assert.Contains(loaded.Messages, m => m.StartsWith("site.pfx"));
    }
}
