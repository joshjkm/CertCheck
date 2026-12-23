using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Pfx;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="PfxBuilder"/> and <see cref="CertificateExporter"/>, which build, read and save PFX files.
/// </summary>
public sealed class PfxTests : IDisposable
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>Unique temporary output folder for this test instance, deleted by <see cref="Dispose"/>.</summary>
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "certcheck-tests", Guid.NewGuid().ToString("N"));

    /// <summary>
    /// Builds a PFX request for the given certificate, key and chain with a fixed password and friendly name.
    /// </summary>
    private static PfxRequest Request(OsslCertificate leaf, OsslPrivateKey key, IReadOnlyList<OsslCertificate> chain,
        PfxCompatibility compatibility = PfxCompatibility.Modern) => new()
    {
        Certificate = leaf,
        PrivateKey = key,
        Chain = chain,
        Password = "Pfx-Passw0rd!",
        FriendlyName = "www.example.test (CertCheck)",
        Compatibility = compatibility,
    };

    /// <summary>
    /// Verifies that OpenSSL reads back a PFX in either compatibility mode, with the matching key and the whole chain.
    /// </summary>
    [Theory]
    [InlineData(PfxCompatibility.Modern)]
    [InlineData(PfxCompatibility.Legacy)]
    public void Build_ProducesPfxThatOpenSslReadsBack(PfxCompatibility compatibility)
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var key = Pki.Leaf.ToOsslKey();
        using var intermediate = Pki.Intermediate.ToOssl();
        using var root = Pki.Root.ToOssl();

        var pfx = PfxBuilder.Build(Request(leaf, key, [intermediate, root], compatibility));
        var contents = PfxBuilder.Read(pfx, "Pfx-Passw0rd!");

        Assert.True(contents.KeyMatchesCertificate);
        Assert.Equal(Pki.Leaf.Sha256, contents.Certificate!.Sha256Fingerprint);
        Assert.Equal(2, contents.CaCertificates.Count);
        Assert.Equal(key.Details.PublicKeySha256, contents.Key!.PublicKeySha256);
    }

    /// <summary>
    /// Verifies that .NET imports a PFX in either compatibility mode, with the private key attached to the leaf.
    /// </summary>
    [Theory]
    [InlineData(PfxCompatibility.Modern)]
    [InlineData(PfxCompatibility.Legacy)]
    public void Build_ProducesPfxThatDotNetAndTheOsCanImport(PfxCompatibility compatibility)
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var key = Pki.Leaf.ToOsslKey();
        using var intermediate = Pki.Intermediate.ToOssl();

        var pfx = PfxBuilder.Build(Request(leaf, key, [intermediate], compatibility));
        var collection = X509CertificateLoader.LoadPkcs12Collection(pfx, "Pfx-Passw0rd!");

        Assert.Equal(2, collection.Count);
        var withKey = Assert.Single(collection, c => c.HasPrivateKey);
        Assert.Equal(Pki.Leaf.Certificate.Thumbprint, withKey.Thumbprint);
        Assert.Contains(collection, c => c.Thumbprint == Pki.Intermediate.Certificate.Thumbprint);
        foreach (var certificate in collection)
        {
            certificate.Dispose();
        }
    }

    /// <summary>
    /// Verifies the iteration count of both key derivations (key and certificates) and the MAC: high for the modern
    /// profile, OpenSSL's old default for systems that need the legacy one.
    /// </summary>
    [Theory]
    [InlineData(PfxCompatibility.Modern, new byte[] { 0x02, 0x03, 0x01, 0x86, 0xA0 })] // INTEGER 100000
    [InlineData(PfxCompatibility.Legacy, new byte[] { 0x02, 0x02, 0x08, 0x00 })] // INTEGER 2048
    public void Build_UsesTheIterationCountOfTheProfile(PfxCompatibility compatibility, byte[] iterations)
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var key = Pki.Leaf.ToOsslKey();

        var pfx = PfxBuilder.Build(Request(leaf, key, [], compatibility));

        Assert.Equal(3, pfx.AsSpan().Count(iterations));
    }

    /// <summary>
    /// Verifies that reading a PFX with the wrong password throws <see cref="PassphraseRequiredException"/>.
    /// </summary>
    [Fact]
    public void Read_WithWrongPassword_Throws()
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var key = Pki.Leaf.ToOsslKey();
        var pfx = PfxBuilder.Build(Request(leaf, key, []));

        Assert.Throws<PassphraseRequiredException>(() => PfxBuilder.Read(pfx, "wrong"));
    }

    /// <summary>Verifies that building a PFX from a certificate and a key that does not belong to it throws.</summary>
    [Fact]
    public void Build_RefusesMismatchedKey()
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var wrongKey = Pki.OtherLeaf.ToOsslKey();

        Assert.Throws<InvalidOperationException>(() => PfxBuilder.Build(Request(leaf, wrongKey, [])));
    }

    /// <summary>
    /// Verifies that exported PFX and PEM files are named consistently and never overwritten, with the leaf first in
    /// the full chain.
    /// </summary>
    [Fact]
    public void Export_WritesConsistentlyNamedFilesWithoutOverwriting()
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var key = Pki.Leaf.ToOsslKey();
        using var intermediate = Pki.Intermediate.ToOssl();
        var time = new DateTime(2026, 11, 17, 9, 30, 15);
        var request = new ExportRequest { Pfx = Request(leaf, key, [intermediate]), OutputFolder = _folder, WritePemFiles = true, LocalTime = time };

        var first = CertificateExporter.Export(request);
        var second = CertificateExporter.Export(request);

        var expectedFolder = _folder;
        Assert.Equal(expectedFolder, first.Folder);
        Assert.Equal(Path.Combine(expectedFolder, "www.example.test_2026-11-17_093015.pfx"), first.PfxPath);
        Assert.Equal(
            ["www.example.test_2026-11-17_093015.chain.pem", "www.example.test_2026-11-17_093015.crt",
             "www.example.test_2026-11-17_093015.fullchain.pem", "www.example.test_2026-11-17_093015.pfx"],
            first.AllFiles.Select(Path.GetFileName).Order());
        Assert.Equal(Path.Combine(expectedFolder, "www.example.test_2026-11-17_093015-2.pfx"), second.PfxPath);

        var fullChain = File.ReadAllText(Path.Combine(expectedFolder, "www.example.test_2026-11-17_093015.fullchain.pem"));
        var blocks = PemParser.Parse(fullChain);
        Assert.Equal(2, blocks.Count);
        using var first0 = OsslCertificate.FromPemBlock(blocks[0]);
        Assert.Equal(Pki.Leaf.Sha256, first0.Sha256Fingerprint);
        Assert.True(first.Verified.KeyMatchesCertificate);
    }

    /// <summary>Deletes the temporary output folder.</summary>
    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }
}
