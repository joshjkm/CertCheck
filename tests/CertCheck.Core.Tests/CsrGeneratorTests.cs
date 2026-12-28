using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Generation;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="CsrGenerator"/>, which generates private keys and certificate signing requests (CSRs).
/// </summary>
public sealed class CsrGeneratorTests : IDisposable
{
    /// <summary>Unique temporary output folder for this test instance, deleted by <see cref="Dispose"/>.</summary>
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "certcheck-tests", Guid.NewGuid().ToString("N"));

    /// <summary>
    /// Builds a typical web server request whose SAN list repeats the common name and includes a two-line entry, a
    /// wildcard and an IP address.
    /// </summary>
    private static CsrRequest WebRequest(KeyAlgorithm algorithm = KeyAlgorithm.EcdsaP256, string? passphrase = null) => new()
    {
        CommonName = "www.example.com",
        SubjectAlternativeNames = ["example.com", "api.example.com\n*.apps.example.com", "10.1.2.3", "www.example.com"],
        Organization = "My Organization Example",
        OrganizationalUnit = "IT",
        Locality = "San Francisco",
        State = "California",
        Country = "us",
        KeyAlgorithm = algorithm,
        KeyPassphrase = passphrase,
    };

    /// <summary>Verifies that a complete, valid request has no validation problems.</summary>
    [Fact]
    public void Validate_AcceptsAGoodRequest() => Assert.Empty(CsrGenerator.Validate(WebRequest()));

    /// <summary>
    /// Verifies that a missing common name, a bad country code and malformed host names or IP addresses are reported.
    /// </summary>
    [Theory]
    [InlineData("", null, null, "Common Name is required")]
    [InlineData("www.example.com", "USA", null, "Country")]
    [InlineData("www.example.com", null, "bad_host!", "not a valid host name")]
    [InlineData("www.example.com", null, "foo..example.com", "not a valid host name")]
    [InlineData("www.example.com", null, "fe80::1%1", "zone index")]
    [InlineData("www.example.com", null, "IP:fe80::1%eth0", "zone index")]
    [InlineData("www.example.com", null, "IP:10.1", "not a valid IP address")]
    [InlineData("www.example.com", null, "IP:www.example.com", "not a valid IP address")]
    [InlineData("www.example.com", null, "10.1", "not a valid IP address")]
    [InlineData("www.example.com", null, "010.1.2.3", "not a valid IP address")]
    public void Validate_RejectsBadInput(string commonName, string? country, string? san, string expected)
    {
        var request = new CsrRequest { CommonName = commonName, Country = country, SubjectAlternativeNames = san is null ? [] : [san] };

        Assert.Contains(CsrGenerator.Validate(request), p => p.Contains(expected, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Verifies that the SAN list starts with the common name, splits multi-line entries and drops duplicates.
    /// </summary>
    [Fact]
    public void ResolveSans_NormalisesSplitsAndDeduplicates()
    {
        var sans = CsrGenerator.ResolveSans(WebRequest());

        Assert.Equal(
            ["DNS:www.example.com", "DNS:example.com", "DNS:api.example.com", "DNS:*.apps.example.com", "IP:10.1.2.3"],
            sans.Select(s => s.OpenSslValue));
    }

    /// <summary>
    /// Verifies that DNS names and IP addresses, with or without a type prefix, are parsed and normalized.
    /// </summary>
    [Theory]
    [InlineData("WWW.Example.com.", SanType.Dns, "www.example.com")]
    [InlineData("DNS:mail.example.com", SanType.Dns, "mail.example.com")]
    [InlineData("*.example.com", SanType.Dns, "*.example.com")]
    [InlineData("2001:db8::1", SanType.IpAddress, "2001:db8::1")]
    [InlineData("IP:192.168.1.10", SanType.IpAddress, "192.168.1.10")]
    public void TryParseSan_HandlesNamesAndAddresses(string input, SanType type, string value)
    {
        Assert.True(CsrGenerator.TryParseSan(input, out var entry, out _));
        Assert.Equal(type, entry!.Type);
        Assert.Equal(value, entry.Value);
    }

    /// <summary>
    /// Verifies that the generated CSR has a valid signature and the requested key, subject, SANs and key usages.
    /// </summary>
    [Theory]
    [InlineData(KeyAlgorithm.Rsa2048, "RSA", 2048)]
    [InlineData(KeyAlgorithm.EcdsaP384, "EC", 384)]
    public void Generate_ProducesValidCsrWithSans(KeyAlgorithm algorithm, string keyType, int bits)
    {
        var generated = CsrGenerator.Generate(WebRequest(algorithm));
        var info = generated.Info;

        Assert.True(info.SignatureValid);
        Assert.Equal(keyType, info.PublicKey.Algorithm);
        Assert.Equal(bits, info.PublicKey.Bits);
        Assert.Contains(new KeyValuePair<string, string>("CN", "www.example.com"), info.SubjectParts);
        Assert.Contains(new KeyValuePair<string, string>("C", "US"), info.SubjectParts);
        Assert.Contains(new KeyValuePair<string, string>("O", "My Organization Example"), info.SubjectParts);
        Assert.Equal(["DNS:www.example.com", "DNS:example.com", "DNS:api.example.com", "DNS:*.apps.example.com", "IP:10.1.2.3"], info.SubjectAlternativeNames);
        Assert.Contains("Server Authentication", info.ExtendedKeyUsage);
        Assert.Contains("Digital Signature", info.KeyUsage);
        Assert.Contains("sha256", info.SignatureAlgorithm, StringComparison.OrdinalIgnoreCase);

        using var key = OsslPrivateKey.FromPem(generated.PrivateKeyPem);
        Assert.Equal(key.Details.PublicKeySha256, info.PublicKey.PublicKeySha256);
    }

    /// <summary>Verifies that .NET can load the generated CSR and read its subject and SAN extension.</summary>
    [Fact]
    public void Generate_CsrIsReadableByDotNet()
    {
        var generated = CsrGenerator.Generate(WebRequest());

        var request = CertificateRequest.LoadSigningRequestPem(generated.CsrPem, HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

        Assert.Contains("CN=www.example.com", request.SubjectName.Name);
        var raw = Assert.Single(request.CertificateExtensions, e => e.Oid?.Value == "2.5.29.17");
        var san = new X509SubjectAlternativeNameExtension(raw.RawData);
        Assert.Equal(["www.example.com", "example.com", "api.example.com", "*.apps.example.com"], san.EnumerateDnsNames());
        Assert.Equal("10.1.2.3", Assert.Single(san.EnumerateIPAddresses()).ToString());
    }

    /// <summary>
    /// Verifies that the private key is written as encrypted PKCS#8 when a passphrase is given and opens only with it.
    /// </summary>
    [Fact]
    public void Generate_EncryptsKeyWhenPassphraseGiven()
    {
        var generated = CsrGenerator.Generate(WebRequest(passphrase: "Secr3t-pass"));

        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", generated.PrivateKeyPem);
        Assert.Throws<PassphraseRequiredException>(() => OsslPrivateKey.FromPem(generated.PrivateKeyPem));
        using var key = OsslPrivateKey.FromPem(generated.PrivateKeyPem, "Secr3t-pass");
        Assert.Equal(generated.Info.PublicKey.PublicKeySha256, key.Details.PublicKeySha256);
    }

    /// <summary>Verifies that generating from an invalid request throws <see cref="ArgumentException"/>.</summary>
    [Fact]
    public void Generate_RejectsInvalidRequest() =>
        Assert.Throws<ArgumentException>(() => CsrGenerator.Generate(new CsrRequest { CommonName = "" }));

    /// <summary>
    /// Verifies that an internationalized common name is written in its punycode form, the same as in the SANs, and that
    /// other names are kept as entered.
    /// </summary>
    [Theory]
    [InlineData("münchen.de", true, "xn--mnchen-3ya.de")]
    [InlineData("*.münchen.de", true, "*.xn--mnchen-3ya.de")]
    [InlineData("münchen.de", false, "xn--mnchen-3ya.de")]
    [InlineData("WWW.Example.com", true, "WWW.Example.com")]
    [InlineData("Müller", false, "Müller")]
    [InlineData("Müller GmbH", false, "Müller GmbH")]
    public void CommonName_IsWrittenAsCertificatesCarryIt(string commonName, bool inSans, string expected)
    {
        var request = new CsrRequest { CommonName = commonName, IncludeCommonNameInSans = inSans, KeyAlgorithm = KeyAlgorithm.EcdsaP256 };

        var generated = CsrGenerator.Generate(request);

        Assert.Contains(new KeyValuePair<string, string>("CN", expected), generated.Info.SubjectParts);
        Assert.Contains($"CN           = {expected}\n", CsrGenerator.BuildOpenSslConfig(generated, "idn").ReplaceLineEndings("\n"));
        if (inSans)
        {
            Assert.Equal(["DNS:" + expected.ToLowerInvariant()], generated.Info.SubjectAlternativeNames);
        }
    }

    /// <summary>Verifies that the length limit applies to the punycode form of the common name.</summary>
    [Fact]
    public void Validate_LimitsTheEncodedCommonName()
    {
        var name = $"{new string('ü', 30)}.{new string('ö', 30)}.de";

        Assert.Contains(CsrGenerator.Validate(new CsrRequest { CommonName = name }), p => p.Contains("64 characters or fewer in the form certificates carry it (xn--"));
    }

    /// <summary>
    /// Verifies that the OpenSSL config file describes the same subject, SANs, key type and extended key usage.
    /// </summary>
    [Fact]
    public void OpenSslConfig_DescribesTheSameRequest()
    {
        var generated = CsrGenerator.Generate(WebRequest(KeyAlgorithm.EcdsaP256));
        var config = CsrGenerator.BuildOpenSslConfig(generated, "www.example.com");

        Assert.Contains("CN           = www.example.com", config);
        Assert.Contains("DNS.4 = *.apps.example.com", config);
        Assert.Contains("IP.1 = 10.1.2.3", config);
        Assert.Contains("ec_paramgen_curve:P-256", config);
        Assert.Contains("extendedKeyUsage = serverAuth", config);
    }

    /// <summary>
    /// Verifies that special characters in subject values are escaped in the OpenSSL config but kept as-is in the CSR.
    /// </summary>
    [Fact]
    public void OpenSslConfig_EscapesSpecialCharactersInSubjectValues()
    {
        var generated = CsrGenerator.Generate(WebRequest() with { Organization = "A#1 $Co", OrganizationalUnit = """O'Brien "IT" \ Ops""" });
        var config = CsrGenerator.BuildOpenSslConfig(generated, "www.example.com");

        // Unescaped, '#' would start a comment and '$Co' would be read as a variable when openssl req uses the file.
        Assert.Contains("""O            = A\#1 \$Co""" + "\n", config.ReplaceLineEndings("\n"));
        Assert.Contains("""OU           = O\'Brien \"IT\" \\ Ops""" + "\n", config.ReplaceLineEndings("\n"));
        Assert.Contains(new KeyValuePair<string, string>("O", "A#1 $Co"), generated.Info.SubjectParts);
    }

    /// <summary>
    /// Verifies that the key, CSR, config and summary are saved directly in the output folder without overwriting, with
    /// an owner-only key on Unix.
    /// </summary>
    [Fact]
    public void Save_WritesOrganizedFilesAndNeverOverwrites()
    {
        var generated = CsrGenerator.Generate(WebRequest() with { CommonName = "*.example.com" });
        var time = new DateTime(2026, 11, 17, 9, 30, 15);

        var first = CsrGenerator.Save(generated, _folder, time);
        var second = CsrGenerator.Save(generated, _folder, time);

        var folder = _folder;
        Assert.Equal(folder, first.Folder);
        Assert.Equal(Path.Combine(folder, "wildcard.example.com_2026-11-17_093015.key"), first.KeyPath);
        Assert.Equal(Path.Combine(folder, "wildcard.example.com_2026-11-17_093015.csr"), first.CsrPath);
        Assert.Equal(Path.Combine(folder, "wildcard.example.com_2026-11-17_093015.cnf"), first.ConfigPath);
        Assert.Equal(Path.Combine(folder, "wildcard.example.com_2026-11-17_093015.txt"), first.SummaryPath);
        Assert.Equal(Path.Combine(folder, "wildcard.example.com_2026-11-17_093015-2.key"), second.KeyPath);
        Assert.All(first.All, path => Assert.True(File.Exists(path)));
        Assert.Equal(generated.CsrPem, File.ReadAllText(first.CsrPath));
        Assert.Contains("Subject Alternative Names", File.ReadAllText(first.SummaryPath));

        // The commands in the config name the saved files, and don't overwrite the saved private key.
        var config = File.ReadAllText(second.ConfigPath);
        Assert.Contains("-config wildcard.example.com_2026-11-17_093015-2.cnf", config);
        Assert.Contains("openssl req -in wildcard.example.com_2026-11-17_093015-2.csr", config);
        Assert.Contains("-keyout wildcard.example.com_2026-11-17_093015-2-new.key", config);

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(first.KeyPath));
        }
    }

    /// <summary>Verifies that decoding text that is not a CSR throws <see cref="FormatException"/>.</summary>
    [Fact]
    public void Decode_RejectsNonCsr() => Assert.Throws<FormatException>(() => CsrGenerator.Decode("nothing"));

    /// <summary>Deletes the temporary output folder.</summary>
    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }
}
