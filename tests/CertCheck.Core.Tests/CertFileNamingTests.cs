using CertCheck.Core.Generation;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="CertFileNaming"/>, which names the files CertCheck writes.</summary>
public class CertFileNamingTests
{
    /// <summary>
    /// Verifies that names are lower-cased, wildcards become <c>wildcard.</c>, invalid characters become underscores,
    /// reserved Windows device names are prefixed and empty results fall back to <c>certificate</c>.
    /// </summary>
    [Theory]
    [InlineData("www.example.com", "www.example.com")]
    [InlineData("WWW.Example.COM", "www.example.com")]
    [InlineData("*.example.com", "wildcard.example.com")]
    [InlineData("bad:name/with\\chars", "bad_name_with_chars")]
    [InlineData("  spaced name ", "spaced_name")]
    [InlineData("", "certificate")]
    [InlineData(null, "certificate")]
    [InlineData("con", "_con")]
    [InlineData("NUL.example.com", "_nul.example.com")]
    [InlineData("com5.example.com", "_com5.example.com")]
    [InlineData("com9.example.com", "_com9.example.com")]
    [InlineData("lpt4.example.com", "_lpt4.example.com")]
    [InlineData("com0", "_com0")]
    [InlineData("lpt¹.example.com", "_lpt¹.example.com")]
    [InlineData("conin$", "_conin$")]
    [InlineData("com10.example.com", "com10.example.com")]
    [InlineData("console.example.com", "console.example.com")]
    [InlineData("www.com5.example.com", "www.com5.example.com")]
    [InlineData("...", "certificate")]
    public void SafeName_ProducesPortableNames(string? input, string expected) =>
        Assert.Equal(expected, CertFileNaming.SafeName(input));

    /// <summary>Verifies that a very long name is cut to at most 80 characters.</summary>
    [Fact]
    public void SafeName_IsLengthLimited() =>
        Assert.True(CertFileNaming.SafeName(new string('a', 300) + ".example.com").Length <= 80);

    /// <summary>
    /// Verifies that the stem is placed directly in the output folder with a timestamp, without a subfolder, and that a
    /// numeric suffix is added when a file with that stem already exists.
    /// </summary>
    [Fact]
    public void ReserveStem_UsesOutputFolderAndTimestamp()
    {
        var root = Path.Combine(Path.GetTempPath(), "certcheck-tests", Guid.NewGuid().ToString("N"));
        var time = new DateTime(2026, 1, 2, 3, 4, 5);

        var stem = CertFileNaming.ReserveStem(root, "*.example.com", time, [".key"]);
        Directory.CreateDirectory(root);
        File.WriteAllText(stem + ".key", "x");
        var next = CertFileNaming.ReserveStem(root, "*.example.com", time, [".key", ".csr"]);

        Assert.Equal(Path.Combine(root, "wildcard.example.com_2026-01-02_030405"), stem);
        Assert.Equal(stem + "-2", next);
        Directory.Delete(root, recursive: true);
    }
}
