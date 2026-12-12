using System.Text;
using CertCheck.Core.Analysis;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="CaaIdentifierList"/>: parsing CCADB's CAA identifiers report and looking up CAs by key
/// identifier.
/// </summary>
public sealed class CaaIdentifierListTests
{
    /// <summary>
    /// A sample report: the real header, with its trailing comma, and rows in the form CCADB published them on
    /// 2026-11-25.
    /// </summary>
    internal const string Sample =
        "\"Subject\",\"Subject Key Identifier (Hex)\",\"Intermediate Certificate\",\"Recognized CAA Domains\",\r\n" +
        "\"CN=E6; O=Let's Encrypt; C=US\",\"9327469803A951688E98D6C44248DB23BF5894D2\",\"E6\",\"letsencrypt.org\"\r\n" +
        "\"CN=Amazon SFG2 N2 RSA 2048 M007; O=Amazon; C=US\",\"E0050E502AC336833F8D2F38B3AFF9723EDAB852\",\"Amazon SFG2 N2 RSA 2048 M007\"," +
        "\"amazon.com, amazontrust.com, awstrust.com, amazonaws.com, aws.amazon.com, amazontrustservices.eu, amazonaws.eu, amznts.eu\"\r\n" +
        "\"CN=Camerfirma Corporate Server II - 2015; OU=AC CAMERFIRMA; O=AC Camerfirma S.A.; L=Madrid (see current address at https://www.camerfirma.com/address); C=ES\"," +
        "\"63E9F0F056006865B0216C0E5CD719089D083465\",\"Camerfirma Corporate Server II - 2015\",\"camerfirma.com\"\r\n" +
        "\"CN=Comsign, O=\"\"Comsign, Ltd.\"\"\",\"0A0B0C0D\",\"ComSign ISSUER\",\"Comsign.co.il , Comsign.co.uk , Comsigneurope.com ,\"\r\n" +
        "\"CN=SMIME CA\",\"1122334455\",\"SMIME CA\",\"\"\r\n";

    /// <summary>
    /// Parses <paramref name="csv"/> as the report, requiring at least <paramref name="minimumRows"/> usable rows.
    /// </summary>
    private static CaaIdentifierList Parse(string csv, int minimumRows = 1) => CaaIdentifierList.Parse(Encoding.UTF8.GetBytes(csv), minimumRows);

    /// <summary>
    /// Verifies that the real report header and rows are parsed into names and CAA domains per key identifier.
    /// </summary>
    [Fact]
    public void Parse_RealHeaderAndRows()
    {
        var list = Parse(Sample);

        Assert.Equal(5, list.RowCount);
        var amazon = list.FindByKeyId("E0050E502AC336833F8D2F38B3AFF9723EDAB852")!;
        Assert.Equal(["Amazon SFG2 N2 RSA 2048 M007"], amazon.Names);
        Assert.Equal(["amazon.com", "amazontrust.com", "awstrust.com", "amazonaws.com", "aws.amazon.com", "amazontrustservices.eu", "amazonaws.eu", "amznts.eu"],
            amazon.Domains);
        Assert.Equal(["letsencrypt.org"], list.FindByKeyId("9327469803A951688E98D6C44248DB23BF5894D2")!.Domains);
    }

    /// <summary>Verifies that quoted fields containing commas and doubled quotes are parsed as one field.</summary>
    [Fact]
    public void Parse_QuotedFieldsWithCommasAndQuotes() =>
        Assert.Equal(["ComSign ISSUER"], Parse(Sample).FindByKeyId("0A0B0C0D")!.Names);

    /// <summary>
    /// Verifies that domains separated by spaced commas, with a trailing comma, are trimmed and lowercased.
    /// </summary>
    [Fact]
    public void Parse_SpacedSeparatorsAndTrailingCommas_AreNormalized() =>
        Assert.Equal(["comsign.co.il", "comsign.co.uk", "comsigneurope.com"], Parse(Sample).FindByKeyId("0A0B0C0D")!.Domains);

    /// <summary>Verifies that a row with an empty domains cell keeps the CA, with no domains.</summary>
    [Fact]
    public void Parse_EmptyDomainCell_KeepsTheCaWithNoDomains() =>
        Assert.Empty(Parse(Sample).FindByKeyId("1122334455")!.Domains);

    /// <summary>
    /// Verifies that pieces of the domains cell that are not domain names are dropped, and trailing dots removed.
    /// </summary>
    [Fact]
    public void Parse_DropsPiecesThatAreNotDomainNames_AndTrailingDots()
    {
        var list = Parse("Subject Key Identifier (Hex),Recognized CAA Domains\nAABB,\"N/A, admin@domain; master@domain, Example.COM.\"\n");
        Assert.Equal(["example.com"], list.FindByKeyId("aabb")!.Domains);
    }

    /// <summary>
    /// Verifies that columns are found by header name in any order, with LF line ends and colon-separated key
    /// identifiers.
    /// </summary>
    [Fact]
    public void Parse_ColumnsFoundByName_InAnyOrder_LfOnly()
    {
        var list = Parse("Recognized CAA Domains,Intermediate Certificate,Subject Key Identifier (Hex)\nca.example,Example CA,AB:CD\n");
        Assert.Equal(["ca.example"], list.FindByKeyId("ABCD")!.Domains);
        Assert.Equal(["Example CA"], list.FindByKeyId("abcd")!.Names);
    }

    /// <summary>
    /// Verifies that rows with the same key identifier are merged into one entry with the names and distinct domains of
    /// all of them.
    /// </summary>
    [Fact]
    public void Parse_SameKeyOnSeveralRows_MergesNamesAndDomains()
    {
        var list = Parse(
            "Subject Key Identifier (Hex),Intermediate Certificate,Recognized CAA Domains\n" +
            "AABB,Example CA 2020,\"a.example, b.example\"\n" +
            "AABB,Example CA 2020 (cross-signed),\"b.example, c.example\"\n");

        var entry = list.FindByKeyId("AABB")!;
        Assert.Equal(2, list.RowCount);
        Assert.Equal(1, list.KeyCount);
        Assert.Equal(["Example CA 2020", "Example CA 2020 (cross-signed)"], entry.Names);
        Assert.Equal(["a.example", "b.example", "c.example"], entry.Domains);
    }

    /// <summary>Verifies that a quoted field may contain a line break.</summary>
    [Fact]
    public void Parse_QuotedFieldSpanningLines()
    {
        var list = Parse("Subject Key Identifier (Hex),Intermediate Certificate,Recognized CAA Domains\nAABB,\"Example\r\nCA\",ca.example\n");
        Assert.Equal(["Example\r\nCA"], list.FindByKeyId("AABB")!.Names);
    }

    /// <summary>
    /// Verifies that the subject is used as the CA's name when the intermediate certificate name is empty.
    /// </summary>
    [Fact]
    public void Parse_NameFallsBackToSubject()
    {
        var list = Parse("Subject,Subject Key Identifier (Hex),Intermediate Certificate,Recognized CAA Domains\nCN=Only Subject,AABB,,ca.example\n");
        Assert.Equal(["CN=Only Subject"], list.FindByKeyId("AABB")!.Names);
    }

    /// <summary>
    /// Verifies that rows whose key identifier is empty, not hexadecimal or of odd length are skipped.
    /// </summary>
    [Fact]
    public void Parse_RowsWithoutAValidKeyId_AreSkipped()
    {
        var list = Parse("Subject Key Identifier (Hex),Recognized CAA Domains\n,a.example\nXYZ,b.example\nABC,c.example\nAABB,d.example\n");
        Assert.Equal(1, list.RowCount);
    }

    /// <summary>
    /// Verifies that content that is not the report, such as a web page, a file without a required column or an empty
    /// file, throws <see cref="InvalidDataException"/> saying why.
    /// </summary>
    [Theory]
    [InlineData("<html><body>Please sign in</body></html>", "web page")]
    [InlineData("Subject,Intermediate Certificate,Recognized CAA Domains\nCN=x,x,x.example\n", "Subject Key Identifier (Hex)")]
    [InlineData("Subject,Subject Key Identifier (Hex),Intermediate Certificate\nCN=x,AABB,x\n", "Recognized CAA Domains")]
    [InlineData("", "empty")]
    public void Parse_NotTheReport_Throws(string content, string reason) =>
        Assert.Contains(reason, Assert.Throws<InvalidDataException>(() => Parse(content)).Message);

    /// <summary>
    /// Verifies that a report with fewer usable rows than the minimum throws <see cref="InvalidDataException"/> giving
    /// the count.
    /// </summary>
    [Fact]
    public void Parse_TooFewRows_Throws() =>
        Assert.Contains("only 5 usable rows", Assert.Throws<InvalidDataException>(() => Parse(Sample, minimumRows: 6)).Message);

    /// <summary>Verifies that a quoted field that is never closed throws <see cref="InvalidDataException"/>.</summary>
    [Fact]
    public void Parse_UnclosedQuote_Throws() =>
        Assert.Throws<InvalidDataException>(() => Parse("Subject Key Identifier (Hex),Recognized CAA Domains\nAABB,\"a.example\n"));

    /// <summary>Verifies that a UTF-8 byte order mark before the header is ignored.</summary>
    [Fact]
    public void Parse_ByteOrderMark_Ignored() =>
        Assert.NotNull(Parse("﻿Subject Key Identifier (Hex),Recognized CAA Domains\nAABB,a.example\n").FindByKeyId("AABB"));

    /// <summary>
    /// Verifies that a key identifier is found when given as colon-separated hex or in any letter case.
    /// </summary>
    [Theory]
    [InlineData("93:27:46:98:03:A9:51:68:8E:98:D6:C4:42:48:DB:23:BF:58:94:D2")]
    [InlineData("9327469803a951688e98d6c44248db23bf5894d2")]
    public void FindByKeyId_AcceptsColonHexAndAnyCase(string keyId) => Assert.NotNull(Parse(Sample).FindByKeyId(keyId));

    /// <summary>Verifies that a null, empty, malformed or unknown key identifier finds no entry.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ABC")]
    [InlineData("ZZ")]
    [InlineData("FFFF")]
    public void FindByKeyId_UnknownOrInvalid_ReturnsNull(string? keyId) => Assert.Null(Parse(Sample).FindByKeyId(keyId));

    /// <summary>Verifies that a list loaded from a file records the file's path as its location.</summary>
    [Fact]
    public void Load_RemembersLocation()
    {
        var path = Path.Combine(Path.GetTempPath(), $"certcheck-caa-{Guid.NewGuid():N}.csv");
        File.WriteAllText(path, Sample);
        try
        {
            Assert.Equal(path, CaaIdentifierList.Load(path, minimumRows: 1).Location);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
