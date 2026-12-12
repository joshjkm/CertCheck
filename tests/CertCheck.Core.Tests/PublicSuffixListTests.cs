using System.Text;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="PublicSuffixList"/>: parsing the list and finding public suffixes and Organizational Domains
/// with its rules (normal, wildcard and exception, internationalized names), mostly from publicsuffix.org's own test
/// cases.
/// </summary>
public class PublicSuffixListTests
{
    /// <summary>A small list in the published format, with a rule of each kind in both sections.</summary>
    internal const string Sample = """
        // This Source Code Form is subject to the terms of the Mozilla Public
        // License, v. 2.0.

        // VERSION: 2026-12-01_08-30-00_UTC
        // COMMIT: 0000000000000000000000000000000000000000

        // ===BEGIN ICANN DOMAINS===

        // com
        com

        // uk
        uk
        co.uk

        // ck : https://en.wikipedia.org/wiki/.ck
        *.ck
        !www.ck

        // jp
        jp
        *.kobe.jp
        !city.kobe.jp

        // cn
        cn
        公司.cn
        com.cn

        // ===END ICANN DOMAINS===
        // ===BEGIN PRIVATE DOMAINS===

        // GitHub, Inc.
        github.io

        // ===END PRIVATE DOMAINS===
        """;

    /// <summary>Gets the sample list, which needs no minimum number of rules.</summary>
    private static PublicSuffixList SampleList { get; } = PublicSuffixList.Parse(Encoding.UTF8.GetBytes(Sample), minimumRules: 1);

    /// <summary>
    /// Verifies that the Organizational Domain is the public suffix plus one label, found with normal, wildcard and
    /// exception rules, the default rule for unlisted top-level domains, any case, a trailing dot and internationalized
    /// names; and that a public suffix itself has none.
    /// </summary>
    [Theory]
    [InlineData("com", null)]
    [InlineData("example.com", "example.com")]
    [InlineData("www.example.com", "example.com")]
    [InlineData("a.b.c.example.com", "example.com")]
    [InlineData("WwW.Example.COM.", "example.com")]
    [InlineData("co.uk", null)]
    [InlineData("example.co.uk", "example.co.uk")]
    [InlineData("mail.example.co.uk", "example.co.uk")]
    [InlineData("example.uk", "example.uk")]
    [InlineData("ck", null)]
    [InlineData("test.ck", null)]
    [InlineData("b.test.ck", "b.test.ck")]
    [InlineData("a.b.test.ck", "b.test.ck")]
    [InlineData("www.ck", "www.ck")]
    [InlineData("www.www.ck", "www.ck")]
    [InlineData("c.kobe.jp", null)]
    [InlineData("b.c.kobe.jp", "b.c.kobe.jp")]
    [InlineData("city.kobe.jp", "city.kobe.jp")]
    [InlineData("www.city.kobe.jp", "city.kobe.jp")]
    [InlineData("example.github.io", "example.github.io")]
    [InlineData("docs.example.github.io", "example.github.io")]
    [InlineData("github.io", null)]
    [InlineData("食狮.com.cn", "xn--85x722f.com.cn")]
    [InlineData("食狮.公司.cn", "xn--85x722f.xn--55qx5d.cn")]
    [InlineData("www.食狮.公司.cn", "xn--85x722f.xn--55qx5d.cn")]
    [InlineData("shishi.xn--55qx5d.cn", "shishi.xn--55qx5d.cn")]
    [InlineData("公司.cn", null)]
    [InlineData("example", null)]
    [InlineData("example.example", "example.example")]
    [InlineData("b.example.example", "example.example")]
    public void OrganizationalDomain_FollowsTheListsRules(string domain, string? expected) =>
        Assert.Equal(expected, SampleList.OrganizationalDomain(domain));

    /// <summary>Verifies that the public suffix of a name is found with the same rules.</summary>
    [Theory]
    [InlineData("www.example.co.uk", "co.uk")]
    [InlineData("example.com", "com")]
    [InlineData("b.test.ck", "test.ck")]
    [InlineData("www.ck", "ck")]
    [InlineData("example.example", "example")]
    [InlineData("co.uk", "co.uk")]
    public void PublicSuffix_FollowsTheListsRules(string domain, string expected) =>
        Assert.Equal(expected, SampleList.PublicSuffix(domain));

    /// <summary>
    /// Verifies that names compare as the same organization only when their Organizational Domains match, and that
    /// separate sites under a private suffix are different organizations.
    /// </summary>
    [Theory]
    [InlineData("mail.example.com", "reports.example.com", true)]
    [InlineData("example.com", "EXAMPLE.com.", true)]
    [InlineData("example.co.uk", "other.co.uk", false)]
    [InlineData("example.com", "example.net", false)]
    [InlineData("one.github.io", "two.github.io", false)]
    [InlineData("co.uk", "co.uk", true)]
    public void SameOrganization_ComparesOrganizationalDomains(string a, string b, bool expected) =>
        Assert.Equal(expected, SampleList.SameOrganization(a, b));

    /// <summary>
    /// Verifies that the rule count, publication date and description come from the list, and that rules after the
    /// first white space and comment lines are ignored.
    /// </summary>
    [Fact]
    public void Parse_ReadsRulesAndVersion()
    {
        var list = PublicSuffixList.Parse(Encoding.UTF8.GetBytes(Sample + "\nexample.net   trailing text\n// test.org\n"), minimumRules: 1);

        Assert.Equal(13, list.RuleCount);
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 8, 30, 0, TimeSpan.Zero), list.Published);
        Assert.Equal("Public Suffix List of 2026-12-01 (13 rules)", list.Description);
        Assert.False(list.IsBuiltIn);
        Assert.Null(list.Location);
        Assert.Null(list.OrganizationalDomain("example.net"));
        Assert.Equal("test.org", list.OrganizationalDomain("www.test.org"));
    }

    /// <summary>
    /// Verifies that a web page, a file without the ICANN section and a list with too few rules are rejected.
    /// </summary>
    [Fact]
    public void Parse_RejectsWhatIsNotTheList()
    {
        Assert.Throws<InvalidDataException>(() => PublicSuffixList.Parse("<!DOCTYPE html><html>Sign in</html>"u8, minimumRules: 1));
        Assert.Throws<InvalidDataException>(() => PublicSuffixList.Parse("com\nnet\norg\n"u8, minimumRules: 1));
        var tooFew = Assert.Throws<InvalidDataException>(() => PublicSuffixList.Parse(Encoding.UTF8.GetBytes(Sample)));
        Assert.Contains("only 12 rules", tooFew.Message);
    }

    /// <summary>
    /// Verifies that the built-in copy loads, is complete, is marked as built in and knows the suffixes DMARC most
    /// often meets.
    /// </summary>
    [Fact]
    public void BuiltIn_IsACompleteCurrentList()
    {
        var list = PublicSuffixList.BuiltIn;

        Assert.True(list.IsBuiltIn);
        Assert.True(list.RuleCount > PublicSuffixList.DefaultMinimumRules, $"{list.RuleCount} rules");
        Assert.NotNull(list.Published);
        Assert.Contains("built in", list.Description);
        Assert.Same(list, PublicSuffixList.BuiltIn);

        Assert.Equal("example.co.uk", list.OrganizationalDomain("mail.example.co.uk"));
        Assert.Equal("example.com", list.OrganizationalDomain("a.b.example.com"));
        Assert.Null(list.OrganizationalDomain("co.uk"));
        Assert.Equal("example.github.io", list.OrganizationalDomain("www.example.github.io"));
        Assert.Equal("www.ck", list.OrganizationalDomain("www.www.ck"));
        Assert.Equal("xn--85x722f.xn--55qx5d.cn", list.OrganizationalDomain("食狮.公司.cn"));
    }
}
