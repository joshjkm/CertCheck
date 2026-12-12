using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace CertCheck.Core.Dns;

/// <summary>
/// The Public Suffix List (<see href="https://publicsuffix.org/"/>): the suffixes under which anyone can register
/// names, such as <c>com</c>, <c>co.uk</c> or <c>github.io</c>. It finds a name's Organizational Domain, the name
/// registered under its public suffix, which DMARC uses to look up an inherited policy (RFC 7489 §3.2).
/// </summary>
/// <remarks>
/// Both the ICANN and the private sections are used, as publicsuffix.org recommends. Rules are matched as the list's
/// algorithm describes: the matching rule with the most labels wins, a wildcard rule (<c>*.ck</c>) matches one more
/// label, an exception rule (<c>!www.ck</c>) overrides every other rule, and a name that no rule matches has its
/// top-level label as its public suffix. Instances are immutable and safe to share between threads.
/// </remarks>
public sealed partial class PublicSuffixList
{
    /// <summary>
    /// The fewest rules a valid list has; a download with fewer is treated as damaged. The list had 10,590 rules in
    /// December 2026.
    /// </summary>
    public const int DefaultMinimumRules = 5000;

    /// <summary>The name the built-in copy is embedded under in this assembly.</summary>
    private const string ResourceName = "CertCheck.Core.public_suffix_list.dat";

    /// <summary>The marker that starts the ICANN section; every genuine copy of the list has it.</summary>
    private const string IcannMarker = "===BEGIN ICANN DOMAINS===";

    /// <summary>The built-in copy, parsed on first use.</summary>
    private static readonly Lazy<PublicSuffixList> BuiltInList = new(LoadBuiltIn);

    /// <summary>Normal rules, e.g. <c>co.uk</c>, in lower-case A-label form.</summary>
    private readonly HashSet<string> _rules;

    /// <summary>
    /// Wildcard rules without their leading <c>*.</c>, e.g. <c>ck</c> for <c>*.ck</c>: each matches one more label.
    /// </summary>
    private readonly HashSet<string> _wildcards;

    /// <summary>Exception rules without their leading <c>!</c>, e.g. <c>www.ck</c> for <c>!www.ck</c>.</summary>
    private readonly HashSet<string> _exceptions;

    /// <summary>Initializes a new instance of the <see cref="PublicSuffixList"/> class from parsed rules.</summary>
    /// <param name="rules">The normal rules.</param>
    /// <param name="wildcards">The wildcard rules, without <c>*.</c>.</param>
    /// <param name="exceptions">The exception rules, without <c>!</c>.</param>
    /// <param name="published">When the list was published, from its <c>VERSION</c> line, or null.</param>
    private PublicSuffixList(HashSet<string> rules, HashSet<string> wildcards, HashSet<string> exceptions, DateTimeOffset? published)
    {
        _rules = rules;
        _wildcards = wildcards;
        _exceptions = exceptions;
        Published = published;
    }

    /// <summary>Gets the copy of the list built into CertCheck, used until a newer one has been downloaded.</summary>
    public static PublicSuffixList BuiltIn => BuiltInList.Value;

    /// <summary>Gets the number of rules in the list.</summary>
    public int RuleCount => _rules.Count + _wildcards.Count + _exceptions.Count;

    /// <summary>Gets when the list was published, from its <c>VERSION</c> line; null when it has none.</summary>
    public DateTimeOffset? Published { get; }

    /// <summary>Gets the file the list was loaded from; null for the built-in copy.</summary>
    public string? Location { get; internal set; }

    /// <summary>Gets a value indicating whether this is the copy built into CertCheck.</summary>
    public bool IsBuiltIn { get; private init; }

    /// <summary>
    /// Gets a short description for the user, e.g. "Public Suffix List of 2026-12-11 (10,590 rules)".
    /// </summary>
    public string Description =>
        $"Public Suffix List{(Published is { } date ? $" of {date:yyyy-MM-dd}" : string.Empty)} " +
        $"({RuleCount.ToString("N0", CultureInfo.InvariantCulture)} rules{(IsBuiltIn ? ", built in" : string.Empty)})";

    /// <summary>Matches the <c>// VERSION: 2026-12-11_12-59-20_UTC</c> line near the top of the list.</summary>
    [GeneratedRegex(@"^//\s*VERSION:\s*(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})_UTC\s*$", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex VersionLine();

    /// <summary>Reads and validates a copy of the list from a file.</summary>
    /// <param name="path">The file.</param>
    /// <param name="minimumRules">The fewest rules a valid list has.</param>
    /// <returns>The list, with <see cref="Location"/> set to <paramref name="path"/>.</returns>
    /// <exception cref="InvalidDataException">The file is not a valid copy of the list.</exception>
    public static PublicSuffixList Load(string path, int minimumRules = DefaultMinimumRules)
    {
        var list = Parse(File.ReadAllBytes(path), minimumRules);
        list.Location = path;
        return list;
    }

    /// <summary>
    /// Parses and validates a copy of the list: it must be the list's text format, have an ICANN section and at least
    /// <paramref name="minimumRules"/> rules, so that a proxy's error page or a cut-off download is rejected.
    /// </summary>
    /// <param name="content">The list as UTF-8 text.</param>
    /// <param name="minimumRules">The fewest rules a valid list has.</param>
    /// <returns>The list.</returns>
    /// <exception cref="InvalidDataException">The content is not a valid copy of the list.</exception>
    public static PublicSuffixList Parse(ReadOnlySpan<byte> content, int minimumRules = DefaultMinimumRules)
    {
        var text = Encoding.UTF8.GetString(content).TrimStart('﻿');
        if (text.TrimStart().StartsWith('<'))
        {
            // E.g. an error or sign-in page from a proxy instead of the list.
            throw new InvalidDataException("Not the Public Suffix List: the download is a web page.");
        }

        if (!text.Contains(IcannMarker, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Not the Public Suffix List: it has no ICANN section.");
        }

        var rules = new HashSet<string>(StringComparer.Ordinal);
        var wildcards = new HashSet<string>(StringComparer.Ordinal);
        var exceptions = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawLine in text.Split('\n'))
        {
            // A rule is the first run of non-white-space characters on a line; comments start with "//".
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            var space = line.IndexOfAny([' ', '\t']);
            var rule = space < 0 ? line : line[..space];
            if (rule.StartsWith('!'))
            {
                AddRule(exceptions, rule[1..]);
            }
            else if (rule.StartsWith("*.", StringComparison.Ordinal))
            {
                AddRule(wildcards, rule[2..]);
            }
            else
            {
                AddRule(rules, rule);
            }
        }

        var count = rules.Count + wildcards.Count + exceptions.Count;
        if (count < minimumRules)
        {
            throw new InvalidDataException(
                $"The Public Suffix List has only {count.ToString("N0", CultureInfo.InvariantCulture)} rules; a complete copy has more than " +
                $"{minimumRules.ToString("N0", CultureInfo.InvariantCulture)}.");
        }

        return new PublicSuffixList(rules, wildcards, exceptions, ParsePublished(text));
    }

    /// <summary>Returns the public suffix of a domain name, e.g. <c>co.uk</c> for <c>www.example.co.uk</c>.</summary>
    /// <param name="domain">The domain name, in A-label or Unicode form, with or without a trailing dot.</param>
    /// <returns>The public suffix, in lower-case A-label form.</returns>
    public string PublicSuffix(string domain)
    {
        var labels = Labels(domain);
        return Join(labels, labels.Length - SuffixLabelCount(labels));
    }

    /// <summary>
    /// Returns the Organizational Domain of a domain name (RFC 7489 §3.2): its public suffix and the one label in front
    /// of it, e.g. <c>example.co.uk</c> for <c>www.example.co.uk</c>.
    /// </summary>
    /// <param name="domain">The domain name, in A-label or Unicode form, with or without a trailing dot.</param>
    /// <returns>
    /// The Organizational Domain, in lower-case A-label form; null when the name is itself a public suffix, such as
    /// <c>co.uk</c>.
    /// </returns>
    public string? OrganizationalDomain(string domain)
    {
        var labels = Labels(domain);
        var suffix = SuffixLabelCount(labels);
        return labels.Length > suffix ? Join(labels, labels.Length - suffix - 1) : null;
    }

    /// <summary>
    /// Returns whether two domain names have the same Organizational Domain, e.g. <c>mail.example.com</c> and
    /// <c>reports.example.com</c>. A name that is itself a public suffix is compared as it is.
    /// </summary>
    /// <param name="a">The first domain name.</param>
    /// <param name="b">The second domain name.</param>
    /// <returns>True when both names belong to the same Organizational Domain.</returns>
    public bool SameOrganization(string a, string b) =>
        string.Equals(OrganizationalDomain(a) ?? Canonical(a), OrganizationalDomain(b) ?? Canonical(b), StringComparison.Ordinal);

    /// <summary>
    /// Returns the number of labels of the public suffix of a name: from the matching exception rule if there is one,
    /// otherwise from the matching rule with the most labels, otherwise 1 (the default rule <c>*</c>).
    /// </summary>
    /// <param name="labels">The name's labels, in lower-case A-label form.</param>
    /// <returns>The number of labels, at most the number of labels of the name.</returns>
    private int SuffixLabelCount(string[] labels)
    {
        // An exception rule overrides every other rule; its public suffix is the rule without its leftmost label.
        for (var i = 0; i < labels.Length; i++)
        {
            if (_exceptions.Contains(Join(labels, i)))
            {
                return labels.Length - i - 1;
            }
        }

        var longest = 1;
        for (var i = 0; i < labels.Length; i++)
        {
            var candidate = Join(labels, i);
            if (_rules.Contains(candidate))
            {
                longest = Math.Max(longest, labels.Length - i);
            }

            // A wildcard rule "*.<candidate>" also covers the label in front of the candidate.
            if (i > 0 && _wildcards.Contains(candidate))
            {
                longest = Math.Max(longest, labels.Length - i + 1);
            }
        }

        return Math.Min(longest, labels.Length);
    }

    /// <summary>Splits a domain name into lower-case A-labels.</summary>
    /// <param name="domain">The domain name.</param>
    /// <returns>The labels; one empty label for an empty name.</returns>
    private static string[] Labels(string domain) => Canonical(domain).Split('.');

    /// <summary>Returns a domain name in lower-case A-label form, without a trailing dot.</summary>
    /// <param name="domain">The domain name, in A-label or Unicode form.</param>
    /// <returns>The canonical form; the lower-cased input when it isn't a valid internationalized name.</returns>
    private static string Canonical(string domain)
    {
        var text = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (text.All(char.IsAscii))
        {
            return text;
        }

        try
        {
            return new IdnMapping { AllowUnassigned = true }.GetAscii(text).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return text;
        }
    }

    /// <summary>Joins the labels from index <paramref name="start"/> to the end with dots.</summary>
    /// <param name="labels">The labels.</param>
    /// <param name="start">The index of the first label to include.</param>
    /// <returns>The joined name.</returns>
    private static string Join(string[] labels, int start) => string.Join('.', labels, start, labels.Length - start);

    /// <summary>
    /// Adds a rule in lower-case A-label form; the list writes internationalized rules in Unicode, while DNS names are
    /// compared in A-label form. A rule that isn't a valid name is skipped.
    /// </summary>
    /// <param name="set">The set to add the rule to.</param>
    /// <param name="rule">The rule, without its <c>*.</c> or <c>!</c> prefix.</param>
    private static void AddRule(HashSet<string> set, string rule)
    {
        var canonical = Canonical(rule);
        if (canonical.Length > 0 && !canonical.Split('.').Any(label => label.Length == 0))
        {
            set.Add(canonical);
        }
    }

    /// <summary>Reads when the list was published from its <c>VERSION</c> line.</summary>
    /// <param name="text">The list.</param>
    /// <returns>The publication time in UTC, or null when the list has no readable <c>VERSION</c> line.</returns>
    private static DateTimeOffset? ParsePublished(string text) =>
        VersionLine().Match(text) is { Success: true } match &&
        DateTime.TryParseExact(match.Groups[1].Value, "yyyy-MM-dd_HH-mm-ss", CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var published)
            ? new DateTimeOffset(published, TimeSpan.Zero)
            : null;

    /// <summary>Loads the copy of the list embedded in this assembly.</summary>
    /// <returns>The built-in list.</returns>
    /// <exception cref="InvalidOperationException">The assembly doesn't contain the list (a build problem).</exception>
    private static PublicSuffixList LoadBuiltIn()
    {
        using var stream = typeof(PublicSuffixList).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"The built-in Public Suffix List ({ResourceName}) is missing from CertCheck.Core.");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        var list = Parse(buffer.ToArray());
        return new PublicSuffixList(list._rules, list._wildcards, list._exceptions, list.Published) { IsBuiltIn = true };
    }
}
