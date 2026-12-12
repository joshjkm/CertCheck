using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace CertCheck.Core.Analysis;

/// <summary>
/// The CAA identifiers CCADB lists for one CA key (one or more intermediate certificates with the same key).
/// </summary>
/// <param name="KeyId">The CA's Subject Key Identifier: upper-case hex without separators.</param>
/// <param name="Names">The names of the CA certificates with this key, as CCADB lists them.</param>
/// <param name="Domains">
/// The CAA issuer domain names the CA recognizes (lower-case, no trailing dot). May be empty when CCADB lists none
/// (e.g. a CA that doesn't issue TLS certificates).
/// </param>
public sealed record CaaIdentifierEntry(string KeyId, IReadOnlyList<string> Names, IReadOnlyList<string> Domains);

/// <summary>
/// CCADB's "List of CAA Identifiers": for every publicly trusted intermediate CA certificate, the CAA issuer domain
/// names (e.g. <c>letsencrypt.org</c>) that its CA recognizes. Rows are keyed by the intermediate's Subject Key
/// Identifier, which a certificate it issued names in its Authority Key Identifier. Used only to match CAA records,
/// never as a trust input.
/// </summary>
public sealed partial class CaaIdentifierList
{
    /// <summary>
    /// The default fewest usable rows of a valid report. The report had 3,735 rows on 2026-11-25; far fewer means a
    /// truncated or wrong download.
    /// </summary>
    public const int DefaultMinimumRows = 900;

    /// <summary>The header of the column with the CA's Subject Key Identifier.</summary>
    internal const string KeyIdColumn = "Subject Key Identifier (Hex)";
    /// <summary>The header of the column with the CA certificate's name.</summary>
    internal const string NameColumn = "Intermediate Certificate";
    /// <summary>The header of the column with the CAA domains the CA recognizes.</summary>
    internal const string DomainsColumn = "Recognized CAA Domains";
    /// <summary>The header of the column with the CA certificate's subject, used when its name is empty.</summary>
    internal const string SubjectColumn = "Subject";

    private readonly Dictionary<string, CaaIdentifierEntry> _byKeyId;

    /// <summary>Initializes a new instance of the <see cref="CaaIdentifierList"/> class.</summary>
    private CaaIdentifierList(Dictionary<string, CaaIdentifierEntry> byKeyId, int rowCount)
    {
        _byKeyId = byKeyId;
        RowCount = rowCount;
    }

    /// <summary>Gets the number of rows read (CA certificates).</summary>
    public int RowCount { get; }

    /// <summary>Gets the number of distinct CA keys.</summary>
    public int KeyCount => _byKeyId.Count;

    /// <summary>
    /// Gets the file the list was loaded from, or null. Set once, when a downloaded list has been saved.
    /// </summary>
    public string? Location { get; internal set; }

    /// <summary>Gets the display name, e.g. "CCADB CAA identifiers (3,735 CA certificates)".</summary>
    public string Description => $"CCADB CAA identifiers ({RowCount.ToString("N0", CultureInfo.InvariantCulture)} CA certificates)";

    /// <summary>Loads a saved report.</summary>
    /// <param name="path">The report file.</param>
    /// <param name="minimumRows">The fewest usable rows the report must have.</param>
    /// <returns>The list, with <see cref="Location"/> set to <paramref name="path"/>.</returns>
    /// <exception cref="InvalidDataException">The file isn't the report (see <see cref="Parse"/>).</exception>
    public static CaaIdentifierList Load(string path, int minimumRows = DefaultMinimumRows)
    {
        var list = Parse(File.ReadAllBytes(path), minimumRows);
        list.Location = path;
        return list;
    }

    /// <summary>
    /// Parses the report. Columns are found by name. Rows without a valid key identifier are skipped; domain cells are
    /// split on commas, and pieces that aren't domain names (e.g. "N/A") are dropped.
    /// </summary>
    /// <param name="content">The report, as UTF-8 CSV.</param>
    /// <param name="minimumRows">The fewest usable rows the report must have.</param>
    /// <returns>The list.</returns>
    /// <exception cref="InvalidDataException">
    /// The content isn't CSV with the report's columns, or has fewer than <paramref name="minimumRows"/> usable rows.
    /// </exception>
    public static CaaIdentifierList Parse(ReadOnlySpan<byte> content, int minimumRows = DefaultMinimumRows)
    {
        var text = Encoding.UTF8.GetString(content).TrimStart('﻿');
        if (text.TrimStart().StartsWith('<'))
        {
            // E.g. an error or sign-in page from a proxy instead of the report.
            throw new InvalidDataException("Not the CCADB CAA identifiers report: the download is a web page, not CSV.");
        }

        using var records = CsvReader.Read(text).GetEnumerator();
        if (!records.MoveNext())
        {
            throw new InvalidDataException("The CCADB CAA identifiers report is empty.");
        }

        var header = records.Current.Select(h => h.Trim()).ToList();
        var keyColumn = Column(header, KeyIdColumn);
        var domainsColumn = Column(header, DomainsColumn);
        var nameColumn = header.FindIndex(h => h.Equals(NameColumn, StringComparison.OrdinalIgnoreCase));
        var subjectColumn = header.FindIndex(h => h.Equals(SubjectColumn, StringComparison.OrdinalIgnoreCase));

        var names = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var domains = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var rows = 0;
        while (records.MoveNext())
        {
            var row = records.Current;
            if (NormalizeKeyId(Field(row, keyColumn)) is not { } keyId)
            {
                continue;
            }

            rows++;
            var name = Field(row, nameColumn).Trim();
            if (name.Length == 0)
            {
                name = Field(row, subjectColumn).Trim();
            }

            AddDistinct(names, keyId, name.Length == 0 ? [] : [name]);
            AddDistinct(domains, keyId, SplitDomains(Field(row, domainsColumn)));
        }

        if (rows < minimumRows)
        {
            throw new InvalidDataException(
                $"The CCADB CAA identifiers report has only {rows} usable rows (at least {minimumRows} expected); it may be truncated.");
        }

        var entries = names.Keys.ToDictionary(k => k, k => new CaaIdentifierEntry(k, names[k], domains[k]), StringComparer.Ordinal);
        return new CaaIdentifierList(entries, rows);
    }

    /// <summary>Finds the entry for a CA's Subject Key Identifier.</summary>
    /// <param name="keyId">The Subject Key Identifier: colon-separated or plain hex, any case.</param>
    /// <returns>The entry, or null when the list has none for the key.</returns>
    public CaaIdentifierEntry? FindByKeyId(string? keyId) =>
        NormalizeKeyId(keyId) is { } key ? _byKeyId.GetValueOrDefault(key) : null;

    /// <summary>
    /// Normalizes a key identifier to upper-case hex without separators (colons, spaces or hyphens): <c>AB:CD:…</c> or
    /// <c>abcd…</c> becomes <c>ABCD…</c>.
    /// </summary>
    /// <param name="keyId">The key identifier.</param>
    /// <returns>The normalized key identifier, or null when it isn't an even number of hex digits.</returns>
    public static string? NormalizeKeyId(string? keyId)
    {
        if (string.IsNullOrWhiteSpace(keyId))
        {
            return null;
        }

        var hex = string.Concat(keyId.Where(c => c is not (':' or ' ' or '-'))).ToUpperInvariant();
        return hex.Length > 0 && hex.Length % 2 == 0 && hex.All(char.IsAsciiHexDigit) ? hex : null;
    }

    /// <summary>
    /// Splits a cell of CAA domains on commas, in lower case without a trailing dot, dropping pieces that aren't domain
    /// names: <c>a.com, B.com., ,c.com</c> gives <c>a.com</c>, <c>b.com</c> and <c>c.com</c>.
    /// </summary>
    /// <param name="cell">The cell.</param>
    /// <returns>The domain names.</returns>
    internal static IEnumerable<string> SplitDomains(string cell) =>
        cell.Split(',')
            .Select(d => d.Trim().TrimEnd('.').ToLowerInvariant())
            .Where(d => DomainName().IsMatch(d));

    /// <summary>Returns the index of a required column.</summary>
    /// <exception cref="InvalidDataException">The column is missing.</exception>
    private static int Column(List<string> header, string name)
    {
        var index = header.FindIndex(h => h.Equals(name, StringComparison.OrdinalIgnoreCase));
        return index >= 0
            ? index
            : throw new InvalidDataException($"Not the CCADB CAA identifiers report: the '{name}' column is missing.");
    }

    /// <summary>Returns a cell of the row, or an empty string when the row has no such column.</summary>
    private static string Field(IReadOnlyList<string> row, int column) => column >= 0 && column < row.Count ? row[column] : string.Empty;

    /// <summary>Adds the values to the list for the key, skipping those already in it.</summary>
    private static void AddDistinct(Dictionary<string, List<string>> map, string key, IEnumerable<string> values)
    {
        if (!map.TryGetValue(key, out var list))
        {
            map[key] = list = [];
        }

        foreach (var value in values)
        {
            if (!list.Contains(value, StringComparer.Ordinal))
            {
                list.Add(value);
            }
        }
    }

    /// <summary>Matches a lower-case domain name of at least two labels, without a trailing dot.</summary>
    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")]
    private static partial Regex DomainName();
}
