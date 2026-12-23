namespace CertCheck.Core.Analysis;

/// <summary>
/// Keeps a local copy of CCADB's "List of CAA Identifiers" (<see cref="DefaultSource"/>), in the first writable of the
/// given folders, the same way <see cref="CaBundleUpdater"/> keeps Mozilla's root list. CCADB generates the report on
/// every request (its Last-Modified is always the time of the request, it sends no ETag and ignores If-Modified-Since;
/// checked on 2026-11-25), so a conditional request saves nothing: the report (about 1 MB) is downloaded again once the
/// copy is older than <see cref="MaxAge"/>.
/// </summary>
/// <param name="folders">The folders to keep the copy in, most preferred first.</param>
/// <param name="client">The HTTP client that downloads the report.</param>
/// <param name="time">The clock, or null for the system clock.</param>
public sealed class CaaIdentifierUpdater(IReadOnlyList<string> folders, HttpClient client, TimeProvider? time = null)
    : DataFileUpdater<CaaIdentifierList>(folders, client, time, DefaultSource, DefaultMaxAge)
{
    /// <summary>The file name of the local copy.</summary>
    public const string FileName = "ccadb-caa-identifiers.csv";

    /// <summary>The address of CCADB's CAA identifiers report (CSV).</summary>
    public static readonly Uri DefaultSource = new("https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2");

    /// <summary>
    /// The default <see cref="MaxAge"/>. CAs add intermediates to CCADB before they use them; a week keeps new ones
    /// from showing as unknown for long.
    /// </summary>
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromDays(7);

    /// <summary>Gets the fewest usable rows a valid report has; fewer means a truncated or wrong download.</summary>
    public int MinimumRows { get; init; } = CaaIdentifierList.DefaultMinimumRows;

    /// <inheritdoc />
    protected override string LocalFileName => FileName;

    /// <inheritdoc />
    protected override string ListName => "the CCADB CAA identifiers";

    /// <inheritdoc />
    protected override int MaxBytes => 16 * 1024 * 1024;

    /// <inheritdoc />
    protected override CaaIdentifierList Parse(byte[] content) => CaaIdentifierList.Parse(content, MinimumRows);
}
