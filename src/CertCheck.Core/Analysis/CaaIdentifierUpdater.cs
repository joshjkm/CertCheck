namespace CertCheck.Core.Analysis;

/// <summary>Result of <see cref="CaaIdentifierUpdater.UpdateAsync"/>.</summary>
/// <param name="List">The current list, or null when there is no usable local copy and the download failed.</param>
/// <param name="Downloaded">A value indicating whether the report was downloaded and saved.</param>
/// <param name="Message">A description of what happened, for logs and tooltips.</param>
public sealed record CaaIdentifierUpdate(CaaIdentifierList? List, bool Downloaded, string Message);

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

    /// <summary>The largest download accepted.</summary>
    private const int MaxBytes = 16 * 1024 * 1024;

    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>Gets the address the report is downloaded from.</summary>
    public Uri Source { get; init; } = DefaultSource;

    /// <summary>Gets how old the local copy may get before the report is downloaded again.</summary>
    public TimeSpan MaxAge { get; init; } = DefaultMaxAge;

    /// <summary>Gets the fewest usable rows a valid report has; fewer means a truncated or wrong download.</summary>
    public int MinimumRows { get; init; } = CaaIdentifierList.DefaultMinimumRows;

    /// <summary>Loads the most recently checked valid copy from the folders.</summary>
    /// <returns>The list, or null when there is no valid copy.</returns>
    public CaaIdentifierList? LoadLocal()
    {
        foreach (var path in LocalDataFile.Candidates(folders, FileName))
        {
            try
            {
                return CaaIdentifierList.Load(path, MinimumRows);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                // Damaged or unreadable: try the next one.
            }
        }

        return null;
    }

    /// <summary>
    /// Downloads the report when <paramref name="current"/> (from <see cref="LoadLocal"/>) is missing, older than
    /// <see cref="MaxAge"/>, or dated in the future. Never throws except for cancellation: on failure it returns
    /// <paramref name="current"/> and says why.
    /// </summary>
    /// <param name="current">The list in use, or null when there is none.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The list to use from now on, and what happened.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<CaaIdentifierUpdate> UpdateAsync(CaaIdentifierList? current, CancellationToken cancellationToken = default)
    {
        var lastChecked = LocalDataFile.LastChecked(current?.Location);
        if (current is not null && !LocalDataFile.IsStale(lastChecked, _time.GetUtcNow(), MaxAge))
        {
            return new CaaIdentifierUpdate(current, false, $"{current.Description}, checked {lastChecked:yyyy-MM-dd}: up to date.");
        }

        try
        {
            using var response = await client.GetAsync(Source, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var content = await HttpContentLimit.ReadAsync(response.Content, MaxBytes, "The CCADB CAA identifiers report is too large.", cancellationToken)
                .ConfigureAwait(false);

            // Validate before replacing the local copy.
            var list = CaaIdentifierList.Parse(content, MinimumRows);
            var path = LocalDataFile.Save(folders, FileName, content, _time.GetUtcNow())
                ?? throw new IOException($"None of these folders can be written: {string.Join(", ", folders)}.");
            list.Location = path;
            return new CaaIdentifierUpdate(list, true, $"Downloaded {list.Description} to {path}.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException
                                       or OperationCanceledException)
        {
            // OperationCanceledException without cancellation is HttpClient's timeout. Tried again at the next start.
            var keeping = current is null ? "No local copy." : $"Keeping {current.Description}.";
            return new CaaIdentifierUpdate(current, false, $"Could not update the CCADB CAA identifiers from {Source}: {ex.Message} {keeping}");
        }
    }
}
