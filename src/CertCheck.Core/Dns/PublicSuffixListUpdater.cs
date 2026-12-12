using CertCheck.Core.Analysis;

namespace CertCheck.Core.Dns;

/// <summary>The outcome of loading or updating the local copy of the Public Suffix List.</summary>
/// <param name="List">The list to use: the newest valid copy, at worst the built-in one.</param>
/// <param name="Downloaded">A value indicating whether a new copy was downloaded.</param>
/// <param name="Message">What happened, for the user.</param>
public sealed record PublicSuffixListUpdate(PublicSuffixList List, bool Downloaded, string Message);

/// <summary>
/// Keeps a local copy of the Public Suffix List (<c>public_suffix_list.dat</c>) in the first writable data folder:
/// downloaded from publicsuffix.org when there is none or the last check is a week old, and validated before it
/// replaces the copy in use. CertCheck has a built-in copy, so DMARC lookups work before the first download and
/// offline.
/// </summary>
/// <param name="folders">The folders to keep the copy in, in order of preference.</param>
/// <param name="client">The HTTP client used to download the list.</param>
/// <param name="time">The clock, or null for the system clock.</param>
public sealed class PublicSuffixListUpdater(IReadOnlyList<string> folders, HttpClient client, TimeProvider? time = null)
{
    /// <summary>The file name of the local copy.</summary>
    public const string FileName = "public_suffix_list.dat";

    /// <summary>
    /// The address the list is published at; publicsuffix.org asks that the list is fetched only from here.
    /// </summary>
    public static readonly Uri DefaultSource = new("https://publicsuffix.org/list/public_suffix_list.dat");

    /// <summary>
    /// How old the last check may get before the list is downloaded again. The list changes every few days, but its
    /// changes rarely affect existing domains; publicsuffix.org asks for at most one download a day.
    /// </summary>
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromDays(7);

    /// <summary>The largest download accepted; the list is about 350 KB.</summary>
    private const int MaxBytes = 8 * 1024 * 1024;

    /// <summary>The clock used to decide whether the copy is stale and to stamp a new download.</summary>
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>Gets the address the list is downloaded from.</summary>
    public Uri Source { get; init; } = DefaultSource;

    /// <summary>Gets how old the last check may get before the list is downloaded again.</summary>
    public TimeSpan MaxAge { get; init; } = DefaultMaxAge;

    /// <summary>Gets the fewest rules a valid list has.</summary>
    public int MinimumRules { get; init; } = PublicSuffixList.DefaultMinimumRules;

    /// <summary>Gets the built-in list used when no newer copy is available.</summary>
    public PublicSuffixList BuiltIn { get; init; } = PublicSuffixList.BuiltIn;

    /// <summary>
    /// Loads the newest valid local copy, or the built-in list when it is newer or there is no usable local copy.
    /// </summary>
    /// <returns>The list to use.</returns>
    public PublicSuffixList LoadLocal()
    {
        foreach (var path in LocalDataFile.Candidates(folders, FileName))
        {
            try
            {
                var local = PublicSuffixList.Load(path, MinimumRules);
                return IsNewer(BuiltIn, local) ? BuiltIn : local;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
            {
                // Damaged or unreadable: try the next one.
            }
        }

        return BuiltIn;
    }

    /// <summary>
    /// Downloads a new copy when there is no local copy or its last check is older than <see cref="MaxAge"/> (or dated
    /// in the future). Never throws except for cancellation: a failed or invalid download keeps <paramref
    /// name="current"/> and says why.
    /// </summary>
    /// <param name="current">The list in use, from <see cref="LoadLocal"/>.</param>
    /// <param name="cancellationToken">Cancels the download.</param>
    /// <returns>The list to use from now on, and what happened.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<PublicSuffixListUpdate> UpdateAsync(PublicSuffixList current, CancellationToken cancellationToken = default)
    {
        // The built-in copy is used when it is newer than the local one, which still records when the list was checked.
        var lastChecked = LocalDataFile.LastChecked(current.Location ?? LocalDataFile.Candidates(folders, FileName).FirstOrDefault());
        if (!LocalDataFile.IsStale(lastChecked, _time.GetUtcNow(), MaxAge))
        {
            return new PublicSuffixListUpdate(current, false, $"{current.Description}, checked {lastChecked:yyyy-MM-dd}: up to date.");
        }

        try
        {
            using var response = await client.GetAsync(Source, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var content = await HttpContentLimit.ReadAsync(response.Content, MaxBytes, "The Public Suffix List download is too large.", cancellationToken)
                .ConfigureAwait(false);

            // Validate before replacing the local copy.
            var list = PublicSuffixList.Parse(content, MinimumRules);
            var path = LocalDataFile.Save(folders, FileName, content, _time.GetUtcNow())
                ?? throw new IOException($"None of these folders can be written: {string.Join(", ", folders)}.");
            list.Location = path;
            return new PublicSuffixListUpdate(IsNewer(BuiltIn, list) ? BuiltIn : list, true, $"Downloaded {list.Description} to {path}.");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException
                                       or OperationCanceledException)
        {
            // OperationCanceledException without cancellation is HttpClient's timeout. Tried again at the next start.
            return new PublicSuffixListUpdate(current, false,
                $"Could not update the Public Suffix List from {Source}: {ex.Message} Keeping {current.Description}.");
        }
    }

    /// <summary>Returns whether <paramref name="a"/> was published after <paramref name="b"/>.</summary>
    /// <param name="a">The first list.</param>
    /// <param name="b">The second list.</param>
    /// <returns>True when both have a publication time and <paramref name="a"/>'s is later.</returns>
    private static bool IsNewer(PublicSuffixList a, PublicSuffixList b) =>
        a.Published is { } first && b.Published is { } second && first > second;
}
