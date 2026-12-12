using System.Net;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Analysis;

/// <summary>Result of <see cref="CaBundleUpdater.UpdateAsync"/>.</summary>
/// <param name="List">The current list, or null when there is no usable local copy and the download failed.</param>
/// <param name="Downloaded">A value indicating whether a new bundle was downloaded and saved.</param>
/// <param name="Message">A description of what happened, for logs and tooltips.</param>
public sealed record CaBundleUpdate(PublicRootList? List, bool Downloaded, string Message);

/// <summary>
/// Keeps a local copy of curl's CA bundle (Mozilla's root list, <see cref="DefaultSource"/>). The copy is saved in
/// the first writable of the given folders (normally the application folder, then a per-user folder) and is checked
/// again once the last successful check is older than <see cref="MaxAge"/>. The check is a conditional request, so an
/// unchanged bundle isn't downloaded again; curl publishes a new bundle only when Mozilla's list changes.
/// </summary>
/// <param name="folders">The folders to keep the copy in, most preferred first.</param>
/// <param name="client">The HTTP client that downloads the bundle.</param>
/// <param name="time">The clock, or null for the system clock.</param>
public sealed class CaBundleUpdater(IReadOnlyList<string> folders, HttpClient client, TimeProvider? time = null)
{
    /// <summary>The file name of the local copy.</summary>
    public const string FileName = "cacert.pem";

    /// <summary>The address of curl's CA bundle.</summary>
    public static readonly Uri DefaultSource = new("https://curl.se/ca/cacert.pem");

    /// <summary>
    /// The default <see cref="MaxAge"/>. Mozilla changes its list a few times a year, and distrust decisions take
    /// effect months after they are announced.
    /// </summary>
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromDays(30);

    /// <summary>The largest download accepted.</summary>
    private const int MaxBytes = 4 * 1024 * 1024;

    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>Gets the address the bundle is downloaded from.</summary>
    public Uri Source { get; init; } = DefaultSource;

    /// <summary>Gets how long after the last successful check the bundle is checked again.</summary>
    public TimeSpan MaxAge { get; init; } = DefaultMaxAge;

    /// <summary>Gets the fewest roots a valid bundle has; fewer means a truncated or wrong download.</summary>
    public int MinimumRoots { get; init; } = PublicRootList.DefaultMinimumRoots;

    /// <summary>
    /// Loads the most recently checked valid copy from the folders. The file's modification time is the time of the
    /// last successful check.
    /// </summary>
    /// <returns>The list, or null when there is no valid copy.</returns>
    public PublicRootList? LoadLocal()
    {
        foreach (var path in LocalDataFile.Candidates(folders, FileName))
        {
            try
            {
                return PublicRootList.Load(path, MinimumRoots);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or OpenSslException)
            {
                // Damaged or unreadable: try the next one.
            }
        }

        return null;
    }

    /// <summary>
    /// Checks for a newer bundle when <paramref name="current"/> (from <see cref="LoadLocal"/>) is missing or was last
    /// checked more than <see cref="MaxAge"/> ago, or at a time in the future (the clock was wrong when it was saved).
    /// Never throws except for cancellation: on failure it returns <paramref name="current"/> and says why. Lists are
    /// never disposed here, because callers may still be using them.
    /// </summary>
    /// <param name="current">The list in use, or null when there is none.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The list to use from now on, and what happened.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<CaBundleUpdate> UpdateAsync(PublicRootList? current, CancellationToken cancellationToken = default)
    {
        var lastChecked = LocalDataFile.LastChecked(current?.Location);
        if (current is not null && !LocalDataFile.IsStale(lastChecked, _time.GetUtcNow(), MaxAge))
        {
            return new CaBundleUpdate(current, false, $"{current.Description}, checked {PublicRootList.FormatDate(lastChecked)}: up to date.");
        }

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Source);
            if (current is not null)
            {
                // curl.se's Last-Modified is the bundle's "Certificate data from Mozilla as of" date. Asking with that
                // date, rather than the file's, still gets the new bundle when an old one was copied into the folder
                // recently.
                request.Headers.IfModifiedSince = current.MozillaDate ?? lastChecked;
            }

            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotModified && current is not null)
            {
                MarkChecked(current);
                return new CaBundleUpdate(current, false, $"{current.Description}: unchanged on {Source.Host}.");
            }

            response.EnsureSuccessStatusCode();
            var content = await HttpContentLimit.ReadAsync(response.Content, MaxBytes, "The CA bundle is too large.", cancellationToken).ConfigureAwait(false);

            // Validate before replacing the local copy.
            var list = PublicRootList.Parse(content, minimumRoots: MinimumRoots);
            if (LocalDataFile.Save(folders, FileName, content, _time.GetUtcNow()) is not { } path)
            {
                list.Dispose();
                throw new IOException($"None of these folders can be written: {string.Join(", ", folders)}.");
            }

            list.Location = path;
            return new CaBundleUpdate(list, true, $"Downloaded {list.Description} ({list.Roots.Count} roots) to {path}.");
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
            return new CaBundleUpdate(current, false, $"Could not update the CA bundle from {Source}: {ex.Message} {keeping}");
        }
    }

    /// <summary>Records a successful check of a list loaded from a file.</summary>
    private void MarkChecked(PublicRootList local)
    {
        if (local.Location is not { } path)
        {
            // Not loaded from a file: nothing records the check, so the next start checks again.
            return;
        }

        LocalDataFile.MarkChecked(path, folders, FileName, _time.GetUtcNow());
    }
}
