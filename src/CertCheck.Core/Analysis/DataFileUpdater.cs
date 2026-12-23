using System.Net;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Analysis;

/// <summary>A list that CertCheck downloads and keeps a local copy of (see <see cref="DataFileUpdater{TList}"/>).</summary>
public abstract class DataFileList
{
    /// <summary>
    /// Gets the file the list was loaded from, or null. Set once, when a downloaded list has been saved.
    /// </summary>
    public string? Location { get; internal set; }

    /// <summary>Gets a short description for the user, with the list's date or size.</summary>
    public abstract string Description { get; }
}

/// <summary>Result of <see cref="DataFileUpdater{TList}.UpdateAsync"/>.</summary>
/// <typeparam name="TList">The type of list.</typeparam>
/// <param name="List">The list to use from now on, or null when there is no usable copy and the download failed.</param>
/// <param name="Downloaded">A value indicating whether a new copy was downloaded and saved.</param>
/// <param name="Message">A description of what happened, for logs and tooltips.</param>
public sealed record DataFileUpdate<TList>(TList? List, bool Downloaded, string Message)
    where TList : DataFileList;

/// <summary>
/// Keeps a local copy of a published list in the first writable of the given folders (normally the application folder,
/// then a per-user folder). The copy's modification time is the time of the last successful check; the list is checked
/// again once that is older than <see cref="MaxAge"/>. A download is validated before it replaces the copy.
/// </summary>
/// <typeparam name="TList">The type of list.</typeparam>
/// <param name="folders">The folders to keep the copy in, most preferred first.</param>
/// <param name="client">The HTTP client that downloads the list.</param>
/// <param name="time">The clock, or null for the system clock.</param>
/// <param name="source">The default address of the list.</param>
/// <param name="maxAge">The default <see cref="MaxAge"/>.</param>
public abstract class DataFileUpdater<TList>(IReadOnlyList<string> folders, HttpClient client, TimeProvider? time, Uri source,
    TimeSpan maxAge)
    where TList : DataFileList
{
    private readonly TimeProvider _time = time ?? TimeProvider.System;

    /// <summary>Gets the address the list is downloaded from.</summary>
    public Uri Source { get; init; } = source;

    /// <summary>Gets how long after the last successful check the list is checked again.</summary>
    public TimeSpan MaxAge { get; init; } = maxAge;

    /// <summary>Gets the file name of the local copy.</summary>
    protected abstract string LocalFileName { get; }

    /// <summary>Gets the list's name for messages, e.g. "the CA bundle".</summary>
    protected abstract string ListName { get; }

    /// <summary>Gets the largest download accepted, in bytes.</summary>
    protected abstract int MaxBytes { get; }

    /// <summary>Gets the copies that exist, most recently checked first.</summary>
    protected IEnumerable<string> LocalCopies => LocalDataFile.Candidates(folders, LocalFileName);

    /// <summary>Parses and validates the list.</summary>
    /// <param name="content">The content of the file.</param>
    /// <returns>The list.</returns>
    /// <exception cref="InvalidDataException">The content isn't a valid copy of the list.</exception>
    protected abstract TList Parse(byte[] content);

    /// <summary>
    /// Loads the most recently checked valid copy from the folders.
    /// </summary>
    /// <returns>The list, or null when there is no valid copy.</returns>
    public virtual TList? LoadLocal()
    {
        foreach (var path in LocalCopies)
        {
            try
            {
                var list = Parse(File.ReadAllBytes(path));
                list.Location = path;
                return list;
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or OpenSslException)
            {
                // Damaged or unreadable: try the next one.
            }
        }

        return null;
    }

    /// <summary>
    /// Checks for a newer list when <paramref name="current"/> (from <see cref="LoadLocal"/>) is missing or was last
    /// checked more than <see cref="MaxAge"/> ago, or at a time in the future (the clock was wrong when it was saved).
    /// Never throws except for cancellation: on failure it returns <paramref name="current"/> and says why. Lists in use
    /// are never disposed here, because callers may still be using them.
    /// </summary>
    /// <param name="current">The list in use, or null when there is none.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The list to use from now on, and what happened.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<DataFileUpdate<TList>> UpdateAsync(TList? current, CancellationToken cancellationToken = default)
    {
        var lastChecked = LastChecked(current);
        if (current is not null && !LocalDataFile.IsStale(lastChecked, _time.GetUtcNow(), MaxAge))
        {
            return new DataFileUpdate<TList>(current, false, $"{current.Description}, checked {PublicRootList.FormatDate(lastChecked)}: up to date.");
        }

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, Source);
            request.Headers.IfModifiedSince = current is null ? null : IfModifiedSince(current, lastChecked);
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotModified && current is not null)
            {
                // Without a file, nothing records the check, so the next start checks again.
                if (current.Location is { } checkedPath)
                {
                    LocalDataFile.MarkChecked(checkedPath, folders, LocalFileName, _time.GetUtcNow());
                }

                return new DataFileUpdate<TList>(current, false, $"{current.Description}: unchanged on {Source.Host}.");
            }

            response.EnsureSuccessStatusCode();
            var content = await HttpContentLimit.ReadAsync(response.Content, MaxBytes, $"The download of {ListName} is too large.", cancellationToken)
                .ConfigureAwait(false);

            // Validate before replacing the local copy.
            var list = Parse(content);
            if (LocalDataFile.Save(folders, LocalFileName, content, _time.GetUtcNow()) is not { } path)
            {
                (list as IDisposable)?.Dispose();
                throw new IOException($"None of these folders can be written: {string.Join(", ", folders)}.");
            }

            list.Location = path;
            return new DataFileUpdate<TList>(Newest(list), true, $"Downloaded {list.Description} to {path}.");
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
            return new DataFileUpdate<TList>(current, false, $"Could not update {ListName} from {Source}: {ex.Message} {keeping}");
        }
    }

    /// <summary>Returns when the list in use was last checked.</summary>
    /// <param name="current">The list in use, or null.</param>
    /// <returns>The time of the last successful check, or <see cref="DateTimeOffset.MinValue"/> when it isn't known.</returns>
    protected virtual DateTimeOffset LastChecked(TList? current) => LocalDataFile.LastChecked(current?.Location);

    /// <summary>
    /// Returns the date for a conditional request, so an unchanged list isn't downloaded again; null (the default) for a
    /// source that doesn't support it.
    /// </summary>
    /// <param name="current">The list in use.</param>
    /// <param name="lastChecked">When it was last checked.</param>
    /// <returns>The date, or null to download the list whatever its age.</returns>
    protected virtual DateTimeOffset? IfModifiedSince(TList current, DateTimeOffset lastChecked) => null;

    /// <summary>Returns the list to use when <paramref name="list"/> has been loaded: itself, or a newer built-in one.</summary>
    /// <param name="list">The list loaded or downloaded.</param>
    /// <returns>The list to use.</returns>
    protected virtual TList Newest(TList list) => list;
}
