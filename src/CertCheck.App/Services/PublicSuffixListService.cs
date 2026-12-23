using CertCheck.Core.Dns;

namespace CertCheck.App.Services;

/// <summary>
/// Loads the Public Suffix List (which the Email page's DMARC check uses to find a domain's Organizational Domain) and
/// keeps it current. The copy is kept in the same folders as Mozilla's root list and is downloaded again when it is a
/// week old; until then, and when no download succeeds, the copy built into CertCheck is used.
/// </summary>
public static class PublicSuffixListService
{
    /// <summary>The list in use; null until <see cref="LoadAndUpdateAsync"/> has loaded one.</summary>
    private static volatile PublicSuffixList? _current;

    /// <summary>Gets the list in use, or null while none is loaded (the built-in copy then applies).</summary>
    public static PublicSuffixList? Current => _current;

    /// <summary>
    /// Uses the newest local or built-in copy right away, then checks for a newer one. Failures are passed to
    /// <paramref name="report"/>, not thrown, unless cancellation was requested.
    /// </summary>
    /// <param name="report">
    /// Called with a status message after each step, also when something unexpected fails. May be called on a
    /// background thread.
    /// </param>
    /// <param name="cancellationToken">Cancels the check for a newer copy.</param>
    public static Task LoadAndUpdateAsync(Action<string> report, CancellationToken cancellationToken = default) =>
        DataFileService.LoadAndUpdateAsync(client => new PublicSuffixListUpdater(PublicRootListService.Folders, client), TimeSpan.FromSeconds(60),
            "The Public Suffix List", list => _current = list, (_, message) => report(message), cancellationToken);
}
