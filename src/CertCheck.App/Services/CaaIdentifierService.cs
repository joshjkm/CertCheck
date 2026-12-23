using CertCheck.Core.Analysis;

namespace CertCheck.App.Services;

/// <summary>
/// Loads CCADB's list of CAA identifiers (the CAA domain names each public CA recognizes, used by the CAA check on Scan
/// Website) and keeps it current. The copy is kept in the same folders as Mozilla's root list and is downloaded again
/// when it is a week old.
/// </summary>
public static class CaaIdentifierService
{
    private static volatile CaaIdentifierList? _current;

    /// <summary>Gets the list in use, or null while none is loaded.</summary>
    public static CaaIdentifierList? Current => _current;

    /// <summary>
    /// Uses the local copy right away, then checks for a newer one. Failures are passed to <paramref name="report"/>,
    /// not thrown, unless cancellation was requested.
    /// </summary>
    /// <param name="report">
    /// Called with the list in use (null if none) and a status message after each step, also when something unexpected
    /// fails. May be called on a background thread.
    /// </param>
    /// <param name="cancellationToken">Cancels the check for a newer copy.</param>
    public static Task LoadAndUpdateAsync(Action<CaaIdentifierList?, string> report, CancellationToken cancellationToken = default) =>
        DataFileService.LoadAndUpdateAsync(client => new CaaIdentifierUpdater(PublicRootListService.Folders, client), TimeSpan.FromSeconds(60),
            "CCADB's CAA identifiers", list => _current = list, report, cancellationToken);
}
