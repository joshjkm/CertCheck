using CertCheck.Core;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;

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
    public static async Task LoadAndUpdateAsync(Action<CaaIdentifierList?, string> report, CancellationToken cancellationToken = default)
    {
        try
        {
            using var client = new HttpClient(DnsHttpHandler.Create()) { Timeout = TimeSpan.FromSeconds(60) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd(ProductInfo.UserAgent);
            var updater = new CaaIdentifierUpdater(PublicRootListService.Folders, client);

            var local = updater.LoadLocal();
            if (local is not null)
            {
                _current = local;
                report(local, $"{local.Description}: {local.Location}");
            }

            var update = await updater.UpdateAsync(local, cancellationToken).ConfigureAwait(false);
            _current = update.List;
            report(update.List, update.Message);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Nothing awaits this task, so the failure is reported rather than lost. The next start tries again.
            report(_current, $"CCADB's CAA identifiers could not be loaded or updated: {ex.Message}");
        }
    }
}
