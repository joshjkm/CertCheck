using CertCheck.Core;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;

namespace CertCheck.App.Services;

/// <summary>
/// Loads Mozilla's root list (curl's CA bundle, <c>cacert.pem</c>) for cross-checks and keeps it current. The copy is
/// kept next to the executable, like the settings, or in the per-user folder (e.g. <c>%APPDATA%\CertCheck</c>) when the
/// program folder is read-only (never inside a macOS app bundle, see <see cref="StorageLocations"/>), and is checked
/// against curl.se once a month.
/// </summary>
public static class PublicRootListService
{
    /// <summary>Gets the folders where the bundle is looked for and saved, in order of preference.</summary>
    public static IReadOnlyList<string> Folders => StorageLocations.Current.DataFolders;

    /// <summary>
    /// Gives <paramref name="store"/> the local copy right away, then checks for a newer one. Failures are passed to
    /// <paramref name="report"/>, not thrown, unless cancellation was requested.
    /// </summary>
    /// <param name="store">The trust store that is given the public roots.</param>
    /// <param name="report">
    /// Called with the list in use (null if none) and a status message after each step, also when something unexpected
    /// fails. May be called on a background thread.
    /// </param>
    /// <param name="cancellationToken">Cancels the check for a newer copy.</param>
    public static async Task LoadAndUpdateAsync(InMemoryTrustStore store, Action<PublicRootList?, string> report,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var client = new HttpClient(DnsHttpHandler.Create()) { Timeout = TimeSpan.FromSeconds(30) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd(ProductInfo.UserAgent);
            var updater = new CaBundleUpdater(Folders, client);

            var local = updater.LoadLocal();
            if (local is not null)
            {
                store.UsePublicRoots(local);
                report(local, $"{local.Description}: {local.Location}");
            }

            var update = await updater.UpdateAsync(local, cancellationToken).ConfigureAwait(false);
            if (!ReferenceEquals(update.List, local))
            {
                store.UsePublicRoots(update.List);
            }

            report(update.List, update.Message);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Nothing awaits this task, so the failure is reported rather than lost. The next start tries again.
            report(store.PublicRoots, $"Mozilla's root list could not be loaded or updated: {ex.Message}");
        }
    }
}
