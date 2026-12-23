using CertCheck.Core;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;

namespace CertCheck.App.Services;

/// <summary>Loads a downloaded list and keeps it current, for the services of the individual lists.</summary>
internal static class DataFileService
{
    /// <summary>
    /// Uses the local copy right away, then checks for a newer one. Failures are passed to <paramref name="report"/>,
    /// not thrown, unless cancellation was requested.
    /// </summary>
    /// <typeparam name="TList">The type of list.</typeparam>
    /// <param name="createUpdater">Creates the list's updater with the HTTP client to use.</param>
    /// <param name="timeout">The time limit for the download.</param>
    /// <param name="name">The list's name, to start a sentence with, e.g. "Mozilla's root list".</param>
    /// <param name="use">Called with the list to use from now on, when it changes.</param>
    /// <param name="report">
    /// Called with the list in use (null if none) and a status message after each step, also when something unexpected
    /// fails. May be called on a background thread.
    /// </param>
    /// <param name="cancellationToken">Cancels the check for a newer copy.</param>
    public static async Task LoadAndUpdateAsync<TList>(Func<HttpClient, DataFileUpdater<TList>> createUpdater, TimeSpan timeout, string name,
        Action<TList?> use, Action<TList?, string> report, CancellationToken cancellationToken)
        where TList : DataFileList
    {
        TList? current = null;
        try
        {
            using var client = new HttpClient(DnsHttpHandler.Create()) { Timeout = timeout };
            client.DefaultRequestHeaders.UserAgent.ParseAdd(ProductInfo.UserAgent);
            var updater = createUpdater(client);

            var local = updater.LoadLocal();
            if (local is not null)
            {
                use(local);
                current = local;
                report(local, local.Location is null ? local.Description : $"{local.Description}: {local.Location}");
            }

            var update = await updater.UpdateAsync(local, cancellationToken).ConfigureAwait(false);
            if (!ReferenceEquals(update.List, local))
            {
                use(update.List);
                current = update.List;
            }

            report(update.List, update.Message);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Nothing awaits this task, so the failure is reported rather than lost. The next start tries again.
            report(current, $"{name} could not be loaded or updated: {ex.Message}");
        }
    }
}
