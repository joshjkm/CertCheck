using CertCheck.Core;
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
    public static async Task LoadAndUpdateAsync(Action<string> report, CancellationToken cancellationToken = default)
    {
        try
        {
            using var client = new HttpClient(DnsHttpHandler.Create()) { Timeout = TimeSpan.FromSeconds(60) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd(ProductInfo.UserAgent);
            var updater = new PublicSuffixListUpdater(PublicRootListService.Folders, client);

            var local = updater.LoadLocal();
            _current = local;
            report($"{local.Description}{(local.Location is null ? string.Empty : $": {local.Location}")}");

            var update = await updater.UpdateAsync(local, cancellationToken).ConfigureAwait(false);
            _current = update.List;
            report(update.Message);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Nothing awaits this task, so the failure is reported rather than lost. The next start tries again.
            report($"The Public Suffix List could not be loaded or updated: {ex.Message}");
        }
    }
}
