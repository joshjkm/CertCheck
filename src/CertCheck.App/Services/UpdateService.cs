using CertCheck.Core;
using CertCheck.Core.Dns;
using CertCheck.Core.Updates;

namespace CertCheck.App.Services;

/// <summary>Checks GitHub for a newer release of CertCheck at startup.</summary>
public static class UpdateService
{
    /// <summary>
    /// Checks for a newer release. A failure (e.g. offline, or GitHub is blocked) is reported in the message, not thrown.
    /// </summary>
    /// <param name="report">
    /// Called once with the newer release, or null when there is none or the check failed, and a status message. Called on
    /// a background thread.
    /// </param>
    /// <param name="cancellationToken">Cancels the check.</param>
    public static async Task CheckAsync(Action<AvailableUpdate?, string> report, CancellationToken cancellationToken = default)
    {
        AvailableUpdate? update = null;
        string message;
        try
        {
            using var client = new HttpClient(DnsHttpHandler.Create()) { Timeout = TimeSpan.FromSeconds(30) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd(ProductInfo.UserAgent);
            update = await new UpdateChecker(client, AppInfo.Version, UpdateChecker.CurrentRuntimeIdentifier)
                .CheckAsync(cancellationToken).ConfigureAwait(false);
            message = update is null ? $"{AppInfo.Name} {AppInfo.Version} is up to date" : $"{AppInfo.Name} {update.Version} is available";
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Nothing awaits this task, so the failure is reported rather than lost. The next start tries again.
            message = $"Could not check for a newer version of {AppInfo.Name}: {ex.Message}";
        }

        report(update, message);
    }
}
