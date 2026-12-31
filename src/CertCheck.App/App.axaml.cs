using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.App.Views;
using CertCheck.Core;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Revocation;

namespace CertCheck.App;

/// <summary>
/// The Avalonia application: loads the resources and styles in <c>App.axaml</c>, creates the main window with its view
/// model and services, and starts loading the trust stores and downloaded data files, and checking for a newer release, in the background.
/// </summary>
public sealed class App : Application
{
    /// <inheritdoc />
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    /// <summary>
    /// Applies the saved theme, creates the main window and its view model, restores the window placement, and starts
    /// loading the operating system's trust store, Mozilla's root list, CCADB's CAA identifiers and the Public Suffix
    /// List, and checking for a newer release (unless turned off), in the background.
    /// The HTTP clients for AIA downloads and revocation checks are disposed when the app exits.
    /// </summary>
    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var settings = new JsonSettingsStore();
            MainWindowViewModel.ApplyTheme(settings.Settings.Theme);

            var window = new MainWindow();
            WindowPlacementTracker.Attach(window, settings);
            var downloader = new HttpAiaDownloader();
            var revocation = new HttpRevocationTransport();
            var viewModel = new MainWindowViewModel(
                new AvaloniaPlatformServices(() => window), settings, () => SystemTrustStore.Shared, downloader, revocation,
                caaIdentifiers: () => CaaIdentifierService.Current,
                publicSuffixes: () => PublicSuffixListService.Current,
                dnssecValidators: async (options, cancellationToken) =>
                {
                    // Used by the Email page and Scan Website, whose other lookups go to the same DNS server: a first
                    // unanswered query is far more likely a lost packet than a blocked server, so it is asked again.
                    // The DNSSEC page does not use these validators; it falls back to the zones' own servers instead.
                    var source = await ResolverSource.CreateAsync(options, cancellationToken);
                    source.AssumeAnswering = true;
                    return new DnssecValidator(source);
                });
            window.DataContext = viewModel;
            desktop.MainWindow = window;

            // Load the OS trust store in the background so the first analysis does not wait for it, then Mozilla's
            // root list for cross-checks (downloaded or refreshed when the local copy is missing or a month old).
            if (OpenSsl.Status.IsAvailable)
            {
                _ = Task.Run(() => PublicRootListService.LoadAndUpdateAsync(SystemTrustStore.Shared,
                    (list, message) => Dispatcher.UIThread.Post(() => viewModel.ShowPublicRoots(list, message))));
            }

            // CCADB's CAA identifiers for the CAA check (downloaded or refreshed when missing locally or a week old).
            _ = Task.Run(() => CaaIdentifierService.LoadAndUpdateAsync(
                (list, message) => Dispatcher.UIThread.Post(() => viewModel.ShowCaaIdentifiers(list, message))));

            // The Public Suffix List for DMARC on the Email page (built in; refreshed when missing or a week old).
            _ = Task.Run(() => PublicSuffixListService.LoadAndUpdateAsync(
                message => Dispatcher.UIThread.Post(() => viewModel.ShowPublicSuffixes(message))));

            // A newer release on GitHub is offered in a banner; the user downloads it in the browser.
            if (settings.Settings.CheckForUpdates)
            {
                _ = Task.Run(() => UpdateService.CheckAsync(
                    (update, message) => Dispatcher.UIThread.Post(() => viewModel.ShowUpdate(update, message))));
            }

            desktop.Exit += (_, _) =>
            {
                downloader.Dispose();
                revocation.Dispose();
            };
        }

        base.OnFrameworkInitializationCompleted();
    }
}
