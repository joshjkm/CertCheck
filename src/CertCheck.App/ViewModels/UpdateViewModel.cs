using CertCheck.App.Services;
using CertCheck.Core.Updates;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>
/// The banner above the pages that offers a newer release: it opens the download for this platform in the browser. The
/// app never downloads or replaces anything itself.
/// </summary>
/// <param name="platform">The platform services, to open links.</param>
/// <param name="settings">The settings, which remember a skipped version.</param>
public sealed partial class UpdateViewModel(IPlatformServices platform, ISettingsStore settings) : ObservableObject
{
    private AvailableUpdate? _update;

    /// <summary>Gets or sets a value indicating whether the banner is shown.</summary>
    [ObservableProperty]
    private bool _isVisible;

    /// <summary>Gets or sets the line under the title: what to do, or what happened to the last click.</summary>
    [ObservableProperty]
    private string? _message;

    /// <summary>Gets the banner's title.</summary>
    public string Title => $"{AppInfo.Name} {_update?.Version} is available";

    /// <summary>Gets the text of the download button.</summary>
    public string DownloadText => _update?.Download is null ? "Open download page" : "Download";

    /// <summary>Shows the banner for a newer release, unless the user chose to skip that version.</summary>
    /// <param name="update">The newer release.</param>
    public void Show(AvailableUpdate update)
    {
        if (update.Version == settings.Settings.SkippedUpdateVersion)
        {
            return;
        }

        _update = update;
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(DownloadText));
        Message = $"You have version {AppInfo.Version}. " + (update.Download is { } download
            ? $"Download {Path.GetFileName(download.LocalPath)} in your browser?"
            : "There is no ready-made download for this platform; see the release page.");
        IsVisible = true;
    }

    /// <summary>Opens the archive for this platform, or the release page when there is none.</summary>
    [RelayCommand]
    private Task DownloadAsync() => _update is { Download: { } download }
        ? OpenAsync(download, $"The download was opened in your browser. To update, close {AppInfo.Name} and replace its files with the new ones.")
        : OpenReleaseNotesAsync();

    /// <summary>Opens the release's page, with its notes.</summary>
    [RelayCommand]
    private Task OpenReleaseNotesAsync() => _update is { } update ? OpenAsync(update.ReleasePage, null) : Task.CompletedTask;

    /// <summary>Hides the banner until the next start.</summary>
    [RelayCommand]
    private void Later() => IsVisible = false;

    /// <summary>Hides the banner and doesn't offer this version again; a later one is offered.</summary>
    [RelayCommand]
    private void Skip()
    {
        settings.Settings.SkippedUpdateVersion = _update?.Version;
        settings.Save();
        IsVisible = false;
    }

    /// <summary>Opens a link in the browser, or shows it when that fails.</summary>
    /// <param name="uri">The link.</param>
    /// <param name="opened">The message when it was opened, or null to keep the current one.</param>
    private async Task OpenAsync(Uri uri, string? opened)
    {
        bool ok;
        try
        {
            ok = await platform.OpenUriAsync(uri);
        }
        catch (Exception)
        {
            // An exception from a command would end the app; the link is shown instead.
            ok = false;
        }

        Message = ok ? opened ?? Message : $"Could not open your browser. The address is {uri.AbsoluteUri}";
    }
}
