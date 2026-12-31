using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Updates;

namespace CertCheck.App.Tests;

/// <summary>Tests for <see cref="UpdateViewModel"/>, the banner that offers a newer release.</summary>
public sealed class UpdateViewModelTests
{
    private static readonly Uri Page = new("https://github.com/joshjkm/CertCheck/releases/tag/v99.0.0");
    private static readonly Uri Archive = new("https://github.com/joshjkm/CertCheck/releases/download/v99.0.0/CertCheck-99.0.0-win-x64.zip");
    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();

    /// <summary>Creates the banner's view model with the fake services.</summary>
    private UpdateViewModel Create() => new(_platform, _settings);

    /// <summary>Verifies that the banner names the version and archive, and Download opens the archive.</summary>
    [Fact]
    public async Task Download_OpensTheArchiveForThisPlatform()
    {
        var vm = Create();
        Assert.False(vm.IsVisible);

        vm.Show(new AvailableUpdate("99.0.0", Page, Archive));
        Assert.True(vm.IsVisible);
        Assert.Equal("CertCheck 99.0.0 is available", vm.Title);
        Assert.Contains("CertCheck-99.0.0-win-x64.zip", vm.Message);

        await vm.DownloadCommand.ExecuteAsync(null);
        Assert.Equal([Archive], _platform.OpenedUris);
        Assert.Contains("replace its files", vm.Message);
    }

    /// <summary>Verifies that without an archive for this platform, the button opens the release page.</summary>
    [Fact]
    public async Task Download_WithoutAnArchive_OpensTheReleasePage()
    {
        var vm = Create();
        vm.Show(new AvailableUpdate("99.0.0", Page, null));
        Assert.Equal("Open download page", vm.DownloadText);
        await vm.DownloadCommand.ExecuteAsync(null);
        Assert.Equal([Page], _platform.OpenedUris);
    }

    /// <summary>Verifies that the address is shown when the browser can't be opened.</summary>
    [Fact]
    public async Task Download_WhenTheBrowserCannotBeOpened_ShowsTheAddress()
    {
        _platform.Failure = new InvalidOperationException("No browser");
        var vm = Create();
        vm.Show(new AvailableUpdate("99.0.0", Page, Archive));
        await vm.DownloadCommand.ExecuteAsync(null);
        Assert.Contains(Archive.AbsoluteUri, vm.Message);
    }

    /// <summary>Verifies that Later hides the banner without remembering anything.</summary>
    [Fact]
    public void Later_HidesTheBannerUntilTheNextStart()
    {
        var vm = Create();
        vm.Show(new AvailableUpdate("99.0.0", Page, Archive));
        vm.LaterCommand.Execute(null);
        Assert.False(vm.IsVisible);
        Assert.Equal(0, _settings.SaveCount);
    }

    /// <summary>Verifies that a skipped version isn't offered again, but a later one is.</summary>
    [Fact]
    public void Skip_IsRememberedForThatVersionOnly()
    {
        var vm = Create();
        vm.Show(new AvailableUpdate("99.0.0", Page, Archive));
        vm.SkipCommand.Execute(null);
        Assert.False(vm.IsVisible);
        Assert.Equal(1, _settings.SaveCount);

        var next = Create();
        next.Show(new AvailableUpdate("99.0.0", Page, Archive));
        Assert.False(next.IsVisible);
        next.Show(new AvailableUpdate("99.0.1", Page, Archive));
        Assert.True(next.IsVisible);
    }
}
