using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless.XUnit;
using Avalonia.Threading;
using CertCheck.App.Services;
using CertCheck.Core.Pfx;

namespace CertCheck.App.Tests;

/// <summary>
/// Tests for <see cref="JsonSettingsStore"/>: the portable settings file, the fallback location and imports.
/// </summary>
public sealed class JsonSettingsStoreTests : IDisposable
{
    private readonly TempFolder _temp = new();

    /// <summary>Gets the path of the portable settings file, in an "app" folder under the temporary folder.</summary>
    private string PortableFile => Path.Combine(_temp.Path, "app", JsonSettingsStore.FileName);

    /// <summary>Gets the path of the fallback settings file, as if in the user's application data folder.</summary>
    private string FallbackFile => Path.Combine(_temp.Path, "appdata", "CertCheck", "settings.json");

    /// <summary>Verifies that the settings file is CertCheck.settings.json, next to the application.</summary>
    [Fact]
    public void PortablePath_IsNextToTheApplication()
    {
        // The test runner is not inside a macOS app bundle, so the settings are portable on every platform.
        var settingsPath = StorageLocations.Current.SettingsPath;
        Assert.Equal(Path.GetFullPath(AppContext.BaseDirectory), Path.GetDirectoryName(settingsPath) + Path.DirectorySeparatorChar);
        Assert.Equal("CertCheck.settings.json", Path.GetFileName(settingsPath));
        Assert.Equal(AppContext.BaseDirectory, StorageLocations.Current.DataFolders[0]);
    }

    /// <summary>
    /// Verifies that null lists, entries and theme in the file (e.g. edited by hand) become the defaults, so the pages that
    /// read them still open.
    /// </summary>
    [Fact]
    public void NullsInTheFile_BecomeDefaults()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PortableFile)!);
        File.WriteAllText(PortableFile, """
            { "Theme": null, "RecentScanTargets": null, "ScanList": null, "RecentDnsServers": ["192.0.2.53", null], "Organization": "Kept" }
            """);

        var settings = new JsonSettingsStore(PortableFile, FallbackFile).Settings;

        Assert.Equal("System", settings.Theme);
        Assert.Empty(settings.RecentScanTargets);
        Assert.Empty(settings.ScanList);
        Assert.Equal(["192.0.2.53"], settings.RecentDnsServers);
        Assert.Equal("Kept", settings.Organization);
    }

    /// <summary>Verifies that settings saved to the portable file are read back unchanged.</summary>
    [Fact]
    public void Settings_RoundTripThroughThePortableFile()
    {
        var store = new JsonSettingsStore(PortableFile, FallbackFile);
        store.Settings.Theme = "Dark";
        store.Settings.PfxCompatibility = PfxCompatibility.Legacy;
        store.Settings.RecentScanTargets.Add("www.example.com");
        store.Settings.Window = new WindowPlacement { Width = 1234.5, Height = 777, X = -1500, Y = 40, Maximized = true };

        store.Save();
        var reloaded = new JsonSettingsStore(PortableFile, FallbackFile).Settings;

        Assert.Equal(PortableFile, store.Location);
        Assert.False(File.Exists(FallbackFile));
        Assert.False(File.Exists(PortableFile + ".tmp"));
        Assert.Contains("\"Legacy\"", File.ReadAllText(PortableFile));
        Assert.Equal("Dark", reloaded.Theme);
        Assert.Equal(PfxCompatibility.Legacy, reloaded.PfxCompatibility);
        Assert.Equal(["www.example.com"], reloaded.RecentScanTargets);
        Assert.Equal(1234.5, reloaded.Window!.Width);
        Assert.Equal(777, reloaded.Window.Height);
        Assert.Equal(-1500, reloaded.Window.X);
        Assert.Equal(40, reloaded.Window.Y);
        Assert.True(reloaded.Window.Maximized);
    }

    /// <summary>Verifies that the scan list settings are saved, and a file without them gets the defaults.</summary>
    [Fact]
    public void ScanListSettings_RoundTrip_AndOldFilesGetDefaults()
    {
        var store = new JsonSettingsStore(PortableFile, FallbackFile);
        store.Settings.ScanList.AddRange(["a.example.com", "# note", "b.example.com:8443"]);
        store.Settings.ScanListProbeProtocols = true;
        store.Settings.ScanListCheckRevocation = false;
        store.Save();
        var reloaded = new JsonSettingsStore(PortableFile, FallbackFile).Settings;
        Assert.Equal(["a.example.com", "# note", "b.example.com:8443"], reloaded.ScanList);
        Assert.True(reloaded.ScanListProbeProtocols);
        Assert.False(reloaded.ScanListCheckRevocation);

        File.WriteAllText(PortableFile, """{ "Theme": "Light" }""");
        var old = new JsonSettingsStore(PortableFile, FallbackFile).Settings;
        Assert.Empty(old.ScanList);
        Assert.False(old.ScanListProbeProtocols);
        Assert.True(old.ScanListCheckRevocation);
    }

    /// <summary>Verifies that settings only in the fallback file are read and saved to the portable file.</summary>
    [Fact]
    public void SettingsFromTheOldLocation_AreImportedIntoThePortableFile()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FallbackFile)!);
        File.WriteAllText(FallbackFile, """{ "Theme": "Light", "OutputFolder": "D:\\Certs" }""");

        var store = new JsonSettingsStore(PortableFile, FallbackFile);
        Assert.Equal("D:\\Certs", store.Settings.OutputFolder);

        store.Save();
        Assert.Equal(PortableFile, store.Location);
        Assert.Equal("D:\\Certs", new JsonSettingsStore(PortableFile).Settings.OutputFolder);
    }

    /// <summary>Verifies that settings go to the fallback file when the portable one can't be written.</summary>
    [Fact]
    public void ReadOnlyApplicationFolder_FallsBackToTheUserProfile()
    {
        // A file where the application folder should be makes the portable location unwritable.
        Directory.CreateDirectory(_temp.Path);
        File.WriteAllText(Path.Combine(_temp.Path, "app"), "not a folder");

        var store = new JsonSettingsStore(PortableFile, FallbackFile);
        store.Settings.Theme = "Dark";
        store.Save();

        Assert.Equal(FallbackFile, store.Location);
        Assert.Equal("Dark", new JsonSettingsStore(PortableFile, FallbackFile).Settings.Theme);
    }

    /// <summary>
    /// Verifies that settings saved to the fallback file, because the portable file can be read but not written, are
    /// the ones loaded at the next start.
    /// </summary>
    [Fact]
    public void ReadOnlyPortableFile_LoadsTheNewerSettingsFromTheFallback()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PortableFile)!);
        File.WriteAllText(PortableFile, """{ "Theme": "Light" }""");
        File.SetLastWriteTimeUtc(PortableFile, DateTime.UtcNow.AddDays(-1));
        File.SetAttributes(PortableFile, FileAttributes.ReadOnly);
        try
        {
            var store = new JsonSettingsStore(PortableFile, FallbackFile);
            Assert.Equal("Light", store.Settings.Theme);
            store.Settings.Theme = "Dark";
            store.Save();

            Assert.Equal("Dark", new JsonSettingsStore(PortableFile, FallbackFile).Settings.Theme);
        }
        finally
        {
            File.SetAttributes(PortableFile, FileAttributes.Normal);
        }
    }

    /// <summary>
    /// Verifies that a writable portable file is used even when the per-user file, which every copy of CertCheck on
    /// the computer shares, is newer.
    /// </summary>
    [Fact]
    public void WritablePortableFile_IsUsedDespiteANewerFallback()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PortableFile)!);
        Directory.CreateDirectory(Path.GetDirectoryName(FallbackFile)!);
        File.WriteAllText(PortableFile, """{ "Theme": "Light" }""");
        File.SetLastWriteTimeUtc(PortableFile, DateTime.UtcNow.AddDays(-1));
        File.WriteAllText(FallbackFile, """{ "Theme": "Dark" }""");

        Assert.Equal("Light", new JsonSettingsStore(PortableFile, FallbackFile).Settings.Theme);
        Assert.Equal([PortableFile], Directory.GetFiles(Path.GetDirectoryName(PortableFile)!));
    }

    /// <summary>Verifies that settings inside a macOS app bundle are read but the bundle is never written.</summary>
    [Fact]
    public void SettingsInsideAMacAppBundle_AreImportedButNeverWritten()
    {
        var bundleFile = Path.Combine(_temp.Path, "CertCheck.app", "Contents", "MacOS", JsonSettingsStore.FileName);
        var supportFile = Path.Combine(_temp.Path, "Application Support", "CertCheck", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(bundleFile)!);
        const string old = """{ "Theme": "Light", "OutputFolder": "/Users/me/Certs" }""";
        File.WriteAllText(bundleFile, old);

        // A per-user file from earlier versions too: as in those versions, the bundle's copy takes precedence.
        Directory.CreateDirectory(Path.GetDirectoryName(FallbackFile)!);
        File.WriteAllText(FallbackFile, """{ "Theme": "Dark", "OutputFolder": "/Users/me/Older" }""");
        var store = new JsonSettingsStore(supportFile, FallbackFile, [bundleFile]);
        Assert.Equal("/Users/me/Certs", store.Settings.OutputFolder);
        Assert.Equal("Light", store.Settings.Theme);

        store.Settings.Theme = "Dark";
        store.Save();

        Assert.Equal(supportFile, store.Location);
        Assert.Equal(old, File.ReadAllText(bundleFile));
        var reloaded = new JsonSettingsStore(supportFile, FallbackFile, [bundleFile]).Settings;
        Assert.Equal("Dark", reloaded.Theme);
        Assert.Equal("/Users/me/Certs", reloaded.OutputFolder);
    }

    /// <summary>Verifies that a settings file that isn't valid JSON is ignored in favor of the defaults.</summary>
    [Fact]
    public void CorruptFile_StartsWithDefaults()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PortableFile)!);
        File.WriteAllText(PortableFile, "{ this is not json");

        var settings = new JsonSettingsStore(PortableFile).Settings;

        Assert.Equal("System", settings.Theme);
        Assert.Null(settings.Window);
    }

    /// <summary>
    /// Verifies that two running copies sharing a file save only what each of them changed, also when neither found a file
    /// at the start.
    /// </summary>
    [Fact]
    public void TwoCopies_KeepEachOthersChanges()
    {
        var first = new JsonSettingsStore(PortableFile, FallbackFile);
        var second = new JsonSettingsStore(PortableFile, FallbackFile);
        first.Settings.ScanList = ["a.example.com", "b.example.com"];
        first.Save();
        second.Settings.Theme = "Dark";
        second.Save();
        first.Settings.Organization = "Example";
        first.Save();

        var reloaded = new JsonSettingsStore(PortableFile, FallbackFile).Settings;
        Assert.Equal(["a.example.com", "b.example.com"], reloaded.ScanList);
        Assert.Equal("Dark", reloaded.Theme);
        Assert.Equal("Example", reloaded.Organization);
        Assert.Equal([PortableFile], Directory.GetFiles(Path.GetDirectoryName(PortableFile)!));
    }

    /// <summary>
    /// Verifies that values that can't be read (e.g. from a later version) don't discard the other settings, and stay in
    /// the file, like settings this version doesn't know, until they are changed here.
    /// </summary>
    [Fact]
    public void UnknownValues_GetDefaultsAndStayInTheFile()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PortableFile)!);
        File.WriteAllText(PortableFile, """
            { "KeyAlgorithm": "MlDsa65", "Window": { "Width": "wide" }, "ScanList": ["a.example.com"], "FromTheFuture": 1 }
            """);

        var store = new JsonSettingsStore(PortableFile, FallbackFile);
        Assert.Equal(["a.example.com"], store.Settings.ScanList);
        Assert.Equal(new AppSettings().KeyAlgorithm, store.Settings.KeyAlgorithm);
        Assert.Null(store.Settings.Window);
        store.Settings.Theme = "Dark";
        store.Save();

        var json = File.ReadAllText(PortableFile);
        Assert.Contains("MlDsa65", json);
        Assert.Contains("FromTheFuture", json);
        Assert.Equal("Dark", new JsonSettingsStore(PortableFile, FallbackFile).Settings.Theme);
    }

    /// <summary>Verifies that a settings file that isn't valid JSON is kept as a backup when it is replaced.</summary>
    [Fact]
    public void CorruptFile_IsKeptAsABackup()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PortableFile)!);
        File.WriteAllText(PortableFile, "{ this is not json");

        var store = new JsonSettingsStore(PortableFile, FallbackFile);
        store.Settings.Theme = "Dark";
        store.Save();

        Assert.Equal("{ this is not json", File.ReadAllText(PortableFile + JsonSettingsStore.BackupSuffix));
        Assert.Equal("Dark", new JsonSettingsStore(PortableFile, FallbackFile).Settings.Theme);
    }

    /// <summary>
    /// Verifies that when the settings came from the per-user file because the portable one was out of date, a portable file
    /// that has become writable gets all of them.
    /// </summary>
    [Fact]
    public void OutdatedPortableFile_IsReplacedByAllSettings()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PortableFile)!);
        Directory.CreateDirectory(Path.GetDirectoryName(FallbackFile)!);
        File.WriteAllText(PortableFile, "[]");
        File.WriteAllText(FallbackFile, """{ "Theme": "Dark", "Organization": "Example" }""");

        new JsonSettingsStore(PortableFile, FallbackFile).Save();

        Assert.Equal("Example", new JsonSettingsStore(PortableFile).Settings.Organization);
    }

    /// <summary>Deletes the temporary folder.</summary>
    public void Dispose() => _temp.Dispose();
}

/// <summary>
/// Tests for <see cref="StorageLocations"/>, which chooses where settings and data files go on each platform.
/// </summary>
public sealed class StorageLocationsTests
{
    /// <summary>Joins path parts with the separator of the platform the tests run on.</summary>
    /// <returns>The joined path.</returns>
    private static string Combine(params string[] parts) => Path.Combine(parts);

    /// <summary>Verifies that outside a macOS app bundle, settings and data are next to the executable.</summary>
    [Theory]
    [InlineData(false, @"C:\Tools\CertCheck\", @"C:\Users\me\AppData\Roaming", @"C:\Users\me")] // Windows.
    [InlineData(false, "/opt/CertCheck-1.0.0-linux-x64/", "/home/me/.config", "/home/me")] // Linux.
    [InlineData(false, "/home/me/CertCheck.app/Contents/MacOS/", "/home/me/.config", "/home/me")] // Not macOS: only a folder name.
    [InlineData(true, "/Users/me/CertCheck-1.0.0-osx-arm64/", "/Users/me/.config", "/Users/me")] // macOS, not a bundle.
    public void OutsideAMacAppBundle_SettingsAndDataAreNextToTheExecutable(bool macOS, string baseDirectory, string applicationData, string home)
    {
        var locations = StorageLocations.Select(macOS, baseDirectory, applicationData, home);

        Assert.Equal(Combine(baseDirectory, "CertCheck.settings.json"), locations.SettingsPath);
        Assert.Equal(Combine(applicationData, "CertCheck", "settings.json"), locations.SettingsFallbackPath);
        Assert.Empty(locations.SettingsImportPaths);
        Assert.Equal([baseDirectory, Combine(applicationData, "CertCheck")], locations.DataFolders);
    }

    /// <summary>Verifies that inside a macOS app bundle, settings and data go to Application Support.</summary>
    [Theory]
    [InlineData("/Applications/CertCheck.app/Contents/MacOS/")]
    [InlineData("/Users/me/Applications/Tools/CertCheck.app/Contents/MacOS")]
    public void InsideAMacAppBundle_NothingIsWrittenToTheBundle(string baseDirectory)
    {
        var locations = StorageLocations.Select(true, baseDirectory, "/Users/me/.config", "/Users/me");
        var support = Combine("/Users/me", "Library", "Application Support", "CertCheck");

        Assert.Equal(Combine(support, "settings.json"), locations.SettingsPath);
        Assert.Equal(Combine("/Users/me/.config", "CertCheck", "settings.json"), locations.SettingsFallbackPath);
        Assert.Equal([support, Combine("/Users/me/.config", "CertCheck")], locations.DataFolders);

        // Settings saved inside the bundle by earlier versions are still read.
        Assert.Equal([Combine(baseDirectory, "CertCheck.settings.json")], locations.SettingsImportPaths);
        string[] written = [locations.SettingsPath, locations.SettingsFallbackPath, .. locations.DataFolders];
        Assert.All(written, path => Assert.DoesNotContain("CertCheck.app", path));
    }

    /// <summary>Verifies that only a Contents/MacOS folder in a .app folder, in any case, is an app bundle.</summary>
    [Theory]
    [InlineData("/Applications/CertCheck.app/Contents/MacOS/", true)]
    [InlineData("/Applications/CertCheck.app/Contents/MacOS", true)]
    [InlineData("/Volumes/USB/My Tools.APP/contents/macos/", true)]
    [InlineData("/Applications/CertCheck.app/Contents/Resources/", false)]
    [InlineData("/Applications/CertCheck/Contents/MacOS/", false)]
    [InlineData("Contents/MacOS/", false)]
    [InlineData("/opt/CertCheck/", false)]
    public void MacAppBundles_AreRecognized(string directory, bool expected) =>
        Assert.Equal(expected, StorageLocations.IsMacAppBundle(directory));
}

/// <summary>
/// Tests for <see cref="WindowPlacementTracker"/>, which restores and records the window size and position.
/// </summary>
public sealed class WindowPlacementTests
{
    private static readonly Size Minimum = new(1080, 680);
    /// <summary>A 1920 by 1040 pixel primary screen at 100% scaling.</summary>
    private static readonly ScreenArea Primary = new(new PixelRect(0, 0, 1920, 1040), 1.0, IsPrimary: true);

    /// <summary>Fits the saved placement to the screens, with the test's minimum size.</summary>
    /// <returns>The size to use, and the position, or <see langword="null"/> to center the window.</returns>
    private static (Size Size, PixelPoint? Position) Fit(WindowPlacement saved, params ScreenArea[] screens) =>
        WindowPlacementTracker.Fit(saved, screens, Minimum);

    /// <summary>Verifies that a saved placement that fits on the screen is kept.</summary>
    [Fact]
    public void SavedPlacementOnScreen_IsKept()
    {
        var (size, position) = Fit(new WindowPlacement { Width = 1300, Height = 850, X = 200, Y = 100 }, Primary);

        Assert.Equal(new Size(1300, 850), size);
        Assert.Equal(new PixelPoint(200, 100), position);
    }

    /// <summary>Verifies that a window on a monitor left of the primary, at negative coordinates, is kept.</summary>
    [Fact]
    public void WindowOnASecondMonitorLeftOfThePrimary_IsKept()
    {
        var left = new ScreenArea(new PixelRect(-2560, 0, 2560, 1400), 1.0);

        var (_, position) = Fit(new WindowPlacement { Width = 1400, Height = 900, X = -2400, Y = 50 }, Primary, left);

        Assert.Equal(new PixelPoint(-2400, 50), position);
    }

    /// <summary>Verifies that a window on a monitor that is no longer there is centered, keeping its size.</summary>
    [Fact]
    public void WindowOnAMonitorThatIsGone_IsCentered()
    {
        var (size, position) = Fit(new WindowPlacement { Width = 1300, Height = 850, X = 2200, Y = 100 }, Primary);

        Assert.Null(position);
        Assert.Equal(new Size(1300, 850), size);
    }

    /// <summary>Verifies that a window whose title bar would be above the screen is centered.</summary>
    [Fact]
    public void TitleBarAboveTheScreen_IsCentered()
    {
        var (_, position) = Fit(new WindowPlacement { Width = 1300, Height = 850, X = 100, Y = -400 }, Primary);

        Assert.Null(position);
    }

    /// <summary>Verifies that a window larger than the screen is shrunk and moved back onto it.</summary>
    [Fact]
    public void WindowLargerThanTheScreen_IsShrunkAndPulledBack()
    {
        var laptop = new ScreenArea(new PixelRect(0, 0, 1366, 728), 1.0, IsPrimary: true);

        var (size, position) = Fit(new WindowPlacement { Width = 2400, Height = 1300, X = 300, Y = 20 }, laptop);

        Assert.Equal(1350, size.Width);
        Assert.Equal(688, size.Height);
        // Moved left to fit; 20 px of overhang at the bottom is tolerated.
        Assert.Equal(new PixelPoint(0, 20), position);
    }

    /// <summary>Verifies that on a scaled screen the size is limited in device-independent units.</summary>
    [Fact]
    public void HighDpiScreen_LimitsSizeInDeviceIndependentUnits()
    {
        var scaled = new ScreenArea(new PixelRect(0, 0, 2880, 1800), 2.0, IsPrimary: true);

        var (size, _) = Fit(new WindowPlacement { Width = 1600, Height = 1000, X = 100, Y = 100 }, scaled);

        Assert.Equal(1424, size.Width);
        Assert.Equal(860, size.Height);
    }

    /// <summary>Verifies that the default size is shrunk to fit a 1080p screen at 125% and centered.</summary>
    [Fact]
    public void DefaultSize_IsShrunkToFitA1080pScreenAt125Percent()
    {
        var screen = new ScreenArea(new PixelRect(0, 0, 1920, 1032), 1.25, IsPrimary: true);

        var (size, position) = Fit(new WindowPlacement { Width = 1400, Height = 920 }, screen);

        Assert.Null(position);
        Assert.Equal(1400, size.Width);
        Assert.Equal(1032 / 1.25 - 40, size.Height, 3);
    }

    /// <summary>Verifies that a saved size below the minimum is raised to the minimum.</summary>
    [Fact]
    public void TooSmall_IsRaisedToTheMinimum()
    {
        var (size, _) = Fit(new WindowPlacement { Width = 300, Height = 200 }, Primary);

        Assert.Equal(Minimum, size);
    }

    /// <summary>Verifies that a window that overhangs the screen edge slightly keeps its position.</summary>
    [Fact]
    public void SlightOverhang_IsLeftAlone()
    {
        // For example, a window snapped to the right edge, where Windows' invisible resize border overhangs a little.
        var (_, position) = Fit(new WindowPlacement { Width = 1200, Height = 850, X = 1920 - 1216 + 7, Y = 0 }, Primary);

        Assert.Equal(new PixelPoint(1920 - 1216 + 7, 0), position);
    }

    /// <summary>Verifies that the tracker applies the saved size and saves the size once on closing.</summary>
    [AvaloniaFact]
    public void Tracker_RestoresAndRecordsTheWindow()
    {
        var store = new InMemorySettingsStore();
        store.Settings.Window = new WindowPlacement { Width = 1111, Height = 707 };
        var window = new Window { Width = 1400, Height = 920, MinWidth = 800, MinHeight = 600 };

        WindowPlacementTracker.Attach(window, store);
        Assert.Equal(1111, window.Width);
        Assert.Equal(707, window.Height);

        window.Show();
        window.Width = 1222;
        window.Height = 744;
        Dispatcher.UIThread.RunJobs();
        window.Close();

        Assert.Equal(1, store.SaveCount);
        Assert.Equal(1222, store.Settings.Window!.Width);
        Assert.Equal(744, store.Settings.Window.Height);
        Assert.False(store.Settings.Window.Maximized);
    }

    /// <summary>Verifies that a maximized, then minimized window is saved maximized, with its restored size.</summary>
    [AvaloniaFact]
    public void Tracker_RemembersMaximizedWithTheRestoredSize()
    {
        var store = new InMemorySettingsStore();
        var window = new Window { Width = 1000, Height = 700 };
        WindowPlacementTracker.Attach(window, store);
        window.Show();
        Dispatcher.UIThread.RunJobs();

        window.WindowState = WindowState.Maximized;
        Dispatcher.UIThread.RunJobs();
        window.WindowState = WindowState.Minimized;
        Dispatcher.UIThread.RunJobs();
        window.Close();

        Assert.True(store.Settings.Window!.Maximized);
        Assert.Equal(1000, store.Settings.Window.Width);
    }
}
