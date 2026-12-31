using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using CertCheck.Core.Certificates;
using CertCheck.Core.Pfx;

namespace CertCheck.App.Services;

/// <summary>
/// Preferences remembered between sessions (no secrets are stored). The lists and the theme are never null, also when the
/// settings file says so (e.g. edited by hand).
/// </summary>
public sealed class AppSettings
{
    /// <summary>
    /// Gets or sets the folder that PFX, key and CSR files are saved to, or null for <see cref="DefaultOutputFolder"/>.
    /// </summary>
    public string? OutputFolder { get; set; }
    /// <summary>Gets or sets the theme: <c>System</c>, <c>Light</c> or <c>Dark</c>.</summary>
    public string Theme { get; set => field = value ?? "System"; } = "System";
    /// <summary>Gets or sets the organization (O) last entered on the Key &amp; CSR page.</summary>
    public string? Organization { get; set; }
    /// <summary>Gets or sets the organizational unit (OU) last entered on the Key &amp; CSR page.</summary>
    public string? OrganizationalUnit { get; set; }
    /// <summary>Gets or sets the city or locality (L) last entered on the Key &amp; CSR page.</summary>
    public string? Locality { get; set; }
    /// <summary>Gets or sets the state or province (ST) last entered on the Key &amp; CSR page.</summary>
    public string? State { get; set; }
    /// <summary>Gets or sets the country code (C) last entered on the Key &amp; CSR page.</summary>
    public string? Country { get; set; }
    /// <summary>Gets or sets the email address last entered on the Key &amp; CSR page.</summary>
    public string? Email { get; set; }
    /// <summary>Gets or sets the key type last chosen on the Key &amp; CSR page.</summary>
    public KeyAlgorithm KeyAlgorithm { get; set; } = KeyAlgorithm.Rsa2048;
    /// <summary>Gets or sets the PFX compatibility last chosen on the Verify &amp; Build PFX page.</summary>
    public PfxCompatibility PfxCompatibility { get; set; } = PfxCompatibility.Modern;
    /// <summary>Gets or sets a value indicating whether building a PFX also saves PEM files.</summary>
    public bool WritePemFiles { get; set; } = true;
    /// <summary>Gets or sets a value indicating whether Scan Website tests protocol versions.</summary>
    public bool ProbeProtocols { get; set; } = true;
    /// <summary>Gets or sets a value indicating whether Scan Website checks revocation.</summary>
    public bool CheckRevocation { get; set; } = true;
    /// <summary>Gets or sets the targets recently scanned on Scan Website, most recent first.</summary>
    public List<string> RecentScanTargets { get; set => field = WithoutNulls(value); } = [];

    /// <summary>Gets or sets the lines of the Scan List page (hosts and <c>#</c> comments), as typed.</summary>
    public List<string> ScanList { get; set => field = WithoutNulls(value); } = [];

    /// <summary>Gets or sets a value indicating whether the Scan List tests protocol versions.</summary>
    public bool ScanListProbeProtocols { get; set; }

    /// <summary>Gets or sets a value indicating whether the Scan List checks revocation.</summary>
    public bool ScanListCheckRevocation { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the DNSSEC page also asks each name server of the zone directly.
    /// </summary>
    public bool DnssecCheckServers { get; set; } = true;

    /// <summary>
    /// Gets or sets the DNS servers recently used on the pages that query DNS, most recent first; see
    /// <see cref="DnsServerHistory"/>.
    /// </summary>
    public List<string> RecentDnsServers { get; set => field = WithoutNulls(value); } = [];

    /// <summary>
    /// Gets or sets a value indicating whether to check GitHub for a newer release at startup. Only changed by editing the
    /// settings file.
    /// </summary>
    public bool CheckForUpdates { get; set; } = true;

    /// <summary>Gets or sets the release the user chose to skip, e.g. <c>1.2.3</c>, or null.</summary>
    public string? SkippedUpdateVersion { get; set; }

    /// <summary>Gets or sets the main window's bounds from the last session.</summary>
    public WindowPlacement? Window { get; set; }

    /// <summary>Gets the default output folder: <c>CertCheck</c> in the user's Documents folder.</summary>
    public static string DefaultOutputFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "CertCheck");

    /// <summary>Returns the list without null entries, or an empty list for null.</summary>
    private static List<string> WithoutNulls(IEnumerable<string?>? list) => list?.OfType<string>().ToList() ?? [];
}

/// <summary>
/// Window bounds in the "restored" (not maximized) state. Width and height are device-independent units (as used by
/// <c>Window.Width</c>); X and Y are screen pixels (as used by <c>Window.Position</c>).
/// </summary>
public sealed class WindowPlacement
{
    /// <summary>Gets or sets the width of the client area, in device-independent units.</summary>
    public double Width { get; set; }
    /// <summary>Gets or sets the height of the client area, in device-independent units.</summary>
    public double Height { get; set; }
    /// <summary>Gets or sets the window's horizontal position in screen pixels, or null to center the window.</summary>
    public int? X { get; set; }
    /// <summary>Gets or sets the window's vertical position in screen pixels, or null to center the window.</summary>
    public int? Y { get; set; }
    /// <summary>Gets or sets a value indicating whether the window was maximized.</summary>
    public bool Maximized { get; set; }
}

/// <summary>Holds the <see cref="AppSettings"/> and saves them.</summary>
public interface ISettingsStore
{
    /// <summary>Gets the settings; changes are kept when <see cref="Save"/> is called.</summary>
    AppSettings Settings { get; }

    /// <summary>Saves <see cref="Settings"/>.</summary>
    void Save();
}

/// <summary>A settings store that keeps the settings in memory only and counts the saves, for tests.</summary>
/// <param name="settings">The initial settings, or null for the defaults.</param>
public sealed class InMemorySettingsStore(AppSettings? settings = null) : ISettingsStore
{
    /// <inheritdoc />
    public AppSettings Settings { get; } = settings ?? new AppSettings();

    /// <summary>Gets the number of times <see cref="Save"/> was called.</summary>
    public int SaveCount { get; private set; }

    /// <summary>Counts the call; nothing is written.</summary>
    public void Save() => SaveCount++;
}

/// <summary>
/// Stores settings as JSON in <c>CertCheck.settings.json</c> next to the executable, so the app is portable (copy the
/// folder and the settings go with it). When that folder cannot be written (e.g. under Program Files), settings are
/// saved to the per-user folder (e.g. <c>%APPDATA%\CertCheck\settings.json</c>) instead, and read from there as long as
/// that file is newer and the portable one still cannot be written. Settings found only there
/// (from earlier versions) are imported and written to the portable file on the next save. A macOS app bundle is never
/// written to; see <see cref="StorageLocations"/>.
/// <para>
/// Several running copies can share a file: saving changes only the settings this copy changed. A value that can't be
/// read (e.g. from a later version) gets its default and stays in the file until it is changed here; a file that isn't
/// valid JSON is kept as a <see cref="BackupSuffix"/> file before it is replaced.
/// </para>
/// </summary>
public sealed class JsonSettingsStore : ISettingsStore
{
    /// <summary>The name of the portable settings file next to the executable.</summary>
    public const string FileName = "CertCheck.settings.json";

    /// <summary>The suffix of the backup of an unreadable settings file.</summary>
    public const string BackupSuffix = ".bad";

    private readonly string? _fallbackPath;
    /// <summary>
    /// The settings files that were there at the start but weren't used, because they are unreadable or out of date: the
    /// first save replaces them rather than adding to them.
    /// </summary>
    private readonly List<string> _unused;
    /// <summary>The settings as last loaded or saved, to tell which ones this copy changed.</summary>
    private JsonObject _saved;

    /// <summary>
    /// Initializes a new instance of the <see cref="JsonSettingsStore"/> class at
    /// <see cref="StorageLocations.Current"/>: normally next to the executable, with the per-user fallback.
    /// </summary>
    public JsonSettingsStore()
        : this(StorageLocations.Current.SettingsPath, StorageLocations.Current.SettingsFallbackPath, StorageLocations.Current.SettingsImportPaths)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="JsonSettingsStore"/> class and loads the settings from the first
    /// location that has them, or starts with the defaults. The fallback comes first when settings were saved there
    /// because <paramref name="path"/> cannot be written.
    /// </summary>
    /// <param name="path">Where settings are saved.</param>
    /// <param name="fallbackPath">Where settings are saved when <paramref name="path"/> cannot be written.</param>
    /// <param name="importPaths">
    /// Where earlier versions saved settings: read when <paramref name="path"/> has none (before
    /// <paramref name="fallbackPath"/>), never written.
    /// </param>
    public JsonSettingsStore(string path, string? fallbackPath = null, IReadOnlyList<string>? importPaths = null)
    {
        Location = path;
        _fallbackPath = fallbackPath;
        string?[] sources = fallbackPath is not null && IsSuperseded(path, fallbackPath)
            ? [fallbackPath, path, .. (importPaths ?? [])]
            : [path, .. (importPaths ?? []), fallbackPath];
        var (source, loaded) = sources.OfType<string>().Select(p => (Path: p, Settings: Load(p))).FirstOrDefault(s => s.Settings is not null);
        Settings = loaded ?? new AppSettings();
        _saved = ToJson(Settings);
        _unused = new[] { path, fallbackPath }.OfType<string>().Where(p => p != source && File.Exists(p)).ToList();
    }

    /// <inheritdoc />
    public AppSettings Settings { get; }

    /// <summary>
    /// Gets where settings are saved; changes to the fallback when the portable location is read-only.
    /// </summary>
    public string Location { get; private set; }

    /// <summary>
    /// Saves the settings changed since they were loaded or last saved to <see cref="Location"/>, or to the fallback path when that cannot be written, which then
    /// becomes the <see cref="Location"/>. I/O and access errors are ignored.
    /// </summary>
    public void Save()
    {
        var current = ToJson(Settings);
        if (!TryWrite(Location, current))
        {
            // Preferences are a convenience; never fail the app because they cannot be written.
            if (_fallbackPath is null || _fallbackPath == Location || !TryWrite(_fallbackPath, current))
            {
                return;
            }

            Location = _fallbackPath;
        }

        _saved = current;
    }

    /// <summary>Returns the settings as JSON.</summary>
    private static JsonObject ToJson(AppSettings settings) =>
        JsonSerializer.SerializeToNode(settings, SettingsJsonContext.Default.AppSettings)!.AsObject();

    /// <summary>
    /// Returns the path to write a new version of a file to before it replaces the file; different for each running copy.
    /// </summary>
    private static string TemporaryPath(string path) => $"{path}.{Environment.ProcessId}.tmp";

    /// <summary>
    /// Returns whether the settings at <paramref name="path"/> are out of date because later ones could only be saved at
    /// <paramref name="fallbackPath"/>. A newer fallback alone isn't enough: every copy of CertCheck on the computer shares
    /// it, so next to a writable file it belongs to another copy.
    /// </summary>
    private static bool IsSuperseded(string path, string fallbackPath)
    {
        try
        {
            return File.Exists(path) && File.Exists(fallbackPath) &&
                   File.GetLastWriteTimeUtc(fallbackPath) > File.GetLastWriteTimeUtc(path) && !CanReplace(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>
    /// Returns whether <see cref="TryWrite"/> could replace the existing file at <paramref name="path"/>, without changing
    /// it.
    /// </summary>
    private static bool CanReplace(string path)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                // Windows doesn't replace a file that is read-only itself; elsewhere only the folder matters.
                using var existing = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            }

            using var temporary = new FileStream(TemporaryPath(path), FileMode.Create, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>
    /// Writes the settings changed since <see cref="_saved"/> to <paramref name="path"/>, keeping the others in the file
    /// (another running copy may have changed them), or all settings when there is no usable file. Creates the folder if
    /// needed, and returns false when the file cannot be written.
    /// </summary>
    private bool TryWrite(string path, JsonObject current)
    {
        var temporary = TemporaryPath(path);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var settings = current;
            if (File.Exists(path))
            {
                var existing = Parse(ReadText(path));
                if (existing is null)
                {
                    File.Copy(path, path + BackupSuffix, overwrite: true);
                }
                else if (!_unused.Contains(path))
                {
                    settings = existing;
                    foreach (var (name, value) in current.Where(p => !JsonNode.DeepEquals(p.Value, _saved[p.Key])))
                    {
                        settings[name] = value?.DeepClone();
                    }
                }
            }

            // Write then rename, so an interrupted save never leaves a truncated settings file.
            File.WriteAllText(temporary, settings.ToJsonString(SettingsJsonContext.Default.Options));
            File.Move(temporary, path, overwrite: true);
            _unused.Remove(path);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
            {
                // Best effort: a leftover temporary file is harmless.
            }

            return false;
        }
    }

    /// <summary>
    /// Reads a settings file without keeping another running copy from replacing it.
    /// </summary>
    private static string ReadText(string path)
    {
        using var reader = new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    /// <summary>Parses a settings file, or returns null when it isn't a JSON object.</summary>
    private static JsonObject? Parse(string json)
    {
        try
        {
            return JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false }) as JsonObject;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads the settings saved at <paramref name="path"/>, or returns null when the file is missing, unreadable or
    /// corrupt. A setting whose value can't be read gets its default.
    /// </summary>
    private static AppSettings? Load(string path)
    {
        try
        {
            var json = File.Exists(path) ? Parse(ReadText(path)) : null;
            while (json is not null)
            {
                try
                {
                    return json.Deserialize(SettingsJsonContext.Default.AppSettings);
                }
                catch (JsonException ex) when (ex.Path?.Split('.', '[') is [_, var name, ..] && json.Remove(name))
                {
                    // Read again without the setting at fault (the path is e.g. "$.KeyAlgorithm" or "$.Window.Width").
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // Unreadable or corrupt: the next location is tried, then the defaults are used.
        }

        return null;
    }
}

/// <summary>
/// Where settings and downloaded data files (Mozilla's root list, CCADB's CAA identifiers, the Public Suffix List) are
/// kept. Normally next to the executable, so the folder is portable, then a per-user folder
/// (<c>%APPDATA%\CertCheck</c>, <c>~/.config/CertCheck</c>) when that cannot be written. On macOS, when the executable
/// is inside an app bundle (<c>CertCheck.app/Contents/MacOS</c>), the bundle is never written to, because a changed
/// bundle no longer matches its code signature: everything goes to <c>~/Library/Application Support/CertCheck</c>
/// instead, and settings that earlier versions saved inside the bundle are carried over.
/// </summary>
/// <param name="SettingsPath">Where settings are saved.</param>
/// <param name="SettingsFallbackPath">
/// Where settings are saved when <paramref name="SettingsPath"/> cannot be written.
/// </param>
/// <param name="SettingsImportPaths">
/// Where earlier versions saved settings: only read, see <see cref="JsonSettingsStore"/>.
/// </param>
/// <param name="DataFolders">
/// Folders for downloaded data files: copies in all of them are read, the first writable one is used for saving.
/// </param>
public sealed record StorageLocations(
    string SettingsPath, string SettingsFallbackPath, IReadOnlyList<string> SettingsImportPaths, IReadOnlyList<string> DataFolders)
{
    /// <summary>Gets the locations for this computer and this copy of CertCheck.</summary>
    public static StorageLocations Current { get; } = Select(OperatingSystem.IsMacOS(), AppContext.BaseDirectory,
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));

    /// <summary>Chooses the locations for an operating system and set of folders.</summary>
    /// <param name="macOS">Whether this is macOS.</param>
    /// <param name="baseDirectory">
    /// The folder containing the executable (<see cref="AppContext.BaseDirectory"/>).
    /// </param>
    /// <param name="applicationData">
    /// The per-user configuration folder (<see cref="Environment.SpecialFolder.ApplicationData"/>).
    /// </param>
    /// <param name="home">The user's home folder.</param>
    /// <returns>The settings and data locations to use.</returns>
    public static StorageLocations Select(bool macOS, string baseDirectory, string applicationData, string home)
    {
        var perUser = Path.Combine(applicationData, "CertCheck");
        var fallback = Path.Combine(perUser, "settings.json");
        var portable = Path.Combine(baseDirectory, JsonSettingsStore.FileName);
        if (macOS && IsMacAppBundle(baseDirectory))
        {
            var support = Path.Combine(home, "Library", "Application Support", "CertCheck");
            return new StorageLocations(Path.Combine(support, "settings.json"), fallback, [portable], [support, perUser]);
        }

        return new StorageLocations(portable, fallback, [], [baseDirectory, perUser]);
    }

    /// <summary>
    /// Determines whether <paramref name="directory"/> is the executable folder of a macOS app
    /// (<c>Name.app/Contents/MacOS</c>).
    /// </summary>
    /// <param name="directory">The folder to check.</param>
    /// <returns>true when the folder is inside a macOS app bundle; otherwise, false.</returns>
    public static bool IsMacAppBundle(string directory)
    {
        var parts = directory.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 3
               && parts[^1].Equals("MacOS", StringComparison.OrdinalIgnoreCase)
               && parts[^2].Equals("Contents", StringComparison.OrdinalIgnoreCase)
               && parts[^3].EndsWith(".app", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Source-generated JSON serializer for <see cref="AppSettings"/>, indented, with enums as strings.</summary>
[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true)]
[JsonSerializable(typeof(AppSettings))]
internal sealed partial class SettingsJsonContext : JsonSerializerContext;
