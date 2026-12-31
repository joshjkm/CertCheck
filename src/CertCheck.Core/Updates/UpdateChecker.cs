using System.Text.Json;

namespace CertCheck.Core.Updates;

/// <summary>A release that is newer than the running version.</summary>
/// <param name="Version">The release's version, e.g. <c>1.2.3</c>.</param>
/// <param name="ReleasePage">The release's page on GitHub, with its notes and all archives.</param>
/// <param name="Download">
/// The archive for this platform, or null when the release has none (e.g. a build from source for another platform).
/// </param>
public sealed record AvailableUpdate(string Version, Uri ReleasePage, Uri? Download);

/// <summary>
/// Asks GitHub for CertCheck's latest release and finds the archive for this platform. Nothing is downloaded or
/// installed.
/// </summary>
/// <param name="client">The HTTP client to use; it must send a User-Agent, which GitHub requires.</param>
/// <param name="currentVersion">The running version.</param>
/// <param name="runtimeIdentifier">
/// The platform to find an archive for, as in the archive names (e.g. <c>win-x64</c>), or null when there are none for it.
/// </param>
public sealed class UpdateChecker(HttpClient client, string currentVersion, string? runtimeIdentifier)
{
    /// <summary>The address of the latest release. GitHub leaves out drafts and pre-releases.</summary>
    public static readonly Uri LatestReleaseUri = new("https://api.github.com/repos/joshjkm/CertCheck/releases/latest");

    /// <summary>What the address of every page and archive of a release starts with.</summary>
    private const string ReleasesPrefix = "https://github.com/joshjkm/CertCheck/releases/";

    /// <summary>The largest response accepted (2 MiB); a release takes about 15 KB plus its notes.</summary>
    private const int MaxResponseBytes = 2 * 1024 * 1024;

    /// <summary>
    /// Gets the platform of the running build, as in the archive names, or null when no archives are made for it. It is
    /// the architecture of the process, not of the computer, so an emulated build is updated with the same kind of build.
    /// </summary>
    public static string? CurrentRuntimeIdentifier { get; } = RuntimeIdentifier(
        OperatingSystem.IsWindows() ? OSPlatform.Windows : OperatingSystem.IsMacOS() ? OSPlatform.OSX : OSPlatform.Linux,
        RuntimeInformation.ProcessArchitecture);

    /// <summary>Returns the platform name used in the archive names, or null when no archives are made for it.</summary>
    /// <param name="platform">The operating system.</param>
    /// <param name="architecture">The processor architecture.</param>
    /// <returns>The runtime identifier, e.g. <c>win-x64</c>, or null.</returns>
    public static string? RuntimeIdentifier(OSPlatform platform, Architecture architecture) => architecture switch
    {
        Architecture.X64 when platform == OSPlatform.Windows => "win-x64",
        Architecture.X64 when platform == OSPlatform.Linux => "linux-x64",
        Architecture.Arm64 when platform == OSPlatform.Linux => "linux-arm64",
        Architecture.X64 when platform == OSPlatform.OSX => "osx-x64",
        Architecture.Arm64 when platform == OSPlatform.OSX => "osx-arm64",
        _ => null,
    };

    /// <summary>Checks whether a newer release is available.</summary>
    /// <param name="cancellationToken">A token to cancel the check.</param>
    /// <returns>
    /// The newer release, or null when there is none or its archives aren't attached yet (they are built after the
    /// release is published).
    /// </returns>
    /// <exception cref="HttpRequestException">GitHub couldn't be reached or answered with an error.</exception>
    /// <exception cref="InvalidDataException">The answer isn't a release of CertCheck (e.g. a proxy's sign-in page).</exception>
    public async Task<AvailableUpdate?> CheckAsync(CancellationToken cancellationToken = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseUri);
        request.Headers.Accept.ParseAdd("application/vnd.github+json");
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var body = await HttpContentLimit.ReadAsync(response.Content, MaxResponseBytes, "GitHub's answer is too large.", cancellationToken)
            .ConfigureAwait(false);
        try
        {
            using var json = JsonDocument.Parse(body);
            return Read(json.RootElement);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new InvalidDataException("GitHub's answer could not be read.", ex);
        }
    }

    /// <summary>Returns the release when it is newer than the running version and its archives are attached.</summary>
    private AvailableUpdate? Read(JsonElement release)
    {
        if (!ReleaseVersion.TryParse(release.GetProperty("tag_name").GetString(), out var latest))
        {
            throw new InvalidDataException("The latest release's tag is not a version.");
        }

        if (!ReleaseVersion.TryParse(currentVersion, out var current))
        {
            throw new InvalidDataException($"The running version, {currentVersion}, can't be compared with a release.");
        }

        if (latest.CompareTo(current) <= 0)
        {
            return null;
        }

        var archives = release.GetProperty("assets").EnumerateArray()
            .Where(a => a.GetProperty("state").GetString() == "uploaded")
            .Select(a => (Name: a.GetProperty("name").GetString() ?? string.Empty, Url: a.GetProperty("browser_download_url").GetString()))
            .Where(a => a.Name.StartsWith("CertCheck-", StringComparison.Ordinal))
            .ToList();
        if (archives.Count == 0)
        {
            return null;
        }

        // The names are CertCheck-<version>-<platform>.zip or .tar.gz.
        var download = runtimeIdentifier is null ? null
            : archives.Where(a => a.Name.Contains($"-{runtimeIdentifier}.", StringComparison.Ordinal)).Select(a => a.Url).FirstOrDefault();
        return new AvailableUpdate(latest.Text, ReleaseLink(release.GetProperty("html_url").GetString()),
            download is null ? null : ReleaseLink(download));
    }

    /// <summary>Returns a link to open in the browser, after checking that it leads to CertCheck's releases.</summary>
    private static Uri ReleaseLink(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.AbsoluteUri.StartsWith(ReleasesPrefix, StringComparison.OrdinalIgnoreCase)
            ? uri
            : throw new InvalidDataException("GitHub's answer has a link that doesn't lead to CertCheck's releases.");
}
