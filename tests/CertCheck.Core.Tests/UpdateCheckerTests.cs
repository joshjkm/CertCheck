using System.Net;
using System.Text;
using CertCheck.Core.Updates;

namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="UpdateChecker"/> and <see cref="ReleaseVersion"/>: finding a newer release on GitHub.</summary>
public sealed class UpdateCheckerTests
{
    private const string Releases = "https://github.com/joshjkm/CertCheck/releases/";

    /// <summary>The archives release.yml attaches.</summary>
    private static readonly string[] Platforms = ["linux-arm64.tar.gz", "linux-x64.tar.gz", "osx-arm64.zip", "osx-x64.zip", "win-x64.zip"];

    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Verifies the order of versions, given from older to newer.</summary>
    [Theory]
    [InlineData("1.0.45", "v1.0.46")]
    [InlineData("1.0.9", "1.0.10")]
    [InlineData("1.9.9", "2.0")]
    [InlineData("1.3.0-rc.1", "1.3.0")]
    [InlineData("1.3.0-rc.2", "1.3.0-rc.10")]
    [InlineData("1.3.0-1", "1.3.0-beta")]
    [InlineData("1.3.0-rc", "1.3.0-rc.1")]
    [InlineData("1.2.9", "1.3.0-rc.1")]
    public void Versions_AreOrdered(string older, string newer)
    {
        Assert.True(ReleaseVersion.TryParse(older, out var a));
        Assert.True(ReleaseVersion.TryParse(newer, out var b));
        Assert.True(a.CompareTo(b) < 0);
        Assert.True(b.CompareTo(a) > 0);
    }

    /// <summary>Verifies that a "v", missing zeros and build metadata make no difference.</summary>
    [Theory]
    [InlineData("v1.2.3", "1.2.3")]
    [InlineData("1.2", "1.2.0")]
    [InlineData("1.2.3+abc", "1.2.3")]
    public void Versions_CanBeEqual(string left, string right)
    {
        Assert.True(ReleaseVersion.TryParse(left, out var a));
        Assert.True(ReleaseVersion.TryParse(right, out var b));
        Assert.Equal(0, a.CompareTo(b));
    }

    /// <summary>Verifies that other text isn't read as a version.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("unknown")]
    [InlineData("1")]
    [InlineData("1.2.3-")]
    [InlineData("1.2.99999999999")]
    [InlineData("1.2.3\n")]
    public void OtherText_IsNotAVersion(string? text) => Assert.False(ReleaseVersion.TryParse(text, out _));

    /// <summary>Verifies that every platform gets its own archive.</summary>
    [Theory]
    [InlineData("win-x64", "win-x64.zip")]
    [InlineData("linux-x64", "linux-x64.tar.gz")]
    [InlineData("linux-arm64", "linux-arm64.tar.gz")]
    [InlineData("osx-x64", "osx-x64.zip")]
    [InlineData("osx-arm64", "osx-arm64.zip")]
    public async Task NewerRelease_LinksToTheArchiveForThePlatform(string platform, string archive)
    {
        var update = await CheckAsync(Release("v1.1.0", Platforms), platform);

        Assert.NotNull(update);
        Assert.Equal("1.1.0", update.Version);
        Assert.Equal($"{Releases}tag/v1.1.0", update.ReleasePage.AbsoluteUri);
        Assert.Equal($"{Releases}download/v1.1.0/CertCheck-1.1.0-{archive}", update.Download?.AbsoluteUri);
    }

    /// <summary>Verifies that a platform without an archive gets the release page only.</summary>
    [Fact]
    public async Task PlatformWithoutAnArchive_GetsTheReleasePage()
    {
        var update = await CheckAsync(Release("v1.1.0", Platforms), null);
        Assert.NotNull(update);
        Assert.Null(update.Download);
    }

    /// <summary>Verifies that the running version or an older one isn't offered.</summary>
    [Theory]
    [InlineData("v1.0.45")]
    [InlineData("v1.0.44")]
    public async Task SameOrOlderRelease_IsNotOffered(string tag) => Assert.Null(await CheckAsync(Release(tag, Platforms)));

    /// <summary>
    /// Verifies that a release isn't offered before its archives are attached, which happens after it is published.
    /// </summary>
    [Fact]
    public async Task ReleaseWithoutArchives_IsNotOfferedYet()
    {
        Assert.Null(await CheckAsync(Release("v1.1.0", [])));
        Assert.Null(await CheckAsync(Release("v1.1.0", Platforms, state: "starter")));
    }

    /// <summary>Verifies that answers that aren't a release of CertCheck are errors, not updates.</summary>
    [Theory]
    [InlineData("<html>Sign in</html>")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{ "tag_name": "nightly" }""")]
    [InlineData("""{ "tag_name": 5 }""")]
    public async Task UnusableAnswer_IsAnError(string body) =>
        await Assert.ThrowsAsync<InvalidDataException>(() => CheckAsync(body));

    /// <summary>Verifies that a link that leads elsewhere is never offered.</summary>
    [Fact]
    public async Task LinkToAnotherSite_IsAnError()
    {
        var body = Release("v1.1.0", Platforms).Replace("https://github.com/", "https://github.com.example.test/", StringComparison.Ordinal);
        await Assert.ThrowsAsync<InvalidDataException>(() => CheckAsync(body));
    }

    /// <summary>Verifies that an HTTP error (e.g. GitHub's rate limit) is an error.</summary>
    [Fact]
    public async Task HttpError_IsAnError() =>
        await Assert.ThrowsAsync<HttpRequestException>(() => CheckAsync("{}", status: HttpStatusCode.Forbidden));

    /// <summary>Verifies the platform names, and that a platform without archives has none.</summary>
    [Fact]
    public void RuntimeIdentifier_MatchesTheArchiveNames()
    {
        Assert.Equal("win-x64", UpdateChecker.RuntimeIdentifier(OSPlatform.Windows, Architecture.X64));
        Assert.Equal("linux-arm64", UpdateChecker.RuntimeIdentifier(OSPlatform.Linux, Architecture.Arm64));
        Assert.Equal("osx-arm64", UpdateChecker.RuntimeIdentifier(OSPlatform.OSX, Architecture.Arm64));
        Assert.Null(UpdateChecker.RuntimeIdentifier(OSPlatform.Windows, Architecture.Arm64));
    }

    /// <summary>Checks for an update to 1.0.45 with GitHub answering <paramref name="body"/>.</summary>
    private static async Task<AvailableUpdate?> CheckAsync(string body, string? platform = "win-x64", HttpStatusCode status = HttpStatusCode.OK)
    {
        using var client = new HttpClient(new FakeGitHub(status, body));
        return await new UpdateChecker(client, "1.0.45", platform).CheckAsync(Ct);
    }

    /// <summary>Returns GitHub's description of a release with <c>SHA256SUMS</c> and the given archives.</summary>
    private static string Release(string tag, string[] archives, string state = "uploaded")
    {
        var names = archives.Select(a => $"CertCheck-{tag.TrimStart('v')}-{a}").Append("SHA256SUMS");
        var assets = names.Select(n => $$"""{ "name": "{{n}}", "state": "{{state}}", "browser_download_url": "{{Releases}}download/{{tag}}/{{n}}" }""");
        return $$"""{ "tag_name": "{{tag}}", "html_url": "{{Releases}}tag/{{tag}}", "assets": [{{string.Join(",", assets)}}] }""";
    }

    /// <summary>Answers the request for the latest release, and fails for any other.</summary>
    private sealed class FakeGitHub(HttpStatusCode status, string body) : HttpMessageHandler
    {
        /// <inheritdoc />
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(UpdateChecker.LatestReleaseUri, request.RequestUri);
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }
}
