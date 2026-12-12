using CertCheck.App.Services;

namespace CertCheck.App.Tests;

/// <summary>Tests for <see cref="AppInfo"/>, the version and window title the app shows.</summary>
public sealed class AppInfoTests
{
    /// <summary>
    /// Verifies that the version starts with a major.minor.patch number and has no "+commit" build metadata.
    /// </summary>
    [Fact]
    public void Version_MatchesTheBuildVersion_WithoutCommitMetadata()
    {
        Assert.Matches(@"^\d+\.\d+\.\d+", AppInfo.Version);
        Assert.DoesNotContain('+', AppInfo.Version);
    }

    /// <summary>Verifies that the window title starts with "CertCheck" and contains the version after a "v".</summary>
    [Fact]
    public void WindowTitle_ContainsTheVersion()
    {
        Assert.Contains($"v{AppInfo.Version}", AppInfo.WindowTitle);
        Assert.StartsWith("CertCheck", AppInfo.WindowTitle);
    }
}
