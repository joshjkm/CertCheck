namespace CertCheck.Core.Tests;

/// <summary>Tests for <see cref="ProductInfo"/>: the version and the User-Agent of CertCheck's HTTP requests.</summary>
public class ProductInfoTests
{
    /// <summary>
    /// Verifies that the version comes from the build without its commit hash, and that the User-Agent carries it.
    /// </summary>
    [Fact]
    public void UserAgent_CarriesTheVersionWithoutBuildMetadata()
    {
        Assert.Matches(@"^\d+\.\d+\.\d+", ProductInfo.Version);
        Assert.DoesNotContain('+', ProductInfo.Version);
        Assert.Equal($"CertCheck/{ProductInfo.Version}", ProductInfo.UserAgent);
        Assert.Equal(ProductInfo.UserAgent, Http.HttpProbe.UserAgent);
        Assert.True(System.Net.Http.Headers.ProductInfoHeaderValue.TryParse(ProductInfo.UserAgent, out _));
    }
}
