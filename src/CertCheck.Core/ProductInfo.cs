using System.Reflection;
using System.Text.RegularExpressions;

namespace CertCheck.Core;

/// <summary>CertCheck's name and version, and the User-Agent its HTTP requests identify themselves with.</summary>
public static partial class ProductInfo
{
    /// <summary>The product name.</summary>
    public const string Name = "CertCheck";

    /// <summary>
    /// Gets the version, as set by <c>&lt;Version&gt;</c> in <c>Directory.Build.props</c> (or <c>-p:Version=</c> at
    /// build time), e.g. <c>1.0.43</c>.
    /// </summary>
    public static string Version { get; } = ReadVersion(typeof(ProductInfo).Assembly);

    /// <summary>
    /// Gets the User-Agent sent with every HTTP request (downloads, OCSP and CRL requests, redirect checks), e.g.
    /// <c>CertCheck/1.0.43</c>.
    /// </summary>
    public static string UserAgent { get; } = $"{Name}/{NotTokenCharacters().Replace(Version, "-")}";

    /// <summary>Matches characters that aren't allowed in an HTTP product version token (RFC 9110 §5.6.2).</summary>
    [GeneratedRegex(@"[^A-Za-z0-9!#$%&'*+.^_`|~-]", RegexOptions.CultureInvariant)]
    private static partial Regex NotTokenCharacters();

    /// <summary>Reads the version of an assembly for display.</summary>
    /// <param name="assembly">The assembly to read.</param>
    /// <returns>
    /// The informational version without build metadata, else the assembly version (major.minor.build), else
    /// <c>unknown</c>.
    /// </returns>
    public static string ReadVersion(Assembly assembly)
    {
        var info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            // The SDK appends "+<commit hash>" build metadata, which users don't need to see.
            var plus = info.IndexOf('+');
            return plus >= 0 ? info[..plus] : info;
        }

        return assembly.GetName().Version?.ToString(3) ?? "unknown";
    }
}
