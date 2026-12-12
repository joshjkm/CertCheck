using System.Globalization;

namespace CertCheck.Core;

/// <summary>Normalizes host names to the lower-case A-label (punycode) form that certificates and DNS use.</summary>
internal static class HostNames
{
    /// <summary>Lower-cases an ASCII host name, or converts an internationalized name to punycode.</summary>
    /// <param name="host">The host name.</param>
    /// <returns>The lower-case ASCII form of the name.</returns>
    /// <exception cref="ArgumentException">The name is not a valid IDN.</exception>
    internal static string ToAscii(string host)
    {
        if (host.All(char.IsAscii))
        {
            return host.ToLowerInvariant();
        }

        return new IdnMapping().GetAscii(host).ToLowerInvariant();
    }
}
