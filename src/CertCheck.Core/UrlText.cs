namespace CertCheck.Core;

/// <summary>Helpers for URLs as typed, before they are parsed.</summary>
internal static class UrlText
{
    /// <summary>
    /// Returns whether the text starts with a scheme, e.g. "https://example.com". A "://" after the first slash,
    /// question mark or number sign belongs to the path, query or fragment, as in "example.com/login?next=https://…".
    /// </summary>
    /// <param name="text">The URL or host as typed.</param>
    /// <returns>True when the text has its own scheme.</returns>
    public static bool HasScheme(string text)
    {
        var separator = text.IndexOf("://", StringComparison.Ordinal);
        return separator >= 0 && text.AsSpan(0, separator).IndexOfAny('/', '?', '#') < 0;
    }
}
