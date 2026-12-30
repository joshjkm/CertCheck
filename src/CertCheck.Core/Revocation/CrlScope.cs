namespace CertCheck.Core.Revocation;

/// <summary>
/// Works out which certificates and revocation reasons a CRL covers (RFC 5280 §5.2.5, §6.3.3 b and d). A CA can split
/// its revocations over several CRLs, such as one for CA certificates and one for the rest, or one per batch of
/// certificates. A certificate missing from a CRL that was never meant to list it says nothing about that certificate.
/// </summary>
/// <remarks>
/// The extensions are read from OpenSSL's printed form of the CRL's Issuing Distribution Point and of the certificate's
/// CRL Distribution Points (or Freshest CRL) extension, the same way the certificate's CRL addresses are read:
/// <code>
/// Full Name:
///   URI:http://crl.example/part1.crl
/// Only User Certificates
/// Only Some Reasons:
///   Key Compromise, CA Compromise
/// </code>
/// Distribution points in a CRL Distribution Points extension are separated by a blank line.
/// </remarks>
internal static class CrlScope
{
    /// <summary>
    /// A distribution point: where a CRL is published, and whether it lists only some revocation reasons.
    /// </summary>
    /// <param name="Names">The full names as OpenSSL prints them, such as <c>URI:http://crl.example/a.crl</c>.</param>
    /// <param name="RelativeName">True when the point is named relative to the CRL issuer instead; such names are not
    /// compared.</param>
    /// <param name="SomeReasons">True when the point covers only some revocation reasons (<c>Reasons</c> or
    /// <c>Only Some Reasons</c>).</param>
    internal sealed record Point(IReadOnlyList<string> Names, bool RelativeName, bool SomeReasons);

    /// <summary>A CRL's Issuing Distribution Point.</summary>
    /// <param name="Point">The distribution point the CRL is for.</param>
    /// <param name="OnlyUserCertificates">True when the CRL covers only end-entity certificates.</param>
    /// <param name="OnlyCaCertificates">True when the CRL covers only CA certificates.</param>
    /// <param name="OnlyAttributeCertificates">True when the CRL covers only attribute certificates.</param>
    internal sealed record Issuing(Point Point, bool OnlyUserCertificates, bool OnlyCaCertificates, bool OnlyAttributeCertificates);

    /// <summary>Reads a CRL's Issuing Distribution Point.</summary>
    /// <param name="text">The extension as OpenSSL prints it, or null when the CRL has none.</param>
    /// <returns>The extension, or null when the CRL has none and so covers every certificate of its issuer.</returns>
    internal static Issuing? ParseIssuing(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        // There is one distribution point, though a blank line may split it when the flags follow the names.
        var lines = Lines(text);
        var parts = ParsePoints(lines);
        var point = new Point(parts.SelectMany(p => p.Names).ToList(), parts.Any(p => p.RelativeName), parts.Any(p => p.SomeReasons));
        return new Issuing(point,
            lines.Contains("Only User Certificates"),
            lines.Contains("Only CA Certificates"),
            lines.Contains("Only Attribute Certificates"));
    }

    /// <summary>Reads a certificate's CRL Distribution Points or Freshest CRL extension.</summary>
    /// <param name="text">The extension as OpenSSL prints it, or null when the certificate has none.</param>
    /// <returns>The distribution points, in order.</returns>
    internal static IReadOnlyList<Point> ParsePoints(string? text) =>
        string.IsNullOrWhiteSpace(text) ? [] : ParsePoints(Lines(text));

    /// <summary>
    /// Returns the addresses the CRLs of <paramref name="points"/> are published at. A URI that names a CRL's issuer is
    /// not one of them.
    /// </summary>
    /// <param name="points">The distribution points.</param>
    /// <returns>The URIs, in order.</returns>
    internal static IEnumerable<string> Urls(IEnumerable<Point> points) => points.SelectMany(p => p.Names)
        .Where(n => n.StartsWith("URI:", StringComparison.Ordinal))
        .Select(n => n["URI:".Length..]);

    /// <summary>Returns why a CRL does not cover a certificate.</summary>
    /// <param name="crl">The CRL's Issuing Distribution Point, or null when it has none.</param>
    /// <param name="points">The certificate's distribution points for this kind of CRL.</param>
    /// <param name="certificateIsCa">True when the certificate is a CA certificate.</param>
    /// <returns>The reason, or null when the CRL covers the certificate.</returns>
    internal static string? OutOfScope(Issuing? crl, IReadOnlyList<Point> points, bool certificateIsCa)
    {
        if (crl is null)
        {
            return null;
        }

        if (crl.OnlyAttributeCertificates)
        {
            return "The CRL only covers attribute certificates";
        }

        if (crl.OnlyUserCertificates && certificateIsCa)
        {
            return "The CRL only covers end-entity certificates, and this is a CA certificate";
        }

        if (crl.OnlyCaCertificates && !certificateIsCa)
        {
            return "The CRL only covers CA certificates, and this is not one";
        }

        // RFC 5280 §6.3.3 (b)(2)(i): a CRL for one distribution point (partition) does not cover certificates that
        // point to another.
        var named = points.Where(p => p is { RelativeName: false, Names.Count: > 0 }).ToList();
        if (crl.Point is { RelativeName: false, Names.Count: > 0 } && named.Count > 0 && named.Count == points.Count
            && !named.Any(p => p.Names.Intersect(crl.Point.Names, StringComparer.OrdinalIgnoreCase).Any()))
        {
            return $"The CRL is for another distribution point ({string.Join(", ", crl.Point.Names)})";
        }

        return null;
    }

    /// <summary>
    /// Returns whether a certificate not listed on the CRL may still be revoked for a reason the CRL does not cover:
    /// the CRL lists only some reasons, or so does the distribution point it was downloaded from.
    /// </summary>
    /// <param name="crl">The CRL's Issuing Distribution Point, or null when it has none.</param>
    /// <param name="points">The certificate's distribution points for this kind of CRL.</param>
    /// <param name="source">The URL the CRL was downloaded from.</param>
    /// <returns>True when the CRL covers only some revocation reasons.</returns>
    internal static bool CoversOnlySomeReasons(Issuing? crl, IReadOnlyList<Point> points, string source) =>
        crl?.Point.SomeReasons == true
        || points.Any(p => p.SomeReasons && p.Names.Contains("URI:" + source, StringComparer.OrdinalIgnoreCase));

    /// <summary>Splits printed text into lines, without trailing white space.</summary>
    private static List<string> Lines(string text) =>
        text.Replace("\r\n", "\n").Split('\n').Select(l => l.TrimEnd()).ToList();

    /// <summary>Parses distribution points from printed lines; a blank line ends a point.</summary>
    private static List<Point> ParsePoints(List<string> lines)
    {
        var points = new List<Point>();
        var names = new List<string>();
        bool relative = false, someReasons = false, any = false;
        string? section = null;

        void Finish()
        {
            if (any)
            {
                points.Add(new Point(names, relative, someReasons));
            }

            names = [];
            relative = someReasons = any = false;
            section = null;
        }

        foreach (var line in lines)
        {
            if (line.Length == 0)
            {
                Finish();
                continue;
            }

            if (char.IsWhiteSpace(line[0]))
            {
                // An indented line under the last heading: a name, a relative name or the reason list.
                if (section == "Full Name:")
                {
                    names.Add(line.Trim());
                }

                continue;
            }

            section = line;
            switch (line)
            {
                case "Full Name:":
                    any = true;
                    break;
                case "Relative Name:":
                    any = relative = true;
                    break;
                case "Reasons:":
                case "Only Some Reasons:":
                    any = someReasons = true;
                    break;
                case "CRL Issuer:":
                    any = true;
                    break;
            }
        }

        Finish();
        return points;
    }
}
