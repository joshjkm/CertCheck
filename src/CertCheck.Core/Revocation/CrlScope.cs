using System.Formats.Asn1;
using CertCheck.Core.Certificates;

namespace CertCheck.Core.Revocation;

/// <summary>
/// Works out which certificates and revocation reasons a CRL covers (RFC 5280 §5.2.5, §6.3.3 b and d). A CA can split
/// its revocations over several CRLs, such as one for CA certificates and one for the rest, or one per batch of
/// certificates. A certificate missing from a CRL that was never meant to list it says nothing about that certificate.
/// </summary>
/// <remarks>
/// The extensions are the CRL's Issuing Distribution Point and the certificate's (or CRL's) CRL Distribution Points and
/// Freshest CRL.
/// </remarks>
internal static class CrlScope
{
    /// <summary>
    /// A distribution point: where a CRL is published, and whether it lists only some revocation reasons.
    /// </summary>
    /// <param name="Names">The full names with their type, such as <c>URI:http://crl.example/a.crl</c>.</param>
    /// <param name="RelativeName">True when the point is named relative to the CRL issuer instead; such names are not
    /// compared.</param>
    /// <param name="SomeReasons">True when the point covers only some revocation reasons (<c>reasons</c> or
    /// <c>onlySomeReasons</c>).</param>
    internal sealed record Point(IReadOnlyList<string> Names, bool RelativeName, bool SomeReasons);

    /// <summary>A CRL's Issuing Distribution Point.</summary>
    /// <param name="Point">The distribution point the CRL is for.</param>
    /// <param name="OnlyUserCertificates">True when the CRL covers only end-entity certificates.</param>
    /// <param name="OnlyCaCertificates">True when the CRL covers only CA certificates.</param>
    /// <param name="OnlyAttributeCertificates">True when the CRL covers only attribute certificates.</param>
    internal sealed record Issuing(Point Point, bool OnlyUserCertificates, bool OnlyCaCertificates, bool OnlyAttributeCertificates);

    /// <summary>Reads a CRL's Issuing Distribution Point (RFC 5280 §5.2.5).</summary>
    /// <param name="value">The encoded extension value.</param>
    /// <returns>The extension, or null when it can't be decoded.</returns>
    internal static Issuing? ReadIssuing(byte[] value) => ExtensionReader.TryRead(value, reader =>
    {
        var fields = reader.ReadSequence();
        var (names, relative) = ReadPointName(fields);
        var userCertificates = ReadFlag(fields, 1);
        var caCertificates = ReadFlag(fields, 2);
        var someReasons = Skip(fields, 3);
        ReadFlag(fields, 4); // indirectCRL
        var attributeCertificates = ReadFlag(fields, 5);
        fields.ThrowIfNotEmpty();
        return new Issuing(new Point(names, relative, someReasons), userCertificates, caCertificates, attributeCertificates);
    });

    /// <summary>
    /// Reads a CRL Distribution Points or Freshest CRL extension (RFC 5280 §4.2.1.13, §4.2.1.15).
    /// </summary>
    /// <param name="value">The encoded extension value, or null when there is none.</param>
    /// <returns>The distribution points, in order; empty without the extension or when it can't be decoded.</returns>
    internal static IReadOnlyList<Point> ReadPoints(byte[]? value) => ExtensionReader.TryRead(value, reader =>
    {
        var points = new List<Point>();
        var sequence = reader.ReadSequence();
        while (sequence.HasData)
        {
            var fields = sequence.ReadSequence();
            var (names, relative) = ReadPointName(fields);
            var someReasons = Skip(fields, 1);
            Skip(fields, 2); // cRLIssuer: who signs the CRL, not where it is.
            fields.ThrowIfNotEmpty();
            points.Add(new Point(names, relative, someReasons));
        }

        return points;
    }) ?? [];

    /// <summary>
    /// Returns the addresses the CRLs of <paramref name="points"/> are published at. A URI that names a CRL's issuer is
    /// not one of them.
    /// </summary>
    /// <param name="points">The distribution points.</param>
    /// <returns>The URIs, in order.</returns>
    internal static IEnumerable<string> Urls(IEnumerable<Point> points) => points.SelectMany(p => ExtensionReader.Uris(p.Names));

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

    /// <summary>Reads the optional distributionPoint field: the full names, or whether it has a relative name.</summary>
    private static (List<string> Names, bool Relative) ReadPointName(AsnReader fields)
    {
        if (!IsNext(fields, 0))
        {
            return ([], false);
        }

        // [0] holds a choice: [0] full names, or [1] a name relative to the CRL issuer.
        var name = fields.ReadSequence(Tag(0));
        if (IsNext(name, 0))
        {
            return (ExtensionReader.ReadGeneralNames(name.ReadSequence(Tag(0))), false);
        }

        name.ReadSetOf(skipSortOrderValidation: true, expectedTag: Tag(1));
        return ([], true);
    }

    /// <summary>Reads an optional flag, which is false when absent.</summary>
    private static bool ReadFlag(AsnReader fields, int tag) => IsNext(fields, tag) && fields.ReadBoolean(Tag(tag));

    /// <summary>Skips an optional field; returns whether it was there.</summary>
    private static bool Skip(AsnReader fields, int tag)
    {
        if (!IsNext(fields, tag))
        {
            return false;
        }

        fields.ReadEncodedValue();
        return true;
    }

    /// <summary>Returns whether the next field has this context-specific tag.</summary>
    private static bool IsNext(AsnReader fields, int tag) => fields.HasData && fields.PeekTag().HasSameClassAndValue(Tag(tag));

    /// <summary>Returns a context-specific tag.</summary>
    private static Asn1Tag Tag(int value) => new(TagClass.ContextSpecific, value);
}
