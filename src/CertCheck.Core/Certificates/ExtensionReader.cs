using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CertCheck.Core.Certificates;

/// <summary>
/// Decodes the values of certificate extensions that CertCheck bases decisions on: Basic Constraints, Authority
/// Information Access and general names.
/// </summary>
/// <remarks>
/// The encoded value is read rather than OpenSSL's printed form, which is meant for people and changes between OpenSSL
/// versions. BER is accepted, as OpenSSL does. A value that can't be decoded counts as unreadable as a whole.
/// </remarks>
internal static class ExtensionReader
{
    /// <summary>OID of the OCSP access method (RFC 5280 §4.2.2.1).</summary>
    internal const string OcspOid = "1.3.6.1.5.5.7.48.1";
    /// <summary>OID of the CA Issuers access method (RFC 5280 §4.2.2.1).</summary>
    internal const string CaIssuersOid = "1.3.6.1.5.5.7.48.2";

    /// <summary>The start of a general name that is a URI, as <see cref="ReadGeneralNames"/> returns it.</summary>
    private const string UriPrefix = "URI:";

    /// <summary>Decodes an extension value.</summary>
    /// <typeparam name="T">The type of the decoded value.</typeparam>
    /// <param name="value">The encoded value, or null when there is no such extension.</param>
    /// <param name="read">Reads the value; it may throw <see cref="AsnContentException"/>.</param>
    /// <returns>The decoded value, or null when there is none or it can't be decoded.</returns>
    internal static T? TryRead<T>(byte[]? value, Func<AsnReader, T> read) where T : class
    {
        if (value is null)
        {
            return null;
        }

        try
        {
            return read(new AsnReader(value, AsnEncodingRules.BER));
        }
        catch (AsnContentException)
        {
            return null;
        }
    }

    /// <summary>Returns whether a Basic Constraints extension says that the certificate is a CA (<c>CA:TRUE</c>).</summary>
    /// <param name="value">The encoded extension value, or null when the certificate has none.</param>
    /// <returns>False without the extension or when it can't be decoded.</returns>
    internal static bool IsCa(byte[]? value) => TryRead<object>(value, reader =>
    {
        var constraints = reader.ReadSequence();
        return constraints.HasData && constraints.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) && constraints.ReadBoolean();
    }) is true;

    /// <summary>Reads the URIs of an Authority Information Access extension.</summary>
    /// <param name="value">The encoded extension value, or null when the certificate has none.</param>
    /// <returns>The access method (an OID) and URI of each entry that has a URI, in order.</returns>
    internal static IReadOnlyList<(string Method, string Uri)> ReadAccessUris(byte[]? value) => TryRead(value, reader =>
    {
        var entries = new List<(string Method, string Uri)>();
        var descriptions = reader.ReadSequence();
        while (descriptions.HasData)
        {
            var description = descriptions.ReadSequence();
            var method = description.ReadObjectIdentifier();
            entries.AddRange(Uris([ReadGeneralName(description)]).Select(uri => (method, uri)));
        }

        return entries;
    }) ?? [];

    /// <summary>Returns the URIs among general names.</summary>
    /// <param name="names">Names from <see cref="ReadGeneralNames"/>.</param>
    /// <returns>The URIs, in order, without their type; empty ones are left out.</returns>
    internal static IEnumerable<string> Uris(IEnumerable<string> names) => names
        .Where(n => n.StartsWith(UriPrefix, StringComparison.Ordinal) && n.Length > UriPrefix.Length)
        .Select(n => n[UriPrefix.Length..]);

    /// <summary>Reads general names up to the end of <paramref name="names"/>.</summary>
    /// <param name="names">The contents of a GeneralNames value.</param>
    /// <returns>Each name with its type, such as <c>URI:http://crl.example/a.crl</c> or <c>DirName:CN=Example CA</c>.</returns>
    /// <exception cref="AsnContentException">The names can't be decoded.</exception>
    internal static List<string> ReadGeneralNames(AsnReader names)
    {
        var list = new List<string>();
        while (names.HasData)
        {
            list.Add(ReadGeneralName(names));
        }

        return list;
    }

    /// <summary>Reads one general name (RFC 5280 §4.2.1.6), with its type.</summary>
    private static string ReadGeneralName(AsnReader reader)
    {
        var tag = reader.PeekTag();
        if (tag.TagClass != TagClass.ContextSpecific)
        {
            throw new AsnContentException("A general name has an unexpected type.");
        }

        switch (tag.TagValue)
        {
            case 1:
                return "email:" + ReadText(reader, tag);
            case 2:
                return "DNS:" + ReadText(reader, tag);
            case 4:
                return "DirName:" + DirectoryName(reader.ReadSequence(tag).ReadEncodedValue());
            case 6:
                return UriPrefix + ReadText(reader, tag);
            default:
                // Kept, so that it can be compared with the same name elsewhere.
                return $"Name [{tag.TagValue}]:{Convert.ToHexString(reader.ReadEncodedValue().Span)}";
        }
    }

    /// <summary>
    /// Reads a character string without the surrounding white space; control characters become dots, as OpenSSL prints
    /// them, so a name always stays on one line.
    /// </summary>
    private static string ReadText(AsnReader reader, Asn1Tag tag)
    {
        // Read as bytes: some CAs put UTF-8 in these IA5 (ASCII) strings.
        var text = Encoding.UTF8.GetString(reader.ReadOctetString(new Asn1Tag(tag.TagClass, tag.TagValue))).Trim();
        return text.Any(char.IsControl) ? string.Concat(text.Select(c => char.IsControl(c) ? '.' : c)) : text;
    }

    /// <summary>Formats an encoded distinguished name, or returns it in hex when it can't be read.</summary>
    private static string DirectoryName(ReadOnlyMemory<byte> encoded)
    {
        try
        {
            return new X500DistinguishedName(encoded.Span).Name;
        }
        catch (CryptographicException)
        {
            return Convert.ToHexString(encoded.Span);
        }
    }
}
