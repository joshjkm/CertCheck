using System.Formats.Asn1;

namespace CertCheck.Core.Certificates;

/// <summary>
/// Extracts the certificates carried in a "certs-only" PKCS#7 / CMS SignedData structure (.p7b / .p7c files,
/// AIA bundles used by e.g. the US Federal PKI). Only ASN.1 structure is walked here; every certificate is
/// then parsed by OpenSSL.
/// </summary>
public static class Pkcs7Certificates
{
    /// <summary>OID of the PKCS#7 / CMS signedData content type.</summary>
    private const string SignedDataOid = "1.2.840.113549.1.7.2";

    /// <summary>
    /// Extracts the encoded X.509 certificates from a PKCS#7 SignedData structure (DER or BER) without parsing them;
    /// other certificate choices, such as attribute certificates, are skipped.
    /// </summary>
    /// <param name="der">The encoded structure.</param>
    /// <param name="certificates">
    /// Receives the DER certificates; empty when there are none or the data is invalid.
    /// </param>
    /// <returns>True for a SignedData structure, even one without certificates; false otherwise.</returns>
    public static bool TryExtract(ReadOnlyMemory<byte> der, out List<byte[]> certificates)
    {
        certificates = [];
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.BER);
            var contentInfo = reader.ReadSequence();
            if (contentInfo.ReadObjectIdentifier() != SignedDataOid)
            {
                return false;
            }

            var explicitContent = contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            var signedData = explicitContent.ReadSequence();
            // SignedData (RFC 5652 §5.1): skip to the optional [0] IMPLICIT certificates field.
            signedData.ReadInteger(); // version
            signedData.ReadSetOf(); // digestAlgorithms
            signedData.ReadSequence(); // encapContentInfo

            var certificatesTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            if (!signedData.HasData || !signedData.PeekTag().HasSameClassAndValue(certificatesTag))
            {
                return true;
            }

            var set = signedData.ReadSetOf(skipSortOrderValidation: true, expectedTag: certificatesTag);
            while (set.HasData)
            {
                var tag = set.PeekTag();
                var encoded = set.ReadEncodedValue();
                if (tag.HasSameClassAndValue(Asn1Tag.Sequence))
                {
                    certificates.Add(encoded.ToArray());
                }
            }

            return true;
        }
        catch (AsnContentException)
        {
            certificates = [];
            return false;
        }
    }

    /// <summary>Parses PKCS#7 (DER, or PEM "PKCS7"/"CMS" blocks) into OpenSSL certificates.</summary>
    /// <param name="content">The file content.</param>
    /// <returns>
    /// The certificates, which the caller disposes; empty when the data holds no SignedData structure.
    /// </returns>
    /// <exception cref="Interop.OpenSslException">A certificate is not valid.</exception>
    public static List<OsslCertificate> Load(ReadOnlySpan<byte> content)
    {
        if (content.IndexOf("-----BEGIN"u8) < 0)
        {
            return LoadDer(content.ToArray());
        }

        var text = System.Text.Encoding.UTF8.GetString(content);
        var results = new List<OsslCertificate>();
        try
        {
            foreach (var block in PemParser.Parse(text).Where(b => b.Kind == PemKind.Pkcs7))
            {
                results.AddRange(LoadDer(PemBody(block.Pem)));
            }

            return results;
        }
        catch
        {
            // A later block is invalid: release the certificates already loaded from the earlier ones.
            results.ForEach(c => c.Dispose());
            throw;
        }
    }

    /// <summary>Parses the certificates of an encoded PKCS#7 SignedData structure.</summary>
    /// <param name="der">The encoded structure.</param>
    /// <returns>
    /// The certificates, which the caller disposes; empty when the data is not a SignedData structure.
    /// </returns>
    /// <exception cref="Interop.OpenSslException">A certificate is not valid.</exception>
    internal static List<OsslCertificate> LoadDer(byte[] der)
    {
        var results = new List<OsslCertificate>();
        if (!TryExtract(der, out var certificates))
        {
            return results;
        }

        try
        {
            foreach (var certificate in certificates)
            {
                results.Add(OsslCertificate.FromDer(certificate));
            }

            return results;
        }
        catch
        {
            // A later certificate is invalid: release the ones already loaded.
            results.ForEach(c => c.Dispose());
            throw;
        }
    }

    /// <summary>Decodes the base64 body of a canonical PEM block.</summary>
    /// <param name="pem">The PEM block, as <see cref="PemBlock.Pem"/> gives it.</param>
    /// <returns>The decoded bytes.</returns>
    internal static byte[] PemBody(string pem) =>
        Convert.FromBase64String(string.Concat(pem.Split('\n').Where(l => l.Length > 0 && !l.StartsWith("-----", StringComparison.Ordinal))));
}
