using System.Text;
using System.Text.RegularExpressions;

namespace CertCheck.Core.Certificates;

/// <summary>Kind of data in a PEM block, from its label.</summary>
public enum PemKind
{
    /// <summary>An X.509 certificate (CERTIFICATE, X509 CERTIFICATE or OpenSSL's TRUSTED CERTIFICATE).</summary>
    Certificate,
    /// <summary>An unencrypted private key: PKCS#8, or a traditional RSA, EC, DSA or OpenSSH key.</summary>
    PrivateKey,
    /// <summary>
    /// An encrypted private key: ENCRYPTED PRIVATE KEY (PKCS#8), or a traditional key with a "Proc-Type: 4,ENCRYPTED"
    /// header.
    /// </summary>
    EncryptedPrivateKey,
    /// <summary>A PKCS#10 certificate signing request.</summary>
    CertificateRequest,
    /// <summary>A public key (SubjectPublicKeyInfo, or a PKCS#1 RSA public key).</summary>
    PublicKey,
    /// <summary>A PKCS#7 / CMS structure, e.g. a certificate bundle.</summary>
    Pkcs7,
    /// <summary>Any other label.</summary>
    Other,
}

/// <summary>One PEM block found in text.</summary>
/// <param name="Label">The PEM label, e.g. "CERTIFICATE" or "RSA PRIVATE KEY".</param>
/// <param name="Kind">The classification of the block.</param>
/// <param name="Pem">The block re-wrapped into canonical PEM (64 character lines, LF endings).</param>
/// <param name="Index">The zero-based position of the block within the source text.</param>
public sealed record PemBlock(string Label, PemKind Kind, string Pem, int Index);

/// <summary>
/// Extracts PEM blocks from free-form pasted text. Tolerates CRLF, indentation, missing line breaks and
/// text between blocks (e.g. "subject=..." lines from openssl output or e-mail signatures).
/// </summary>
public static partial class PemParser
{
    /// <summary>Matches one complete PEM block: a BEGIN line, the body, and the END line with the same label.</summary>
    /// <remarks>
    /// The body may not contain another BEGIN line: an unclosed block must not swallow the next one up to its END line.
    /// </remarks>
    [GeneratedRegex(@"-----BEGIN ([A-Z0-9 #]+)-----((?:(?!-----BEGIN ).)*?)-----END \1-----", RegexOptions.Singleline)]
    private static partial Regex BlockRegex();

    /// <summary>Matches a BEGIN line of any label.</summary>
    [GeneratedRegex(@"-----BEGIN [A-Z0-9 #]+-----")]
    private static partial Regex BeginRegex();

    /// <summary>Matches an END line of any label.</summary>
    [GeneratedRegex(@"-----END [A-Z0-9 #]+-----")]
    private static partial Regex EndRegex();

    /// <summary>Extracts every complete PEM block from free-form text, in order.</summary>
    /// <param name="text">The text, or null.</param>
    /// <returns>The blocks, each re-wrapped into canonical PEM; blocks without base64 data are skipped.</returns>
    public static IReadOnlyList<PemBlock> Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        var normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
        var blocks = new List<PemBlock>();
        foreach (Match match in BlockRegex().Matches(normalized))
        {
            var label = match.Groups[1].Value.Trim();
            var pem = Canonicalize(label, match.Groups[2].Value);
            if (pem is null)
            {
                continue;
            }

            blocks.Add(new PemBlock(label, Classify(label, pem), pem, blocks.Count));
        }

        return blocks;
    }

    /// <summary>
    /// Determines whether the text contains a BEGIN marker without a matching END marker, or an END marker without a
    /// matching BEGIN marker (the start of the block was cut off).
    /// </summary>
    /// <param name="text">The text, or null.</param>
    /// <returns>True when a block is incomplete.</returns>
    public static bool HasUnterminatedBlock(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        var normalized = text.Replace("\r\n", "\n").Replace('\r', '\n');
        var complete = BlockRegex().Matches(normalized).Count;
        return BeginRegex().Matches(normalized).Count > complete || EndRegex().Matches(normalized).Count > complete;
    }

    /// <summary>Wraps DER bytes as PEM with the given label.</summary>
    /// <param name="label">The PEM label, e.g. "CERTIFICATE".</param>
    /// <param name="der">The DER bytes.</param>
    /// <returns>The PEM text, with 64-character lines and LF line endings.</returns>
    public static string ToPem(string label, ReadOnlySpan<byte> der)
    {
        var base64 = Convert.ToBase64String(der);
        var builder = new StringBuilder();
        builder.Append("-----BEGIN ").Append(label).Append("-----\n");
        for (var i = 0; i < base64.Length; i += 64)
        {
            builder.Append(base64, i, Math.Min(64, base64.Length - i)).Append('\n');
        }

        builder.Append("-----END ").Append(label).Append("-----\n");
        return builder.ToString();
    }

    /// <summary>
    /// Re-wraps a block body as canonical PEM (64-character lines, LF endings), keeping header lines and dropping any
    /// character that isn't base64; returns null when the body has no base64 data.
    /// </summary>
    private static string? Canonicalize(string label, string body)
    {
        // Encrypted traditional keys carry RFC 1421 headers ("Proc-Type: 4,ENCRYPTED", "DEK-Info: ...").
        var headers = new List<string>();
        var base64 = new StringBuilder();
        foreach (var rawLine in body.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (line.Contains(':') && base64.Length == 0)
            {
                headers.Add(line);
                continue;
            }

            foreach (var c in line)
            {
                if (char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=')
                {
                    base64.Append(c);
                }
            }
        }

        if (base64.Length == 0)
        {
            return null;
        }

        var data = base64.ToString();
        var builder = new StringBuilder();
        builder.Append("-----BEGIN ").Append(label).Append("-----\n");
        if (headers.Count > 0)
        {
            foreach (var header in headers)
            {
                builder.Append(header).Append('\n');
            }

            builder.Append('\n');
        }

        for (var i = 0; i < data.Length; i += 64)
        {
            builder.Append(data, i, Math.Min(64, data.Length - i)).Append('\n');
        }

        builder.Append("-----END ").Append(label).Append("-----\n");
        return builder.ToString();
    }

    /// <summary>
    /// Classifies a block by its label; a traditional private key is encrypted when it has a "Proc-Type: 4,ENCRYPTED"
    /// header.
    /// </summary>
    private static PemKind Classify(string label, string pem) => label switch
    {
        "CERTIFICATE" or "X509 CERTIFICATE" or "TRUSTED CERTIFICATE" => PemKind.Certificate,
        "ENCRYPTED PRIVATE KEY" => PemKind.EncryptedPrivateKey,
        "PRIVATE KEY" or "RSA PRIVATE KEY" or "EC PRIVATE KEY" or "DSA PRIVATE KEY" or "OPENSSH PRIVATE KEY"
            => pem.Contains("Proc-Type: 4,ENCRYPTED", StringComparison.OrdinalIgnoreCase)
                ? PemKind.EncryptedPrivateKey
                : PemKind.PrivateKey,
        "CERTIFICATE REQUEST" or "NEW CERTIFICATE REQUEST" => PemKind.CertificateRequest,
        "PUBLIC KEY" or "RSA PUBLIC KEY" => PemKind.PublicKey,
        "PKCS7" or "CMS" => PemKind.Pkcs7,
        _ => PemKind.Other,
    };
}
