using System.Text;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Certificates;

/// <summary>
/// Reads and displays the entries of a Subject Alternative Name extension, such as "DNS:www.example.com" and
/// "IP:192.0.2.1".
/// </summary>
/// <remarks>
/// Each entry is read on its own from the decoded extension. OpenSSL's printed extension joins the entries with commas
/// without escaping them, so one DNS name containing ", DNS:bank.example" would look like two names there.
/// </remarks>
public static class GeneralNames
{
    /// <summary>
    /// Formats an entry for display: a DNS name without its "DNS:" prefix, any other entry with its type. An entry that
    /// could pass for several in a list (it contains a comma, a quote or a control character, or is a DNS name with
    /// white space) is put in quotes, with control characters escaped.
    /// </summary>
    /// <param name="entry">The entry, as in <see cref="CertificateInfo.SubjectAlternativeNames"/>.</param>
    /// <param name="includeType">Whether to keep the type of entries other than DNS names.</param>
    /// <returns>The text to display.</returns>
    public static string Display(string entry, bool includeType = true)
    {
        var colon = entry.IndexOf(':');
        var isDns = entry.StartsWith("DNS:", StringComparison.Ordinal);
        var text = colon >= 0 && (isDns || !includeType) ? entry[(colon + 1)..] : entry;
        if (!text.Any(c => c is ',' or '"' || char.IsControl(c) || (isDns && char.IsWhiteSpace(c))))
        {
            return text;
        }

        var builder = new StringBuilder("\"");
        foreach (var c in text)
        {
            builder.Append(c switch
            {
                '"' => "\\\"",
                '\r' => "\\r",
                '\n' => "\\n",
                _ when char.IsControl(c) => "?",
                _ => c.ToString(),
            });
        }

        return builder.Append('"').ToString();
    }

    /// <summary>Reads the entries of a Subject Alternative Name extension.</summary>
    /// <param name="extension">The <c>X509_EXTENSION*</c>.</param>
    /// <returns>
    /// The entries as OpenSSL prints them, with "IP Address:" shortened to "IP:"; empty when the extension can't be
    /// decoded.
    /// </returns>
    internal static List<string> Read(nint extension)
    {
        var entries = new List<string>();
        var names = LibCrypto.X509V3_EXT_d2i(extension);
        if (names == 0)
        {
            LibCrypto.ERR_clear_error();
            return entries;
        }

        try
        {
            var count = LibCrypto.OPENSSL_sk_num(names);
            for (var i = 0; i < count; i++)
            {
                var name = LibCrypto.OPENSSL_sk_value(names, i);
                var text = MemoryBio.Capture(bio => LibCrypto.GENERAL_NAME_print(bio, name));
                if (text.Length > 0)
                {
                    entries.Add(text.StartsWith("IP Address:", StringComparison.Ordinal) ? "IP:" + text["IP Address:".Length..] : text);
                }
            }
        }
        finally
        {
            LibCrypto.GENERAL_NAMES_free(names);
        }

        return entries;
    }
}
