using System.Text;
using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Analysis;

/// <summary>Certificates and keys found in a set of files, normalized to PEM.</summary>
/// <param name="CertificatePems">The certificates, as PEM.</param>
/// <param name="KeyPems">The private keys, as PEM (possibly encrypted).</param>
/// <param name="Messages">Notes about files and blocks that were skipped or could not be read.</param>
public sealed record LoadedFiles(IReadOnlyList<string> CertificatePems, IReadOnlyList<string> KeyPems, IReadOnlyList<string> Messages);

/// <summary>
/// Reads certificate / key files in the formats CAs commonly deliver: PEM (.pem/.crt/.cer/.key, possibly
/// several blocks), DER (.cer/.crt/.der) and PKCS#7 (.p7b/.p7c, DER or PEM).
/// </summary>
public static class InputFileLoader
{
    /// <summary>
    /// Reads the certificates and private keys from files, recognizing the format by content; PFX files are skipped
    /// with a message.
    /// </summary>
    /// <param name="files">The files: name (for messages and the PFX check) and content.</param>
    /// <returns>The certificates and keys found, and messages about anything skipped.</returns>
    public static LoadedFiles Load(IEnumerable<(string Name, byte[] Content)> files)
    {
        OpenSsl.EnsureAvailable();
        var certificates = new List<string>();
        var keys = new List<string>();
        var messages = new List<string>();

        foreach (var (name, content) in files)
        {
            var extension = Path.GetExtension(name).ToLowerInvariant();
            if (extension is ".pfx" or ".p12")
            {
                messages.Add($"{name}: PFX files already contain everything; open them in Windows certificate manager or convert to PEM first.");
                continue;
            }

            if (content.AsSpan().IndexOf("-----BEGIN"u8) >= 0)
            {
                var text = Encoding.UTF8.GetString(content);
                var blocks = PemParser.Parse(text);
                foreach (var block in blocks)
                {
                    switch (block.Kind)
                    {
                        case PemKind.Certificate:
                            certificates.Add(block.Pem);
                            break;
                        case PemKind.PrivateKey or PemKind.EncryptedPrivateKey:
                            keys.Add(block.Pem);
                            break;
                        case PemKind.Pkcs7:
                            certificates.AddRange(SafePkcs7(() => Pkcs7Certificates.PemBody(block.Pem), name, messages));
                            break;
                        case PemKind.CertificateRequest:
                            messages.Add($"{name}: certificate request skipped (not needed to build a PFX).");
                            break;
                        default:
                            messages.Add($"{name}: '{block.Label}' block skipped.");
                            break;
                    }
                }

                if (blocks.Count == 0)
                {
                    messages.Add($"{name}: no PEM blocks found.");
                }

                continue;
            }

            var fromPkcs7 = SafePkcs7(() => content, name, messages);
            if (fromPkcs7.Count > 0)
            {
                certificates.AddRange(fromPkcs7);
                continue;
            }

            try
            {
                using var certificate = OsslCertificate.FromDer(content);
                certificates.Add(certificate.ToPem());
            }
            catch (OpenSslException)
            {
                messages.Add($"{name}: not a recognized certificate or key file (expected PEM, DER or PKCS#7).");
            }
        }

        return new LoadedFiles(certificates, keys, messages);
    }

    /// <summary>
    /// Reads the certificates of a DER PKCS#7 bundle as PEM. Returns an empty list when the content isn't a bundle, and
    /// adds a message when reading it fails, including when <paramref name="readDer"/> can't decode a damaged PEM block.
    /// </summary>
    private static List<string> SafePkcs7(Func<byte[]> readDer, string name, List<string> messages)
    {
        try
        {
            var certificates = Pkcs7Certificates.LoadDer(readDer());
            var pems = certificates.Select(c => c.ToPem()).ToList();
            certificates.ForEach(c => c.Dispose());
            return pems;
        }
        catch (Exception ex) when (ex is OpenSslException or FormatException)
        {
            messages.Add($"{name}: PKCS#7 bundle could not be read.");
            return [];
        }
    }
}
