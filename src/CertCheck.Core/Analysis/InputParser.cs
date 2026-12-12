using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Analysis;

/// <summary>Certificates and key decoded from user input. Owns the OpenSSL objects.</summary>
public sealed class ParsedInput : IDisposable
{
    /// <summary>Gets the decoded certificates, in input order.</summary>
    public List<OsslCertificate> Certificates { get; } = [];

    /// <summary>Gets or sets the private key, or null when none was supplied or it could not be read.</summary>
    public OsslPrivateKey? PrivateKey { get; set; }

    /// <summary>Gets the problems found while decoding (e.g. bad PEM, a wrong passphrase or ignored blocks).</summary>
    public List<Finding> Findings { get; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether an encrypted key was found and the passphrase is missing or wrong.
    /// </summary>
    public bool PassphraseRequired { get; set; }

    /// <summary>Gets or sets a value indicating whether the private key is encrypted.</summary>
    public bool KeyIsEncrypted { get; set; }

    /// <summary>Disposes the certificates and the private key.</summary>
    public void Dispose()
    {
        foreach (var certificate in Certificates)
        {
            certificate.Dispose();
        }

        PrivateKey?.Dispose();
    }
}

/// <summary>
/// Decodes the "certificate", "chain" and "private key" inputs. Each input is lenient: any PEM block is
/// accepted in any box and classified by its type, so a full-chain file pasted into the certificate box works.
/// </summary>
public static class InputParser
{
    /// <summary>
    /// Decodes the inputs into certificates and a private key, with findings for anything that can't be used. Only the
    /// first private key is used.
    /// </summary>
    /// <param name="certificateText">The text of the certificate box, or null.</param>
    /// <param name="chainText">The text of the chain box, or null.</param>
    /// <param name="keyText">The text of the private key box, or null.</param>
    /// <param name="passphrase">The private key's passphrase, or null.</param>
    /// <returns>The decoded input, which the caller owns and must dispose.</returns>
    public static ParsedInput Parse(string? certificateText, string? chainText, string? keyText, string? passphrase)
    {
        OpenSsl.EnsureAvailable();
        var result = new ParsedInput();
        var sources = new (string Name, string? Text)[] { ("Certificate", certificateText), ("Chain", chainText), ("Private key", keyText) };
        PemBlock? keyBlock = null;
        var keyCount = 0;

        foreach (var (name, text) in sources)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            var blocks = PemParser.Parse(text);
            if (PemParser.HasUnterminatedBlock(text))
            {
                result.Findings.Add(new Finding(Severity.Error, FindingCode.InputParseError, $"{name}: incomplete PEM block",
                    "A '-----BEGIN …-----' line has no matching '-----END …-----' line, or the other way round. Copy the whole block including both lines."));
            }

            if (blocks.Count == 0)
            {
                result.Findings.Add(new Finding(Severity.Error, FindingCode.InputParseError, $"{name}: no PEM data found",
                    "Expected text starting with '-----BEGIN CERTIFICATE-----' or '-----BEGIN PRIVATE KEY-----'."));
                continue;
            }

            foreach (var block in blocks)
            {
                switch (block.Kind)
                {
                    case PemKind.Certificate:
                        try
                        {
                            result.Certificates.Add(OsslCertificate.FromPemBlock(block));
                        }
                        catch (Exception ex) when (ex is OpenSslException or FormatException)
                        {
                            result.Findings.Add(new Finding(Severity.Error, FindingCode.InputParseError,
                                $"{name}: certificate #{block.Index + 1} could not be read",
                                $"The block is damaged or truncated. {Describe(ex)}"));
                        }

                        break;

                    case PemKind.PrivateKey or PemKind.EncryptedPrivateKey:
                        keyCount++;
                        keyBlock ??= block;
                        break;

                    case PemKind.Pkcs7:
                        try
                        {
                            var certificates = Pkcs7Certificates.LoadDer(Pkcs7Certificates.PemBody(block.Pem));
                            result.Certificates.AddRange(certificates);
                            if (certificates.Count == 0)
                            {
                                result.Findings.Add(new Finding(Severity.Warning, FindingCode.InputIgnored, $"{name}: empty PKCS#7 block",
                                    "The PKCS#7 block does not contain any certificates."));
                            }
                        }
                        catch (Exception ex) when (ex is OpenSslException or FormatException)
                        {
                            result.Findings.Add(new Finding(Severity.Error, FindingCode.InputParseError, $"{name}: PKCS#7 block could not be read", Describe(ex)));
                        }

                        break;

                    case PemKind.CertificateRequest:
                        result.Findings.Add(new Finding(Severity.Info, FindingCode.InputIgnored, $"{name}: certificate request ignored",
                            "A CSR is not needed here; it is only used to obtain the certificate from the CA."));
                        break;

                    default:
                        result.Findings.Add(new Finding(Severity.Warning, FindingCode.InputIgnored, $"{name}: '{block.Label}' block ignored",
                            "Only certificates, PKCS#7 bundles and private keys are used."));
                        break;
                }
            }
        }

        if (keyCount > 1)
        {
            result.Findings.Add(new Finding(Severity.Warning, FindingCode.MultipleKeys, "More than one private key supplied",
                "Only the first private key is used. Remove the others."));
        }

        if (keyBlock is not null)
        {
            result.KeyIsEncrypted = keyBlock.Kind == PemKind.EncryptedPrivateKey;
            try
            {
                result.PrivateKey = OsslPrivateKey.FromPem(keyBlock.Pem, passphrase);
            }
            catch (PassphraseRequiredException ex)
            {
                result.PassphraseRequired = true;
                result.KeyIsEncrypted = true;
                result.Findings.Add(new Finding(Severity.Error, FindingCode.PassphraseRequired,
                    ex.PassphraseWasSupplied ? "Wrong private key passphrase" : "Private key is encrypted",
                    ex.PassphraseWasSupplied ? "The passphrase did not unlock the private key. Check it and try again." : "Enter the key's passphrase to unlock it."));
            }
            catch (Exception ex) when (ex is OpenSslException or FormatException)
            {
                result.Findings.Add(new Finding(Severity.Error, FindingCode.InputParseError, "The private key could not be read",
                    $"The key is damaged, truncated or in an unsupported format. {Describe(ex)}"));
            }
        }

        return result;
    }

    /// <summary>Describes a decoding error, using OpenSSL's simplified errors when it has any.</summary>
    private static string Describe(Exception ex) => ex is OpenSslException ossl && ossl.OpenSslErrors.Count > 0
        ? "OpenSSL: " + string.Join("; ", ossl.OpenSslErrors.Select(OpenSslException.Simplify))
        : ex.Message;
}
