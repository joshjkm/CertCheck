using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using CertCheck.Core.Certificates;
using CertCheck.Core.Dns;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Generation;

/// <summary>Input for a new private key + certificate signing request.</summary>
public sealed record CsrRequest
{
    /// <summary>
    /// Gets the common name (CN), usually the main host name, e.g. www.example.com. An internationalized host name is
    /// written to the subject in its punycode form, like in the SANs.
    /// </summary>
    public required string CommonName { get; init; }

    /// <summary>
    /// Gets additional DNS names / IP addresses (one per entry; an entry may also list several, separated by commas,
    /// semicolons or white space).
    /// </summary>
    public IReadOnlyList<string> SubjectAlternativeNames { get; init; } = [];

    /// <summary>
    /// Gets a value indicating whether the common name is added as the first SAN (browsers only look at SANs).
    /// </summary>
    public bool IncludeCommonNameInSans { get; init; } = true;

    /// <summary>Gets the organization (O), or null to leave it out.</summary>
    public string? Organization { get; init; }
    /// <summary>Gets the organizational unit (OU), or null to leave it out.</summary>
    public string? OrganizationalUnit { get; init; }
    /// <summary>Gets the city or locality (L), or null to leave it out.</summary>
    public string? Locality { get; init; }
    /// <summary>Gets the state or province (ST), or null to leave it out.</summary>
    public string? State { get; init; }
    /// <summary>Gets the two-letter ISO country code (C), or null to leave it out.</summary>
    public string? Country { get; init; }
    /// <summary>Gets the e-mail address (emailAddress), or null to leave it out.</summary>
    public string? Email { get; init; }

    /// <summary>Gets the algorithm and size of the new key.</summary>
    public KeyAlgorithm KeyAlgorithm { get; init; } = KeyAlgorithm.Rsa2048;

    /// <summary>
    /// Gets the passphrase that encrypts the private key file (AES-256), or null for an unencrypted key.
    /// </summary>
    public string? KeyPassphrase { get; init; }
}

/// <summary>A Subject Alternative Name entry.</summary>
/// <param name="Type">Whether the entry is a DNS name or an IP address.</param>
/// <param name="Value">The DNS name in A-label (punycode) form, or the IP address.</param>
public sealed record SanEntry(SanType Type, string Value)
{
    /// <summary>Gets the entry in OpenSSL syntax, e.g. "DNS:www.example.com" or "IP:192.0.2.1".</summary>
    public string OpenSslValue => (Type == SanType.Dns ? "DNS:" : "IP:") + Value;

    /// <summary>Returns the entry in OpenSSL syntax (<see cref="OpenSslValue"/>).</summary>
    /// <returns>The entry text.</returns>
    public override string ToString() => OpenSslValue;
}

/// <summary>Type of a Subject Alternative Name entry.</summary>
public enum SanType
{
    /// <summary>A DNS host name (dNSName), possibly a wildcard.</summary>
    Dns,
    /// <summary>An IPv4 or IPv6 address (iPAddress).</summary>
    IpAddress,
}

/// <summary>Decoded contents of a CSR (read back with OpenSSL).</summary>
/// <param name="Subject">The subject DN on one line.</param>
/// <param name="SubjectParts">The subject attributes in DN order, keyed by short name.</param>
/// <param name="SubjectAlternativeNames">The requested SAN entries, e.g. "DNS:www.example.com".</param>
/// <param name="PublicKey">The details of the public key.</param>
/// <param name="SignatureAlgorithm">OpenSSL's long name of the signature algorithm.</param>
/// <param name="SignatureValid">Whether the CSR's self-signature verifies with its own public key.</param>
/// <param name="KeyUsage">The requested Key Usage as OpenSSL prints it, or null.</param>
/// <param name="ExtendedKeyUsage">The requested Extended Key Usage as OpenSSL prints it, or null.</param>
public sealed record CsrInfo(
    string Subject,
    IReadOnlyList<KeyValuePair<string, string>> SubjectParts,
    IReadOnlyList<string> SubjectAlternativeNames,
    KeyDetails PublicKey,
    string SignatureAlgorithm,
    bool SignatureValid,
    string? KeyUsage,
    string? ExtendedKeyUsage);

/// <summary>A freshly generated key and CSR (in memory).</summary>
/// <param name="Request">The request the key and CSR were generated from.</param>
/// <param name="SubjectAlternativeNames">The SAN entries placed in the CSR.</param>
/// <param name="PrivateKeyPem">The private key as PKCS#8 PEM, encrypted when the request has a passphrase.</param>
/// <param name="CsrPem">The CSR as PEM.</param>
/// <param name="Info">The CSR as read back with OpenSSL.</param>
public sealed record GeneratedCsr(
    CsrRequest Request,
    IReadOnlyList<SanEntry> SubjectAlternativeNames,
    string PrivateKeyPem,
    string CsrPem,
    CsrInfo Info);

/// <summary>Paths of the files written for a key/CSR.</summary>
/// <param name="Folder">The output folder the files were written to.</param>
/// <param name="KeyPath">The path of the private key file.</param>
/// <param name="CsrPath">The path of the CSR file.</param>
/// <param name="ConfigPath">The path of the OpenSSL config file.</param>
/// <param name="SummaryPath">The path of the summary file.</param>
public sealed record SavedCsrFiles(string Folder, string KeyPath, string CsrPath, string ConfigPath, string SummaryPath)
{
    /// <summary>Gets the paths of every file written.</summary>
    public IReadOnlyList<string> All => [KeyPath, CsrPath, ConfigPath, SummaryPath];
}

/// <summary>
/// Generates private keys and PKCS#10 certificate signing requests for web certificates with OpenSSL.
/// </summary>
public static partial class CsrGenerator
{
    /// <summary>
    /// Matches a host name in A-label form: labels of letters, digits and inner hyphens, up to 63 characters each, with
    /// an optional leading <c>*.</c> wildcard label.
    /// </summary>
    [GeneratedRegex(@"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$", RegexOptions.IgnoreCase)]
    private static partial Regex HostNameRegex();

    /// <summary>Validates the request; returns a list of problems (empty when valid).</summary>
    /// <param name="request">The request to check.</param>
    /// <returns>User-readable problems; empty when the request is valid.</returns>
    public static IReadOnlyList<string> Validate(CsrRequest request)
    {
        var problems = new List<string>();
        var cn = CommonNameValue(request);
        if (cn.Length == 0)
        {
            problems.Add("Common Name is required (usually the main host name, e.g. www.example.com).");
        }
        else if (cn.Length > 64)
        {
            problems.Add("Common Name must be 64 characters or fewer" +
                         (cn == request.CommonName.Trim() ? "." : $" in the form certificates carry it ({cn})."));
        }

        if (!string.IsNullOrWhiteSpace(request.Country) && !Regex.IsMatch(request.Country.Trim(), "^[A-Za-z]{2}$"))
        {
            problems.Add("Country must be a two-letter ISO code, e.g. US.");
        }

        foreach (var (field, value) in new[]
                 {
                     ("Organization", request.Organization), ("Organizational Unit", request.OrganizationalUnit),
                     ("City / Locality", request.Locality), ("State / Province", request.State),
                 })
        {
            if (value?.Trim().Length > 64)
            {
                problems.Add($"{field} must be 64 characters or fewer.");
            }
        }

        if (!string.IsNullOrWhiteSpace(request.Email) && !Regex.IsMatch(request.Email.Trim(), @"^[^@\s]+@[^@\s]+\.[^@\s]+$"))
        {
            problems.Add("E-mail address is not valid.");
        }

        foreach (var raw in AllSanInputs(request))
        {
            if (!TryParseSan(raw, out _, out var error))
            {
                problems.Add(error!);
            }
        }

        if (!string.IsNullOrEmpty(request.KeyPassphrase) && request.KeyPassphrase.Length < 4)
        {
            problems.Add("The key passphrase must be at least 4 characters (or leave it empty).");
        }

        return problems;
    }

    /// <summary>Returns the normalized, de-duplicated SAN list that will be placed in the CSR.</summary>
    /// <param name="request">The request.</param>
    /// <returns>The valid SAN entries, in input order; invalid entries are left out.</returns>
    public static IReadOnlyList<SanEntry> ResolveSans(CsrRequest request)
    {
        var result = new List<SanEntry>();
        foreach (var raw in AllSanInputs(request))
        {
            if (TryParseSan(raw, out var entry, out _) && !result.Contains(entry!))
            {
                result.Add(entry!);
            }
        }

        return result;
    }

    /// <summary>
    /// Parses one SAN: a DNS name (wildcards allowed in the left-most label) or an IPv4/IPv6 address.
    /// </summary>
    /// <param name="input">The SAN text, optionally prefixed with "DNS:" or "IP:".</param>
    /// <param name="entry">Receives the parsed entry, or null when the input is not valid.</param>
    /// <param name="error">Receives a user-readable error, or null when the input is valid.</param>
    /// <returns>True when the input is a valid SAN.</returns>
    public static bool TryParseSan(string input, out SanEntry? entry, out string? error)
    {
        entry = null;
        error = null;
        var text = input.Trim().TrimEnd('.');
        var explicitIp = false;
        if (text.StartsWith("DNS:", StringComparison.OrdinalIgnoreCase))
        {
            text = text[4..].Trim();
        }
        else if (text.StartsWith("IP:", StringComparison.OrdinalIgnoreCase))
        {
            text = text[3..].Trim();
            explicitIp = true;
        }

        if (text.Length == 0)
        {
            error = "Empty Subject Alternative Name.";
            return false;
        }

        if (DnsServerAddress.TryParseAddress(text, out var ip))
        {
            if (text.Contains('%'))
            {
                error = $"'{input.Trim()}' has an IPv6 zone index (the %… part), which a certificate cannot contain. Remove it, e.g. fe80::1.";
                return false;
            }

            entry = new SanEntry(SanType.IpAddress, ip.ToString());
            return true;
        }

        // "IP:" with something else, or digits and dots that aren't a full IPv4 address ("10.1", "010.0.0.1"): not a
        // DNS name either, and IPAddress.TryParse would read them as a different address.
        if (explicitIp || text.All(c => char.IsAsciiDigit(c) || c == '.'))
        {
            error = $"'{input.Trim()}' is not a valid IP address. Write it in full without leading zeros, e.g. 192.168.1.10 or 2001:db8::1.";
            return false;
        }

        string ascii;
        try
        {
            var wildcard = text.StartsWith("*.", StringComparison.Ordinal);
            var core = wildcard ? text[2..] : text;
            ascii = (wildcard ? "*." : string.Empty) + HostNames.ToAscii(core);
        }
        catch (ArgumentException)
        {
            error = $"'{input.Trim()}' is not a valid host name.";
            return false;
        }

        if (ascii.Length > 253 || !HostNameRegex().IsMatch(ascii))
        {
            error = $"'{input.Trim()}' is not a valid host name. Use names like www.example.com or *.example.com.";
            return false;
        }

        entry = new SanEntry(SanType.Dns, ascii);
        return true;
    }

    /// <summary>Generates a key pair and a signed CSR.</summary>
    /// <param name="request">The request.</param>
    /// <returns>The key, CSR, equivalent OpenSSL config and decoded CSR, all in memory.</returns>
    /// <exception cref="ArgumentException">The request is not valid; the message lists the problems.</exception>
    /// <exception cref="OpenSslException">OpenSSL could not generate the key or build the CSR.</exception>
    public static GeneratedCsr Generate(CsrRequest request)
    {
        OpenSsl.EnsureAvailable();
        var problems = Validate(request);
        if (problems.Count > 0)
        {
            throw new ArgumentException(string.Join(Environment.NewLine, problems));
        }

        var sans = ResolveSans(request);
        using var key = OsslPrivateKey.Generate(request.KeyAlgorithm);
        using var csr = LibCrypto.X509_REQ_new();
        if (csr.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("Unable to create CSR");
        }

        LibCrypto.ERR_clear_error();
        Check(LibCrypto.X509_REQ_set_version(csr, new CLong(0)), "Unable to set CSR version");

        var name = LibCrypto.X509_REQ_get_subject_name(csr);
        foreach (var (field, value) in SubjectFields(request))
        {
            AddNameEntry(name, field, value);
        }

        Check(LibCrypto.X509_REQ_set_pubkey(csr, key.Handle), "Unable to set CSR public key");

        var isRsa = IsRsa(request);
        var extensions = new List<(int Nid, string Value)>();
        if (sans.Count > 0)
        {
            extensions.Add((LibCrypto.NID_subject_alt_name, string.Join(",", sans.Select(s => s.OpenSslValue))));
        }

        extensions.Add((LibCrypto.NID_key_usage, KeyUsageValue(isRsa)));
        extensions.Add((LibCrypto.NID_ext_key_usage, "serverAuth"));
        AddExtensions(csr, extensions);

        Check(LibCrypto.X509_REQ_sign(csr, key.Handle, LibCrypto.EVP_sha256()) > 0 ? 1 : 0, "Unable to sign CSR");

        string csrPem;
        using (var bio = MemoryBio.Create())
        {
            Check(LibCrypto.PEM_write_bio_X509_REQ(bio, csr), "Unable to write CSR");
            csrPem = MemoryBio.ReadAllText(bio).Replace("\r\n", "\n");
        }

        var keyPem = key.ToPem(string.IsNullOrEmpty(request.KeyPassphrase) ? null : request.KeyPassphrase);
        var info = Decode(csrPem);
        return new GeneratedCsr(request, sans, keyPem, csrPem, info);
    }

    /// <summary>Reads a PEM CSR with OpenSSL and verifies its self-signature.</summary>
    /// <param name="csrPem">Text containing a PEM certificate request block.</param>
    /// <returns>The decoded CSR.</returns>
    /// <exception cref="FormatException">The text contains no certificate request block.</exception>
    /// <exception cref="OpenSslException">The request or its public key could not be read.</exception>
    public static CsrInfo Decode(string csrPem)
    {
        OpenSsl.EnsureAvailable();
        var block = PemParser.Parse(csrPem).FirstOrDefault(b => b.Kind == PemKind.CertificateRequest)
                    ?? throw new FormatException("No PEM certificate request (-----BEGIN CERTIFICATE REQUEST-----) was found.");
        LibCrypto.ERR_clear_error();
        using var bio = MemoryBio.FromString(block.Pem.Replace("NEW CERTIFICATE REQUEST", "CERTIFICATE REQUEST"));
        using var csr = LibCrypto.PEM_read_bio_X509_REQ(bio, 0, 0, 0);
        if (csr.IsInvalid)
        {
            throw OpenSslException.FromErrorQueue("The certificate request could not be read");
        }

        var subjectName = LibCrypto.X509_REQ_get_subject_name(csr);
        var parts = OsslNative.NameParts(subjectName);
        var subject = OsslNative.NameToString(subjectName);

        KeyDetails keyDetails;
        bool signatureValid;
        using (var publicKey = LibCrypto.X509_REQ_get_pubkey(csr))
        {
            if (publicKey.IsInvalid)
            {
                throw OpenSslException.FromErrorQueue("The certificate request does not contain a readable public key");
            }

            keyDetails = KeyInspector.Describe(publicKey);
            signatureValid = LibCrypto.X509_REQ_verify(csr, publicKey) == 1;
        }

        var sans = new List<string>();
        string? keyUsage = null, extendedKeyUsage = null;
        var stack = LibCrypto.X509_REQ_get_extensions(csr);
        if (stack != 0)
        {
            // The stack and its extensions are new copies that this method owns: free them all, even if reading one
            // fails.
            var count = LibCrypto.OPENSSL_sk_num(stack);
            try
            {
                for (var i = 0; i < count; i++)
                {
                    var extension = LibCrypto.OPENSSL_sk_value(stack, i);
                    var nid = LibCrypto.OBJ_obj2nid(LibCrypto.X509_EXTENSION_get_object(extension));
                    var text = MemoryBio.Capture(b => LibCrypto.X509V3_EXT_print(b, extension, new CULong(0), 0)).Trim();
                    switch (nid)
                    {
                        case LibCrypto.NID_subject_alt_name:
                            sans.AddRange(GeneralNames.Read(extension));
                            break;
                        case LibCrypto.NID_key_usage:
                            keyUsage = text;
                            break;
                        case LibCrypto.NID_ext_key_usage:
                            extendedKeyUsage = text;
                            break;
                    }
                }
            }
            finally
            {
                for (var i = 0; i < count; i++)
                {
                    LibCrypto.X509_EXTENSION_free(LibCrypto.OPENSSL_sk_value(stack, i));
                }

                LibCrypto.OPENSSL_sk_free(stack);
            }
        }

        var signature = OsslNative.NidLongName(LibCrypto.X509_REQ_get_signature_nid(csr));
        LibCrypto.ERR_clear_error();
        return new CsrInfo(subject, parts, sans, keyDetails, signature, signatureValid, keyUsage, extendedKeyUsage);
    }

    /// <summary>
    /// Writes the key, CSR, OpenSSL config and a summary, named by <see cref="CertFileNaming"/>, directly into
    /// <paramref name="outputFolder"/>. Existing files are never overwritten.
    /// </summary>
    /// <param name="generated">The generated key and CSR.</param>
    /// <param name="outputFolder">The output folder; created if it doesn't exist.</param>
    /// <param name="localTime">The local time for the file names and the summary, or null for the current time.</param>
    /// <returns>The paths of the files written.</returns>
    public static SavedCsrFiles Save(GeneratedCsr generated, string outputFolder, DateTime? localTime = null)
    {
        var time = localTime ?? DateTime.Now;
        var name = generated.Request.CommonName.Trim();
        var stem = CertFileNaming.ReserveStem(outputFolder, name, time,
            [CertFileNaming.KeyExtension, CertFileNaming.CsrExtension, CertFileNaming.ConfigExtension, CertFileNaming.SummaryExtension]);
        Directory.CreateDirectory(outputFolder);

        var files = new SavedCsrFiles(outputFolder,
            stem + CertFileNaming.KeyExtension,
            stem + CertFileNaming.CsrExtension,
            stem + CertFileNaming.ConfigExtension,
            stem + CertFileNaming.SummaryExtension);

        SecureFile.WriteAllText(files.KeyPath, generated.PrivateKeyPem, isSecret: true);
        SecureFile.WriteAllText(files.CsrPath, generated.CsrPem, isSecret: false);
        SecureFile.WriteAllText(files.ConfigPath, BuildOpenSslConfig(generated, Path.GetFileName(stem)), isSecret: false);
        SecureFile.WriteAllText(files.SummaryPath, BuildSummary(generated, files, time), isSecret: false);
        return files;
    }

    // ---- Helpers ----

    /// <summary>
    /// Yields every SAN input: the common name (when it is to be included), then each entry of
    /// <see cref="CsrRequest.SubjectAlternativeNames"/> split on commas, semicolons and white space.
    /// </summary>
    private static IEnumerable<string> AllSanInputs(CsrRequest request)
    {
        if (request.IncludeCommonNameInSans && !string.IsNullOrWhiteSpace(request.CommonName))
        {
            yield return request.CommonName.Trim();
        }

        foreach (var san in request.SubjectAlternativeNames)
        {
            foreach (var piece in san.Split([',', ';', ' ', '\t', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                yield return piece;
            }
        }
    }

    /// <summary>
    /// Yields the subject attributes in DN order (C, ST, L, O, OU, CN, emailAddress), skipping empty fields.
    /// </summary>
    private static IEnumerable<(string Field, string Value)> SubjectFields(CsrRequest request)
    {
        if (!string.IsNullOrWhiteSpace(request.Country))
        {
            yield return ("C", request.Country.Trim().ToUpperInvariant());
        }

        if (!string.IsNullOrWhiteSpace(request.State))
        {
            yield return ("ST", request.State.Trim());
        }

        if (!string.IsNullOrWhiteSpace(request.Locality))
        {
            yield return ("L", request.Locality.Trim());
        }

        if (!string.IsNullOrWhiteSpace(request.Organization))
        {
            yield return ("O", request.Organization.Trim());
        }

        if (!string.IsNullOrWhiteSpace(request.OrganizationalUnit))
        {
            yield return ("OU", request.OrganizationalUnit.Trim());
        }

        yield return ("CN", CommonNameValue(request));

        if (!string.IsNullOrWhiteSpace(request.Email))
        {
            yield return ("emailAddress", request.Email.Trim());
        }
    }

    /// <summary>
    /// Returns the common name for the subject: an internationalized host name in its punycode form, the same as in the
    /// SANs (public CAs require the common name to be a copy of one), anything else as entered. A single word that isn't
    /// added to the SANs is a plain name (e.g. "Müller") rather than a host name.
    /// </summary>
    private static string CommonNameValue(CsrRequest request)
    {
        var name = request.CommonName?.Trim() ?? string.Empty;
        return !name.All(char.IsAscii) && TryParseSan(name, out var entry, out _) && (request.IncludeCommonNameInSans || entry!.Value.Contains('.'))
            ? entry!.Value
            : name;
    }

    /// <summary>Appends a UTF-8 attribute to a subject name.</summary>
    /// <exception cref="OpenSslException">OpenSSL rejected the value.</exception>
    private static unsafe void AddNameEntry(nint name, string field, string value)
    {
        var fieldBytes = Encoding.ASCII.GetBytes(field + "\0");
        var valueBytes = Encoding.UTF8.GetBytes(value);
        fixed (byte* f = fieldBytes)
        fixed (byte* v = valueBytes)
        {
            Check(LibCrypto.X509_NAME_add_entry_by_txt(name, f, LibCrypto.MBSTRING_UTF8, v, valueBytes.Length, -1, 0),
                $"Invalid value for {field}");
        }
    }

    /// <summary>
    /// Adds extensions, each given as a NID and its OpenSSL config text, to the extensionRequest attribute of the CSR.
    /// </summary>
    /// <exception cref="OpenSslException">An extension value is invalid or could not be added.</exception>
    private static void AddExtensions(X509ReqHandle csr, List<(int Nid, string Value)> definitions)
    {
        var created = new List<nint>();
        try
        {
            using var stack = BorrowedStack.Create();
            foreach (var (nid, value) in definitions)
            {
                var extension = LibCrypto.X509V3_EXT_nconf_nid(0, 0, nid, value);
                if (extension == 0)
                {
                    throw OpenSslException.FromErrorQueue($"Invalid extension value '{value}'");
                }

                created.Add(extension);
                if (LibCrypto.OPENSSL_sk_push(stack, extension) <= 0)
                {
                    throw OpenSslException.FromErrorQueue("Unable to add extension");
                }
            }

            Check(LibCrypto.X509_REQ_add_extensions(csr, stack), "Unable to add extensions to CSR");
        }
        finally
        {
            // The request keeps encoded copies, so the extensions are always freed here.
            foreach (var extension in created)
            {
                LibCrypto.X509_EXTENSION_free(extension);
            }
        }
    }

    /// <summary>
    /// Returns the critical Key Usage value: digitalSignature, plus keyEncipherment for RSA keys (RSA key exchange in
    /// TLS 1.2 and earlier).
    /// </summary>
    private static string KeyUsageValue(bool isRsa) =>
        isRsa ? "critical,digitalSignature,keyEncipherment" : "critical,digitalSignature";

    /// <summary>
    /// Throws an <see cref="OpenSslException"/> from the error queue unless an OpenSSL call returned 1.
    /// </summary>
    /// <exception cref="OpenSslException"><paramref name="result"/> is not 1.</exception>
    private static void Check(int result, string message)
    {
        if (result != 1)
        {
            throw OpenSslException.FromErrorQueue(message);
        }
    }

    /// <summary>Returns whether the request is for an RSA key.</summary>
    private static bool IsRsa(CsrRequest request) => request.KeyAlgorithm is KeyAlgorithm.Rsa2048 or KeyAlgorithm.Rsa3072 or KeyAlgorithm.Rsa4096;

    /// <summary>
    /// Builds an OpenSSL <c>req</c> config file that re-creates an equivalent key and CSR, with the commands to use it
    /// in its comments.
    /// </summary>
    /// <param name="generated">The generated key and CSR.</param>
    /// <param name="fileStem">
    /// The name of the saved files without extension. The command to re-create the key and CSR writes to other names,
    /// because <c>openssl req</c> would overwrite the saved private key.
    /// </param>
    /// <returns>The contents of the config file.</returns>
    internal static string BuildOpenSslConfig(GeneratedCsr generated, string fileStem)
    {
        var request = generated.Request;
        var sans = generated.SubjectAlternativeNames;
        var keyOption = request.KeyAlgorithm switch
        {
            KeyAlgorithm.Rsa2048 => "-newkey rsa:2048",
            KeyAlgorithm.Rsa3072 => "-newkey rsa:3072",
            KeyAlgorithm.Rsa4096 => "-newkey rsa:4096",
            KeyAlgorithm.EcdsaP256 => "-newkey ec -pkeyopt ec_paramgen_curve:P-256",
            KeyAlgorithm.EcdsaP384 => "-newkey ec -pkeyopt ec_paramgen_curve:P-384",
            _ => string.Empty,
        };

        var builder = new StringBuilder();
        builder.AppendLine("# OpenSSL request configuration generated by CertCheck.");
        builder.AppendLine("# Re-create an equivalent key and CSR with:");
        builder.AppendLine(CultureInfo.InvariantCulture, $"#   openssl req -new {keyOption} -noenc -keyout {fileStem}-new.key -out {fileStem}-new.csr -config {fileStem}.cnf");
        builder.AppendLine("# Inspect the CSR with:");
        builder.AppendLine(CultureInfo.InvariantCulture, $"#   openssl req -in {fileStem}.csr -noout -text -verify");
        builder.AppendLine();
        builder.AppendLine("[ req ]");
        builder.AppendLine("prompt             = no");
        builder.AppendLine("default_md         = sha256");
        builder.AppendLine("utf8               = yes");
        builder.AppendLine("string_mask        = utf8only");
        builder.AppendLine("distinguished_name = req_dn");
        builder.AppendLine("req_extensions     = req_ext");
        builder.AppendLine();
        builder.AppendLine("[ req_dn ]");
        foreach (var (field, value) in SubjectFields(request))
        {
            builder.AppendLine(CultureInfo.InvariantCulture, $"{field,-12} = {EscapeConfigValue(value)}");
        }

        builder.AppendLine();
        builder.AppendLine("[ req_ext ]");
        if (sans.Count > 0)
        {
            builder.AppendLine("subjectAltName   = @alt_names");
        }

        builder.AppendLine(CultureInfo.InvariantCulture, $"keyUsage         = {KeyUsageValue(IsRsa(request)).Replace(",", ", ")}");
        builder.AppendLine("extendedKeyUsage = serverAuth");

        if (sans.Count > 0)
        {
            builder.AppendLine();
            builder.AppendLine("[ alt_names ]");
            var dns = 0;
            var ip = 0;
            foreach (var san in sans)
            {
                builder.AppendLine(san.Type == SanType.Dns ? $"DNS.{++dns} = {san.Value}" : $"IP.{++ip} = {san.Value}");
            }
        }

        return builder.ToString();
    }

    /// <summary>
    /// Backslash-escapes the characters OpenSSL's config parser treats specially in a value: <c>#</c> starts a comment,
    /// <c>$</c> a variable, quotes quote and <c>\</c> escapes (so "A#1 $Co" isn't cut short or expanded).
    /// </summary>
    private static string EscapeConfigValue(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            if (c is '\\' or '#' or '$' or '"' or '\'')
            {
                builder.Append('\\');
            }

            builder.Append(c);
        }

        return builder.ToString();
    }

    /// <summary>
    /// Builds the plain-text summary saved next to the key and CSR: subject, key, signature, SANs, the files and the
    /// next steps.
    /// </summary>
    private static string BuildSummary(GeneratedCsr generated, SavedCsrFiles files, DateTime time)
    {
        var request = generated.Request;
        var info = generated.Info;
        var builder = new StringBuilder();
        builder.AppendLine("CERTIFICATE SIGNING REQUEST");
        builder.AppendLine("===========================");
        builder.AppendLine(CultureInfo.InvariantCulture, $"Created:        {time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} (generated with {OpenSsl.Status.VersionText})");
        builder.AppendLine(CultureInfo.InvariantCulture, $"Subject:        {info.Subject}");
        builder.AppendLine(CultureInfo.InvariantCulture, $"Key:            {info.PublicKey.Description}{(string.IsNullOrEmpty(request.KeyPassphrase) ? " (not encrypted)" : " (encrypted with AES-256, passphrase required)")}");
        builder.AppendLine(CultureInfo.InvariantCulture, $"Signature:      {info.SignatureAlgorithm} ({(info.SignatureValid ? "verified" : "INVALID")})");
        builder.AppendLine(CultureInfo.InvariantCulture, $"Public key SHA-256: {info.PublicKey.PublicKeySha256}");
        if (info.PublicKey.ModulusMd5 is not null)
        {
            builder.AppendLine(CultureInfo.InvariantCulture, $"Modulus MD5:    {info.PublicKey.ModulusMd5}   (compare with: openssl x509 -noout -modulus -in cert.crt | openssl md5)");
        }

        builder.AppendLine();
        builder.AppendLine("Subject Alternative Names:");
        foreach (var san in info.SubjectAlternativeNames)
        {
            builder.AppendLine(CultureInfo.InvariantCulture, $"  {san}");
        }

        builder.AppendLine();
        builder.AppendLine("Files:");
        builder.AppendLine(CultureInfo.InvariantCulture, $"  {Path.GetFileName(files.KeyPath),-40} PRIVATE KEY - keep secret, never send to anyone");
        builder.AppendLine(CultureInfo.InvariantCulture, $"  {Path.GetFileName(files.CsrPath),-40} certificate request - submit to your certificate authority");
        builder.AppendLine(CultureInfo.InvariantCulture, $"  {Path.GetFileName(files.ConfigPath),-40} OpenSSL configuration used for this request");
        builder.AppendLine(CultureInfo.InvariantCulture, $"  {Path.GetFileName(files.SummaryPath),-40} this summary");
        builder.AppendLine();
        builder.AppendLine("Next steps:");
        builder.AppendLine("  1. Submit the .csr file to your certificate authority.");
        builder.AppendLine("  2. When the certificate is issued, open CertCheck > Verify & Build PFX, paste the");
        builder.AppendLine("     certificate and chain, and load this .key file to verify and create a PFX.");
        return builder.ToString();
    }
}

/// <summary>
/// Writes files, restricting permissions for secrets on Unix-like systems. Files are always created new, never
/// overwritten.
/// </summary>
internal static class SecureFile
{
    /// <summary>Writes text as UTF-8 to a new file.</summary>
    /// <param name="path">The path of the file, which must not exist yet.</param>
    /// <param name="content">The text.</param>
    /// <param name="isSecret">
    /// Whether only the current user may read and write the file (mode 0600 on Unix-like systems; ignored on Windows).
    /// </param>
    /// <exception cref="IOException">The file already exists or cannot be written.</exception>
    internal static void WriteAllText(string path, string content, bool isSecret) =>
        WriteAllBytes(path, Encoding.UTF8.GetBytes(content), isSecret);

    /// <summary>Writes bytes to a new file.</summary>
    /// <param name="path">The path of the file, which must not exist yet.</param>
    /// <param name="content">The bytes.</param>
    /// <param name="isSecret">
    /// Whether only the current user may read and write the file (mode 0600 on Unix-like systems; ignored on Windows).
    /// </param>
    /// <exception cref="IOException">The file already exists or cannot be written.</exception>
    internal static void WriteAllBytes(string path, byte[] content, bool isSecret)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (isSecret && !OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var stream = new FileStream(path, options);
        stream.Write(content);
    }
}
