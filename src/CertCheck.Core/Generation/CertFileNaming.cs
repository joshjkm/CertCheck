using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace CertCheck.Core.Generation;

/// <summary>
/// The single naming convention for every file CertCheck writes, so keys, CSRs and PFX files for the same site are
/// easy to match up. Files go directly into the chosen output folder; no subfolders are created.
/// </summary>
/// <remarks>
/// <code>
/// &lt;output folder&gt;/
///   www.example.com_2026-11-17_093015.key        private key (PKCS#8 PEM)
///   www.example.com_2026-11-17_093015.csr        certificate signing request (PEM)
///   www.example.com_2026-11-17_093015.cnf        equivalent OpenSSL config
///   www.example.com_2026-11-17_093015.txt        summary of the request
///   www.example.com_2026-11-20_141502.pfx        PFX built later from the issued certificate
///   www.example.com_2026-11-20_141502.crt        certificate (PEM)               ┐
///   www.example.com_2026-11-20_141502.chain.pem  intermediates (PEM)             │ optional
///   www.example.com_2026-11-20_141502.fullchain.pem certificate + chain (PEM)    ┘
/// </code>
/// Wildcards become "wildcard." (e.g. *.example.com → wildcard.example.com). A name that Windows reserves for a
/// device (e.g. <c>com5.example.com</c>, which Windows reads as the COM5 port) gets an underscore prefix.
/// </remarks>
public static partial class CertFileNaming
{
    /// <summary>Extension of a private key file (PKCS#8 PEM).</summary>
    public const string KeyExtension = ".key";
    /// <summary>Extension of a certificate signing request (PEM).</summary>
    public const string CsrExtension = ".csr";
    /// <summary>Extension of the equivalent OpenSSL config file of a request.</summary>
    public const string ConfigExtension = ".cnf";
    /// <summary>Extension of the plain-text summary of a request.</summary>
    public const string SummaryExtension = ".txt";
    /// <summary>Extension of a PFX (PKCS#12) file.</summary>
    public const string PfxExtension = ".pfx";
    /// <summary>Extension of a certificate (PEM).</summary>
    public const string CertificateExtension = ".crt";
    /// <summary>Extension of the intermediate certificates (PEM).</summary>
    public const string ChainExtension = ".chain.pem";
    /// <summary>Extension of the certificate followed by its intermediates (PEM).</summary>
    public const string FullChainExtension = ".fullchain.pem";

    /// <summary>Format of the timestamp in file names, e.g. 2026-11-17_093015.</summary>
    private const string TimestampFormat = "yyyy-MM-dd_HHmmss";

    /// <summary>
    /// Device names Windows reserves in every folder, also when followed by an extension (<c>nul.txt</c> is the NUL
    /// device): CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM0–COM9 and LPT0–LPT9, including the superscript digits ¹, ² and
    /// ³ that Windows also accepts in COM and LPT names.
    /// </summary>
    [GeneratedRegex(@"^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9¹²³])$", RegexOptions.CultureInvariant)]
    private static partial Regex ReservedDeviceName();

    /// <summary>Turns a common name / host name into a safe, lower-case file name.</summary>
    /// <param name="name">The common name or host name, or null.</param>
    /// <returns>
    /// The safe name, at most 80 characters, with a "wildcard." prefix for a wildcard name, invalid characters replaced
    /// by underscores and an underscore prefix when it would start with a reserved Windows device name; "certificate"
    /// when nothing usable remains.
    /// </returns>
    public static string SafeName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return "certificate";
        }

        var text = name.Trim().ToLowerInvariant();
        if (text.StartsWith("*.", StringComparison.Ordinal))
        {
            text = "wildcard." + text[2..];
        }

        var invalid = Path.GetInvalidFileNameChars().Concat(['*', '?', ':', '/', '\\', '"', '<', '>', '|', ' ']).ToHashSet();
        var builder = new StringBuilder(text.Length);
        foreach (var c in text)
        {
            builder.Append(invalid.Contains(c) || char.IsControl(c) ? '_' : c);
        }

        var safe = builder.ToString().Trim('.', '_', '-');
        while (safe.Contains("__", StringComparison.Ordinal))
        {
            safe = safe.Replace("__", "_", StringComparison.Ordinal);
        }

        if (safe.Length > 80)
        {
            safe = safe[..80].TrimEnd('.', '_', '-');
        }

        // Windows reads the part before the first dot as a device name: "com5.example.com_….key" is the COM5 port.
        if (ReservedDeviceName().IsMatch(safe.Split('.')[0]))
        {
            safe = "_" + safe;
        }

        return safe.Length == 0 ? "certificate" : safe;
    }

    /// <summary>Formats a local time for use in a file name, e.g. 2026-11-17_093015.</summary>
    /// <param name="localTime">The local time.</param>
    /// <returns>The timestamp text.</returns>
    public static string Timestamp(DateTime localTime) => localTime.ToString(TimestampFormat, CultureInfo.InvariantCulture);

    /// <summary>
    /// Returns the common file stem (output folder + "name_timestamp") for a set of files written together. If any file
    /// with that stem already exists a numeric suffix is added so nothing is ever overwritten.
    /// </summary>
    /// <param name="outputFolder">The output folder; the files are written directly into it.</param>
    /// <param name="name">The common name or host name of the site.</param>
    /// <param name="localTime">The local time for the timestamp.</param>
    /// <param name="extensions">The extensions of the files that will be written with the stem.</param>
    /// <returns>The full path of the stem, without an extension; the folder is not created.</returns>
    public static string ReserveStem(string outputFolder, string name, DateTime localTime, IEnumerable<string> extensions)
    {
        var baseStem = Path.Combine(outputFolder, $"{SafeName(name)}_{Timestamp(localTime)}");
        var extensionList = extensions.ToList();
        var stem = baseStem;
        for (var n = 2; extensionList.Any(ext => File.Exists(stem + ext)); n++)
        {
            stem = $"{baseStem}-{n}";
        }

        return stem;
    }
}
