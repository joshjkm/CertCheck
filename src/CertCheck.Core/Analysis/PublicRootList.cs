using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using CertCheck.Core.Certificates;
using CertCheck.Core.Interop;

namespace CertCheck.Core.Analysis;

/// <summary>
/// Mozilla's list of trusted public root CAs, as published in curl's CA bundle (cacert.pem). Firefox, curl, most
/// Linux distributions and many language runtimes use this list. CertCheck uses it to cross-check this computer's
/// roots and, on Windows, as candidate roots for Windows to confirm. It is never a trust anchor on its own: a chain
/// counts as trusted only when this computer trusts its root.
/// </summary>
public sealed partial class PublicRootList : IDisposable
{
    /// <summary>
    /// The default fewest roots of a valid bundle. The bundle had 118 roots in November 2026; far fewer means a
    /// truncated or wrong download.
    /// </summary>
    public const int DefaultMinimumRoots = 50;

    /// <summary>
    /// The store that holds and disposes the roots, so issuer matching and fingerprint lookups work as for trusted
    /// roots.
    /// </summary>
    private readonly InMemoryTrustStore _store;
    /// <summary>The roots by subject and public key hash (see <see cref="Identity"/>), the first of each CA.</summary>
    private readonly Dictionary<(string Subject, string Key), OsslCertificate> _byIdentity = [];

    /// <summary>
    /// Initializes a new instance of the <see cref="PublicRootList"/> class, which takes ownership of the roots.
    /// </summary>
    private PublicRootList(List<OsslCertificate> roots, DateTimeOffset? mozillaDate, string? location)
    {
        _store = new InMemoryTrustStore(roots, "Mozilla's root list");
        foreach (var root in roots)
        {
            _byIdentity.TryAdd(Identity(root), root);
        }

        MozillaDate = mozillaDate;
        Location = location;
    }

    /// <summary>Gets the roots, which the list owns.</summary>
    public IReadOnlyList<OsslCertificate> Roots => _store.Roots;

    /// <summary>
    /// Gets the "Certificate data from Mozilla as of" date in the bundle's header, or null when it is absent.
    /// </summary>
    public DateTimeOffset? MozillaDate { get; }

    /// <summary>
    /// Gets the file the list was loaded from, or null. Set once, when a downloaded list has been saved.
    /// </summary>
    public string? Location { get; internal set; }

    /// <summary>Gets the display name, e.g. "Mozilla's root list (curl CA bundle of 2026-11-05)".</summary>
    public string Description => MozillaDate is { } date
        ? $"Mozilla's root list (curl CA bundle of {FormatDate(date)})"
        : "Mozilla's root list (curl CA bundle)";

    /// <summary>Returns a root in the list that issued <paramref name="certificate"/> (name and signature).</summary>
    /// <param name="certificate">The certificate whose issuer is wanted.</param>
    /// <returns>The root, or null when the list has none that issued it.</returns>
    public OsslCertificate? FindIssuer(OsslCertificate certificate) => _store.FindIssuer(certificate);

    /// <summary>
    /// Returns whether the list has this root: the same certificate, or another certificate for the same CA (same
    /// subject and public key, e.g. re-issued with new dates), which clients treat as the same trust anchor.
    /// </summary>
    /// <param name="root">The root to look for.</param>
    /// <returns>True when the list has the root or an equivalent one.</returns>
    public bool ContainsEquivalent(OsslCertificate root) => FindEquivalent(root) is not null;

    /// <summary>
    /// Returns the list's certificate for this root (see <see cref="ContainsEquivalent"/>): the same certificate when
    /// the list has it, else another certificate for the same CA.
    /// </summary>
    /// <param name="root">The root to look for.</param>
    /// <returns>The list's certificate, or null when the list doesn't have the root.</returns>
    public OsslCertificate? FindEquivalent(OsslCertificate root) =>
        (_store.Contains(root) ? Find(root.Sha256Fingerprint) : null) ?? _byIdentity.GetValueOrDefault(Identity(root));

    /// <summary>Returns the root with this SHA-256 fingerprint.</summary>
    /// <param name="sha256Fingerprint">
    /// The SHA-256 fingerprint, in the format of <see cref="OsslCertificate.Sha256Fingerprint"/>.
    /// </param>
    /// <returns>The root, or null when the list doesn't have it.</returns>
    public OsslCertificate? Find(string sha256Fingerprint) => Roots.FirstOrDefault(r => r.Sha256Fingerprint == sha256Fingerprint);

    /// <summary>Formats a date as yyyy-MM-dd (UTC), the same in every culture.</summary>
    /// <param name="value">The date.</param>
    /// <returns>The formatted date.</returns>
    internal static string FormatDate(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>Reads a curl CA bundle file.</summary>
    /// <param name="path">The bundle file.</param>
    /// <param name="minimumRoots">The fewest roots the bundle must have.</param>
    /// <returns>The list, with <see cref="Location"/> set to <paramref name="path"/>.</returns>
    /// <exception cref="InvalidDataException">
    /// The file isn't a curl CA bundle or has fewer than <paramref name="minimumRoots"/> roots.
    /// </exception>
    public static PublicRootList Load(string path, int minimumRoots = DefaultMinimumRoots) =>
        Parse(File.ReadAllBytes(path), path, minimumRoots);

    /// <summary>
    /// Parses a curl CA bundle. Certificates that can't be parsed, and any that aren't roots (self-signed, with the
    /// signature checked by OpenSSL, as the chain analysis requires of a root), are skipped.
    /// </summary>
    /// <param name="content">The bundle, as PEM text.</param>
    /// <param name="location">The file the bundle was read from, or null.</param>
    /// <param name="minimumRoots">The fewest roots the bundle must have.</param>
    /// <returns>The list, which owns its roots.</returns>
    /// <exception cref="InvalidDataException">
    /// The content isn't a curl CA bundle or has fewer than <paramref name="minimumRoots"/> roots.
    /// </exception>
    public static PublicRootList Parse(ReadOnlySpan<byte> content, string? location = null, int minimumRoots = DefaultMinimumRoots)
    {
        var text = Encoding.UTF8.GetString(content);
        var header = MozillaHeader().Match(text);
        if (!header.Success)
        {
            // E.g. an error or sign-in page from a proxy instead of the bundle.
            throw new InvalidDataException("Not a curl CA bundle: the 'Certificate data from Mozilla' header is missing.");
        }

        var roots = new List<OsslCertificate>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var block in PemParser.Parse(text).Where(b => b.Kind == PemKind.Certificate))
        {
            OsslCertificate? certificate = null;
            try
            {
                certificate = OsslCertificate.FromPemBlock(block);
                if (certificate.Info.IsSelfSigned && seen.Add(certificate.Sha256Fingerprint))
                {
                    roots.Add(certificate);
                    continue;
                }
            }
            catch (Exception ex) when (ex is OpenSslException or FormatException)
            {
                // Not valid X.509 (or, in a TRUSTED CERTIFICATE block, not valid base64).
            }

            certificate?.Dispose();
        }

        if (roots.Count < minimumRoots)
        {
            roots.ForEach(r => r.Dispose());
            throw new InvalidDataException($"The CA bundle has only {roots.Count} root certificates (at least {minimumRoots} expected).");
        }

        return new PublicRootList(roots, ParseDate(header.Groups["date"].Value), location);
    }

    /// <summary>Disposes the roots.</summary>
    public void Dispose() => _store.Dispose();

    /// <summary>Returns what identifies a CA: its subject and the SHA-256 hash of its public key.</summary>
    private static (string Subject, string Key) Identity(OsslCertificate certificate) =>
        (certificate.Info.Subject, certificate.Info.PublicKey.PublicKeySha256);

    /// <summary>Parses the bundle's date, e.g. "Thu Nov  5 04:12:01 2026 GMT", or returns null when it can't.</summary>
    private static DateTimeOffset? ParseDate(string text)
    {
        var normalized = string.Join(' ', text.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return DateTimeOffset.TryParseExact(normalized, "ddd MMM d HH:mm:ss yyyy 'GMT'", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal, out var date)
            ? date
            : null;
    }

    /// <summary>
    /// Matches the bundle's "Certificate data from Mozilla" header, capturing its "as of" date when present.
    /// </summary>
    [GeneratedRegex(@"Certificate data from Mozilla(?: as of:[ \t]*(?<date>[^\r\n]*))?")]
    private static partial Regex MozillaHeader();
}
