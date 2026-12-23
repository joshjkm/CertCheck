namespace CertCheck.Core.Analysis;

/// <summary>
/// Keeps a local copy of curl's CA bundle (Mozilla's root list, <see cref="DefaultSource"/>). The copy is saved in
/// the first writable of the given folders (normally the application folder, then a per-user folder) and is checked
/// again once the last successful check is older than <see cref="MaxAge"/>. The check is a conditional request, so an
/// unchanged bundle isn't downloaded again; curl publishes a new bundle only when Mozilla's list changes.
/// </summary>
/// <param name="folders">The folders to keep the copy in, most preferred first.</param>
/// <param name="client">The HTTP client that downloads the bundle.</param>
/// <param name="time">The clock, or null for the system clock.</param>
public sealed class CaBundleUpdater(IReadOnlyList<string> folders, HttpClient client, TimeProvider? time = null)
    : DataFileUpdater<PublicRootList>(folders, client, time, DefaultSource, DefaultMaxAge)
{
    /// <summary>The file name of the local copy.</summary>
    public const string FileName = "cacert.pem";

    /// <summary>The address of curl's CA bundle.</summary>
    public static readonly Uri DefaultSource = new("https://curl.se/ca/cacert.pem");

    /// <summary>
    /// The default <see cref="MaxAge"/>. Mozilla changes its list a few times a year, and distrust decisions take
    /// effect months after they are announced.
    /// </summary>
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromDays(30);

    /// <summary>Gets the fewest roots a valid bundle has; fewer means a truncated or wrong download.</summary>
    public int MinimumRoots { get; init; } = PublicRootList.DefaultMinimumRoots;

    /// <inheritdoc />
    protected override string LocalFileName => FileName;

    /// <inheritdoc />
    protected override string ListName => "the CA bundle";

    /// <inheritdoc />
    protected override int MaxBytes => 4 * 1024 * 1024;

    /// <inheritdoc />
    protected override PublicRootList Parse(byte[] content) => PublicRootList.Parse(content, minimumRoots: MinimumRoots);

    /// <inheritdoc />
    /// <remarks>
    /// curl.se's Last-Modified is the bundle's "Certificate data from Mozilla as of" date. Asking with that date, rather
    /// than the file's, still gets the new bundle when an old one was copied into the folder recently.
    /// </remarks>
    protected override DateTimeOffset? IfModifiedSince(PublicRootList current, DateTimeOffset lastChecked) => current.MozillaDate ?? lastChecked;
}
