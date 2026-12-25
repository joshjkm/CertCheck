using CertCheck.Core.Analysis;

namespace CertCheck.Core.Dns;

/// <summary>
/// Keeps a local copy of the Public Suffix List (<c>public_suffix_list.dat</c>) in the first writable data folder:
/// downloaded from publicsuffix.org when there is none or the last check is a week old, and validated before it
/// replaces the copy in use. CertCheck has a built-in copy, so DMARC lookups work before the first download and
/// offline.
/// </summary>
/// <param name="folders">The folders to keep the copy in, in order of preference.</param>
/// <param name="client">The HTTP client used to download the list.</param>
/// <param name="time">The clock, or null for the system clock.</param>
public sealed class PublicSuffixListUpdater(IReadOnlyList<string> folders, HttpClient client, TimeProvider? time = null)
    : DataFileUpdater<PublicSuffixList>(folders, client, time, DefaultSource, DefaultMaxAge)
{
    /// <summary>The file name of the local copy.</summary>
    public const string FileName = "public_suffix_list.dat";

    /// <summary>
    /// The address the list is published at; publicsuffix.org asks that the list is fetched only from here.
    /// </summary>
    public static readonly Uri DefaultSource = new("https://publicsuffix.org/list/public_suffix_list.dat");

    /// <summary>
    /// How old the last check may get before the list is downloaded again. The list changes every few days, but its
    /// changes rarely affect existing domains; publicsuffix.org asks for at most one download a day.
    /// </summary>
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromDays(7);

    /// <summary>Gets the fewest rules a valid list has.</summary>
    public int MinimumRules { get; init; } = PublicSuffixList.DefaultMinimumRules;

    /// <summary>Gets the built-in list used when no newer copy is available.</summary>
    public PublicSuffixList BuiltIn { get; init; } = PublicSuffixList.BuiltIn;

    /// <inheritdoc />
    protected override string LocalFileName => FileName;

    /// <inheritdoc />
    protected override string ListName => "the Public Suffix List";

    /// <inheritdoc />
    protected override int MaxBytes => 8 * 1024 * 1024;

    /// <inheritdoc />
    protected override PublicSuffixList Parse(byte[] content) => PublicSuffixList.Parse(content, MinimumRules);

    /// <summary>
    /// Loads the newest valid local copy, or the built-in list when it is newer or there is no usable local copy.
    /// </summary>
    /// <returns>The list to use.</returns>
    public override PublicSuffixList LoadLocal() => base.LoadLocal() is { } local ? Newest(local) : BuiltIn;

    /// <inheritdoc />
    /// <remarks>
    /// The built-in copy is used when it is newer than the local one, which still records when the list was checked. A
    /// damaged local copy records nothing, so the list is downloaded again at once.
    /// </remarks>
    protected override DateTimeOffset LastChecked(PublicSuffixList? current) => LocalDataFile.LastChecked(current?.Location ?? base.LoadLocal()?.Location);

    /// <inheritdoc />
    protected override PublicSuffixList Newest(PublicSuffixList list) =>
        BuiltIn.Published is { } builtIn && list.Published is { } published && builtIn > published ? BuiltIn : list;
}
