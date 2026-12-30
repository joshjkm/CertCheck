using System.Globalization;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Revocation;
using CommunityToolkit.Mvvm.ComponentModel;

namespace CertCheck.App.ViewModels;

/// <summary>Base class of the page view models, one per entry in the navigation list.</summary>
public abstract class ViewModelBase : ObservableObject;

/// <summary>
/// Exposes a severity as booleans so XAML can bind style classes (<c>Classes.ok="{Binding IsOk}"</c>).
/// </summary>
public abstract class SeverityItem : ObservableObject
{
    /// <summary>Gets the severity the item is shown with.</summary>
    public abstract Severity Severity { get; }

    /// <summary>Gets a value indicating whether the severity is OK.</summary>
    public bool IsOk => Severity == Severity.Ok;
    /// <summary>Gets a value indicating whether the severity is Info.</summary>
    public bool IsInfo => Severity == Severity.Info;
    /// <summary>Gets a value indicating whether the severity is Warning.</summary>
    public bool IsWarning => Severity == Severity.Warning;
    /// <summary>Gets a value indicating whether the severity is Error.</summary>
    public bool IsError => Severity == Severity.Error;
}

/// <summary>A finding shown as a row of a findings list.</summary>
/// <param name="finding">The finding to show.</param>
public sealed class FindingViewModel(Finding finding) : SeverityItem
{
    /// <summary>Gets the finding shown.</summary>
    public Finding Finding { get; } = finding;
    /// <inheritdoc />
    public override Severity Severity => Finding.Severity;
    /// <summary>Gets the finding's title.</summary>
    public string Title => Finding.Title;
    /// <summary>Gets the finding's detail text.</summary>
    public string Detail => Finding.Detail;

    /// <summary>
    /// Sorts findings for display: errors first, then warnings, info and OK; original order otherwise.
    /// </summary>
    /// <param name="findings">The findings to sort.</param>
    /// <returns>A row for each finding, in display order.</returns>
    public static IEnumerable<FindingViewModel> Sort(IEnumerable<Finding> findings) =>
        findings.Select((f, i) => (f, i)).OrderByDescending(x => x.f.Severity).ThenBy(x => x.i).Select(x => new FindingViewModel(x.f));
}

/// <summary>Headline result shown at the top of a results panel.</summary>
/// <param name="severity">The overall severity.</param>
/// <param name="headline">The headline, e.g. "2 problems need attention".</param>
/// <param name="summary">The line shown under the headline.</param>
public sealed class VerdictViewModel(Severity severity, string headline, string summary) : SeverityItem
{
    /// <inheritdoc />
    public override Severity Severity { get; } = severity;
    /// <summary>Gets the headline.</summary>
    public string Headline { get; } = headline;
    /// <summary>Gets the line shown under the headline.</summary>
    public string Summary { get; } = summary;

    /// <summary>
    /// Builds the verdict for a result's findings: the number of errors and the first error's title, else the number of
    /// warnings and the first warning's title, else the OK headline and summary.
    /// </summary>
    /// <param name="findings">All the findings of the result.</param>
    /// <param name="okHeadline">The headline when there are no errors or warnings.</param>
    /// <param name="okSummary">The summary when there are no errors or warnings.</param>
    /// <returns>The verdict.</returns>
    public static VerdictViewModel FromFindings(IReadOnlyCollection<Finding> findings, string okHeadline, string okSummary)
    {
        var errors = findings.Where(f => f.Severity == Severity.Error).ToList();
        var warnings = findings.Where(f => f.Severity == Severity.Warning).ToList();
        if (errors.Count > 0)
        {
            return new VerdictViewModel(Severity.Error,
                errors.Count == 1 ? "1 problem needs attention" : $"{errors.Count} problems need attention",
                errors[0].Title + (warnings.Count > 0 ? $" · plus {Plural(warnings.Count, "warning")}" : string.Empty));
        }

        if (warnings.Count > 0)
        {
            return new VerdictViewModel(Severity.Warning, $"Works, with {Plural(warnings.Count, "warning")}", warnings[0].Title);
        }

        return new VerdictViewModel(Severity.Ok, okHeadline, okSummary);
    }

    /// <summary>Formats a count with a noun, adding an "s" to the noun unless the count is 1.</summary>
    /// <param name="count">The count.</param>
    /// <param name="noun">The noun in the singular.</param>
    /// <returns>The count and the noun, e.g. "1 warning" or "3 warnings".</returns>
    internal static string Plural(int count, string noun) => count == 1 ? $"1 {noun}" : $"{count} {noun}s";
}

/// <summary>A row of a label and value table (certificate details, connection details, CSR details).</summary>
/// <param name="Label">The label.</param>
/// <param name="Value">The value.</param>
/// <param name="Mono">Whether the value is shown in a monospaced font (fingerprints, serial numbers, URLs).</param>
public sealed record DetailRow(string Label, string Value, bool Mono = false);

/// <summary>The revocation status line shown on a certificate card.</summary>
/// <param name="severity">The severity of the status.</param>
/// <param name="text">The short status text.</param>
/// <param name="detail">The tooltip: the note, the answer that decided the status, or every attempt.</param>
public sealed class RevocationLineViewModel(Severity severity, string text, string detail) : SeverityItem
{
    /// <inheritdoc />
    public override Severity Severity { get; } = severity;
    /// <summary>Gets the short status text.</summary>
    public string Text { get; } = text;
    /// <summary>Gets the tooltip: the note, the answer that decided the status, or every attempt.</summary>
    public string Detail { get; } = detail;

    /// <summary>Builds the line for a certificate's revocation result.</summary>
    /// <param name="result">The certificate's revocation result, or null.</param>
    /// <returns>The line, or null when there is no result or it is "not checked" without a note.</returns>
    public static RevocationLineViewModel? From(RevocationResult? result)
    {
        if (result is null || (result.Status == RevocationStatus.NotChecked && result.Note is null))
        {
            return null;
        }

        var detail = result.Note
                     ?? (result.Decisive is { } decisive
                         ? $"{decisive.Message} — {decisive.MethodName}, {decisive.Source}"
                         : string.Join("\n", result.Attempts.Select(a => $"{a.MethodName} ({a.Source}): {a.Message}")));
        return new RevocationLineViewModel(result.Severity, result.ShortText, string.IsNullOrEmpty(detail) ? result.ShortText : detail);
    }

    /// <summary>Summarizes a whole revocation report in one line, e.g. for a connection details row.</summary>
    /// <param name="report">The report, or null when revocation wasn't checked.</param>
    /// <returns>
    /// "Not checked", "Not revoked", "REVOKED: …" with the revoked certificates, or why it is unconfirmed.
    /// </returns>
    public static string Summarize(RevocationReport? report)
    {
        if (report is null)
        {
            return "Not checked";
        }

        var relevant = report.Results.Where(r => r.Status != RevocationStatus.NotChecked || r.Note is not null).ToList();
        if (report.AnyRevoked)
        {
            return "REVOKED: " + string.Join(", ", relevant.Where(r => r.Status == RevocationStatus.Revoked).Select(r => r.DisplayName));
        }

        if (relevant.Count == 0)
        {
            return "Not checked";
        }

        if (relevant.All(r => r.Status == RevocationStatus.Good))
        {
            var partial = relevant.Count < report.Results.Count ? " (server certificate, from the stapled response)" : string.Empty;
            return "Not revoked" + partial;
        }

        var unknown = relevant.Count(r => r.Status == RevocationStatus.Unknown);
        return unknown > 0
            ? $"Could not be confirmed for {VerdictViewModel.Plural(unknown, "certificate")}"
            : "Partly checked (see findings)";
    }
}

/// <summary>One card in a certificate chain diagram.</summary>
public sealed partial class ChainItemViewModel : SeverityItem
{
    private readonly Severity _severity;

    /// <summary>Initializes a new instance with its severity; the factory methods set the other properties.</summary>
    /// <param name="severity">The card's severity.</param>
    private ChainItemViewModel(Severity severity) => _severity = severity;

    /// <inheritdoc />
    public override Severity Severity => _severity;

    /// <summary>Gets the role label above the title, e.g. "SERVER CERTIFICATE" or "ROOT CA · NOT SENT".</summary>
    public required string RoleLabel { get; init; }
    /// <summary>Gets the certificate's display name.</summary>
    public required string Title { get; init; }
    /// <summary>Gets the line under the title, e.g. "Self-signed" or "Issued by …".</summary>
    public required string Subtitle { get; init; }
    /// <summary>
    /// Gets the validity line, e.g. "Valid until 2027-02-01 · 68 days left"; null for a missing certificate.
    /// </summary>
    public string? ValidityText { get; init; }
    /// <summary>Gets the key and signature algorithm line; null for a missing certificate.</summary>
    public string? KeyText { get; init; }
    /// <summary>Gets the status shown on the card, e.g. "Valid", "Expires soon", "Revoked" or "Missing".</summary>
    public required string StatusText { get; init; }
    /// <summary>Gets the badges shown on the card, e.g. "Sent #1" or "Trusted root".</summary>
    public IReadOnlyList<string> Badges { get; init; } = [];
    /// <summary>Gets the rows of the card's details section.</summary>
    public IReadOnlyList<DetailRow> Details { get; init; } = [];
    /// <summary>Gets the findings listed on the card (warnings and errors only).</summary>
    public IReadOnlyList<FindingViewModel> Findings { get; init; } = [];
    /// <summary>Gets a value indicating whether the card stands for a missing intermediate certificate.</summary>
    public bool IsMissing { get; init; }
    /// <summary>Gets the revocation status line, or null when there is none.</summary>
    public RevocationLineViewModel? Revocation { get; init; }
    /// <summary>Gets the certificate's SHA-256 fingerprint; null for a missing certificate.</summary>
    public string? Fingerprint { get; init; }
    /// <summary>Gets the certificate in PEM form; null for a missing certificate.</summary>
    public string? Pem { get; init; }

    /// <summary>Gets a value indicating whether the card has detail rows.</summary>
    public bool HasDetails => Details.Count > 0;
    /// <summary>Gets a value indicating whether the card lists findings.</summary>
    public bool HasFindings => Findings.Count > 0;
    /// <summary>Gets a value indicating whether the card has a revocation status line.</summary>
    public bool HasRevocation => Revocation is not null;

    /// <summary>Gets or sets a value indicating whether the "issued by" connector is drawn below this card.</summary>
    [ObservableProperty]
    private bool _showConnector;

    /// <summary>Gets or sets a value indicating whether the card's details section is expanded.</summary>
    [ObservableProperty]
    private bool _isExpanded;

    /// <summary>
    /// Builds the card for a certificate. Its severity is the worst of its findings and its revocation status; only
    /// warnings and errors are listed on the card.
    /// </summary>
    /// <param name="info">The certificate.</param>
    /// <param name="roleLabel">The role label, e.g. "INTERMEDIATE CA".</param>
    /// <param name="findings">The findings about the certificate.</param>
    /// <param name="badges">The badges to show.</param>
    /// <param name="now">The time the validity is described at.</param>
    /// <param name="revocation">The certificate's revocation result, or null when it wasn't checked.</param>
    /// <returns>The card.</returns>
    public static ChainItemViewModel FromCertificate(CertificateInfo info, string roleLabel, IReadOnlyList<Finding> findings,
        IReadOnlyList<string> badges, DateTimeOffset now, RevocationResult? revocation = null)
    {
        var revocationLine = RevocationLineViewModel.From(revocation);
        var severity = findings.Select(f => f.Severity).Append(revocationLine?.Severity ?? Severity.Ok).Max();
        return new ChainItemViewModel(severity)
        {
            RoleLabel = roleLabel,
            Title = info.DisplayName,
            Subtitle = info.IsSelfSigned ? "Self-signed" : $"Issued by {info.IssuerDisplayName}",
            ValidityText = DescribeValidity(info, now),
            KeyText = $"{info.PublicKey.Description} · {info.SignatureAlgorithm}",
            StatusText = revocation?.Status == RevocationStatus.Revoked ? "Revoked" : StatusFor(info, now, severity),
            Revocation = revocationLine,
            Badges = badges,
            Details = BuildDetails(info),
            Findings = findings.Where(f => f.Severity >= Severity.Warning).Select(f => new FindingViewModel(f)).ToList(),
            Fingerprint = info.Sha256Fingerprint,
            Pem = info.Pem,
        };
    }

    /// <summary>
    /// Builds the card for a missing intermediate certificate, with the AIA addresses it can be downloaded from.
    /// </summary>
    /// <param name="missing">The issuer that is missing.</param>
    /// <returns>The card.</returns>
    public static ChainItemViewModel ForMissing(MissingIssuer missing) => new(Severity.Error)
    {
        RoleLabel = "MISSING INTERMEDIATE",
        Title = missing.IssuerCommonName ?? missing.IssuerName,
        Subtitle = "Required to link the chain, but not supplied",
        StatusText = "Missing",
        IsMissing = true,
        Badges = missing.CaIssuerUrls.Count > 0 ? ["Available via AIA"] : [],
        Details =
        [
            new DetailRow("Subject", missing.IssuerName),
            .. missing.AuthorityKeyIdentifier is null ? Array.Empty<DetailRow>() : [new DetailRow("Key identifier", missing.AuthorityKeyIdentifier, true)],
            .. missing.CaIssuerUrls.Select(u => new DetailRow("Download", u, true)),
        ],
    };

    /// <summary>Returns the role label for a certificate's place in the chain.</summary>
    /// <param name="role">The certificate's role.</param>
    /// <returns>"SERVER CERTIFICATE", "INTERMEDIATE CA" or "ROOT CA".</returns>
    public static string RoleText(ChainRole role) => role switch
    {
        ChainRole.EndEntity => "SERVER CERTIFICATE",
        ChainRole.Intermediate => "INTERMEDIATE CA",
        _ => "ROOT CA",
    };

    /// <summary>
    /// Returns the role label of an unused certificate that is the self-signed root of a cross-signed CA in the chain, or
    /// a CA with the name of one in the chain but another key.
    /// </summary>
    /// <param name="info">The certificate, which is in neither the chain nor a cross-signed path.</param>
    /// <param name="findings">The findings about it.</param>
    /// <returns>The role label, or null for any other certificate.</returns>
    public static string? UnusedVersionRole(CertificateInfo info, IReadOnlyList<Finding> findings) =>
        findings.Any(f => f.Code == FindingCode.SameNameDifferentKey) ? "SAME NAME, DIFFERENT KEY (NOT USED)"
        : info.IsSelfSigned && findings.Any(f => f.Code == FindingCode.CrossSignedExtra) ? "ROOT CA · DIRECT PATH (NOT USED)"
        : null;

    /// <summary>
    /// Returns the role label and badges of a supplied certificate in one of the analysis's cross-signed paths (a
    /// cross-signed copy of a CA in the chain and the certificates above it).
    /// </summary>
    /// <param name="analysis">The chain analysis.</param>
    /// <param name="info">The certificate.</param>
    /// <returns>The role label and badges, or null when the certificate isn't in a cross-signed path.</returns>
    public static (string Role, List<string> Badges)? CrossSignedRole(ChainAnalysis analysis, CertificateInfo info)
    {
        var path = analysis.CrossSignedPaths.FirstOrDefault(p => p.Certificates.Any(c => c.Sha256Fingerprint == info.Sha256Fingerprint));
        if (path is null)
        {
            return null;
        }

        List<string> badges = [];
        if (path.Certificates[0].Sha256Fingerprint == info.Sha256Fingerprint)
        {
            badges.Add($"Cross-signed by {info.IssuerDisplayName}");
            if (!path.IsCurrent)
            {
                badges.Add("Path not currently valid");
            }

            if (path.ExceedsPathLength)
            {
                badges.Add("Path length limit exceeded");
            }

            return (path.IsCopyOfRoot ? "CROSS-SIGNED ROOT" : "CROSS-SIGNED CA", badges);
        }

        if (!info.IsSelfSigned)
        {
            return ("INTERMEDIATE CA · CROSS-SIGNED PATH", badges);
        }

        return ("ROOT CA · CROSS-SIGNED PATH", RootBadges(path));
    }

    /// <summary>
    /// Builds a card for the root of a cross-signed path when that root wasn't supplied (it came from this computer's
    /// trust store or Mozilla's list).
    /// </summary>
    /// <param name="path">The cross-signed path.</param>
    /// <param name="roleLabel">The role label.</param>
    /// <param name="extraBadges">Badges added after the source, trust and Mozilla list badges.</param>
    /// <param name="now">The time the validity is described at.</param>
    /// <returns>The card, or null when the root was supplied, is unknown or is the chain's own root.</returns>
    public static ChainItemViewModel? ForCrossSignedRoot(CrossSignedPath path, string roleLabel, IReadOnlyList<string> extraBadges, DateTimeOffset now)
    {
        if (path.JoinsChainAt is not null || path.Root is not { } root || path.RootSource is null or CertificateSource.Provided)
        {
            return null;
        }

        return FromCertificate(root, roleLabel, [], [ChainItemViewModel.SourceBadge(path.RootSource), .. RootBadges(path), .. extraBadges], now);
    }

    /// <summary>
    /// Returns the badges of a cross-signed path's root: whether this computer trusts it, and whether Mozilla's list
    /// has it.
    /// </summary>
    private static List<string> RootBadges(CrossSignedPath path)
    {
        // The operating system isn't asked whether it trusts the root of a path clients can't use (the lookup is slow),
        // so the badge says so rather than guess.
        List<string> badges = [path.RootTrusted || path.RootTrustChecked ? TrustBadge(path.RootTrusted) : "Trust not checked (path not usable)"];
        if (PublicListBadge(path.RootInPublicList, path.RootSource) is { } publicList)
        {
            badges.Add(publicList);
        }

        return badges;
    }

    /// <summary>Returns the trust badge of a root.</summary>
    /// <param name="trusted">Whether this computer trusts the root.</param>
    /// <returns>"Trusted root" or "Not trusted on this computer".</returns>
    public static string TrustBadge(bool trusted) => trusted ? "Trusted root" : "Not trusted on this computer";

    /// <summary>Returns the badge saying where a certificate that wasn't supplied came from.</summary>
    /// <param name="element">The chain element of the certificate.</param>
    /// <returns>"From Mozilla's root list" or "From this computer's trust store".</returns>
    public static string SourceBadge(ChainElement element) => SourceBadge(element.Source);

    /// <summary>Returns the badge saying where a certificate that wasn't supplied came from.</summary>
    /// <param name="source">Where the certificate came from.</param>
    /// <returns>"From Mozilla's root list", otherwise "From this computer's trust store".</returns>
    public static string SourceBadge(CertificateSource? source) => source == CertificateSource.PublicRootList
        ? "From Mozilla's root list"
        : "From this computer's trust store";

    /// <summary>Returns the badge of a root's cross-check against Mozilla's root list.</summary>
    /// <param name="element">The chain element of the certificate.</param>
    /// <returns>
    /// "In Mozilla's root list" or "Not in Mozilla's root list", or null when the certificate isn't a root, there is no
    /// list, or the root came from the list.
    /// </returns>
    public static string? PublicListBadge(ChainElement element) => PublicListBadge(element.InPublicRootList, element.Source);

    /// <summary>Returns the badge of a root's cross-check against Mozilla's root list.</summary>
    /// <param name="inPublicRootList">
    /// Whether Mozilla's list has the root; null for other certificates or without the list.
    /// </param>
    /// <param name="source">Where the certificate came from.</param>
    /// <returns>
    /// "In Mozilla's root list" or "Not in Mozilla's root list", or null when the cross-check wasn't made or the root
    /// came from the list.
    /// </returns>
    public static string? PublicListBadge(bool? inPublicRootList, CertificateSource? source) => inPublicRootList switch
    {
        true when source != CertificateSource.PublicRootList => "In Mozilla's root list",
        false => "Not in Mozilla's root list",
        _ => null,
    };

    /// <summary>Describes a certificate's validity at a given time.</summary>
    /// <param name="info">The certificate.</param>
    /// <param name="now">The time the validity is described at.</param>
    /// <returns>
    /// The validity line, e.g. "Valid until 2027-02-01 · 68 days left" or "Expired 2026-01-05 (12 days ago)".
    /// </returns>
    internal static string DescribeValidity(CertificateInfo info, DateTimeOffset now)
    {
        var days = info.DaysRemaining(now);
        return info.GetValidity(now) switch
        {
            ValidityState.Expired => $"Expired {Date(info.NotAfter)} ({-days} days ago)",
            ValidityState.NotYetValid => $"Not valid until {Date(info.NotBefore)}",
            _ => $"Valid until {Date(info.NotAfter)} · {days} days left",
        };
    }

    /// <summary>
    /// Returns the card's status: the validity problem if there is one, otherwise a word for the severity.
    /// </summary>
    private static string StatusFor(CertificateInfo info, DateTimeOffset now, Severity severity) => info.GetValidity(now) switch
    {
        ValidityState.Expired => "Expired",
        ValidityState.NotYetValid => "Not yet valid",
        ValidityState.ExpiringSoon => "Expires soon",
        _ => severity switch
        {
            Severity.Error => "Problem",
            Severity.Warning => "Warning",
            _ => "Valid",
        },
    };

    /// <summary>Formats the UTC date of a point in time.</summary>
    /// <param name="value">The point in time.</param>
    /// <returns>The date as <c>yyyy-MM-dd</c>, e.g. "2027-02-01".</returns>
    internal static string Date(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>Builds the rows of a certificate card's details section.</summary>
    private static List<DetailRow> BuildDetails(CertificateInfo info)
    {
        var rows = new List<DetailRow>
        {
            new("Subject", info.Subject),
            new("Issuer", info.Issuer),
            new("Valid from", info.NotBefore.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)),
            new("Valid to", info.NotAfter.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)),
            new("Serial number", info.SerialNumber, true),
            new("Public key", info.PublicKey.Description),
            new("Signature", info.SignatureAlgorithm),
        };

        if (info.SubjectAlternativeNames.Count > 0)
        {
            rows.Add(new DetailRow("Alternative names", string.Join(", ", info.SubjectAlternativeNames.Select(s => GeneralNames.Display(s)))));
        }

        if (info.BasicConstraints is not null)
        {
            rows.Add(new DetailRow("Basic constraints", info.BasicConstraints));
        }

        if (info.KeyUsage is not null)
        {
            rows.Add(new DetailRow("Key usage", info.KeyUsage));
        }

        if (info.ExtendedKeyUsage is not null)
        {
            rows.Add(new DetailRow("Extended key usage", info.ExtendedKeyUsage));
        }

        if (info.SubjectKeyIdentifier is not null)
        {
            rows.Add(new DetailRow("Subject key ID", info.SubjectKeyIdentifier, true));
        }

        if (info.AuthorityKeyIdentifier is not null)
        {
            rows.Add(new DetailRow("Authority key ID", info.AuthorityKeyIdentifier, true));
        }

        if (info.PublicKey.ModulusMd5 is not null)
        {
            rows.Add(new DetailRow("Modulus MD5", info.PublicKey.ModulusMd5, true));
        }

        rows.Add(new DetailRow("SHA-256 fingerprint", info.Sha256Fingerprint, true));
        rows.Add(new DetailRow("SHA-1 thumbprint", info.Sha1Fingerprint.Replace(":", string.Empty), true));
        rows.AddRange(info.CaIssuerUrls.Select(u => new DetailRow("CA issuers (AIA)", u, true)));
        rows.AddRange(info.OcspUrls.Select(u => new DetailRow("OCSP", u, true)));
        rows.AddRange(info.CrlUrls.Select(u => new DetailRow("CRL", u, true)));
        return rows;
    }
}

/// <summary>Option shown in a selector with a title and explanatory description.</summary>
/// <param name="Title">The option's title.</param>
/// <param name="Description">The explanation shown with the title.</param>
public abstract record ChoiceOption(string Title, string Description)
{
    /// <inheritdoc />
    public override string ToString() => Title;
}

/// <summary>An option in a selector that stands for a value.</summary>
/// <typeparam name="T">The type of the value.</typeparam>
/// <param name="Value">The value the option selects.</param>
/// <param name="Title">The option's title.</param>
/// <param name="Description">The explanation shown with the title.</param>
public sealed record ChoiceOption<T>(T Value, string Title, string Description) : ChoiceOption(Title, Description)
{
    /// <inheritdoc />
    public override string ToString() => Title;
}
