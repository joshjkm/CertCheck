using System.Globalization;
using System.Numerics;
using CertCheck.Core.Analysis;

namespace CertCheck.Core.Revocation;

/// <summary>Revocation status of one certificate.</summary>
public enum RevocationStatus
{
    /// <summary>The CA confirmed the certificate is not revoked.</summary>
    Good,

    /// <summary>The CA has revoked (or suspended) the certificate.</summary>
    Revoked,

    /// <summary>Checked, but no trustworthy answer was obtained (network error, invalid or stale response…).</summary>
    Unknown,

    /// <summary>The certificate has no OCSP responder or CRL address, so it cannot be checked.</summary>
    NoInformation,

    /// <summary>Not checked (issuer missing, or online checks were not requested).</summary>
    NotChecked,
}

/// <summary>How a revocation status was obtained.</summary>
public enum RevocationMethod
{
    /// <summary>OCSP response stapled by the TLS server.</summary>
    StapledOcsp,

    /// <summary>OCSP request to the responder in the certificate's AIA extension.</summary>
    Ocsp,

    /// <summary>CRL downloaded from the certificate's CRL distribution point.</summary>
    Crl,

    /// <summary>Delta CRL from the "Freshest CRL" extension of the certificate or of its CRL.</summary>
    DeltaCrl,
}

/// <summary>One attempt to obtain the revocation status (a staple, an OCSP responder or a CRL).</summary>
/// <param name="Method">How the status was obtained.</param>
/// <param name="Source">The URL, or a description such as "sent by the server".</param>
/// <param name="Status">Good or Revoked when the answer is trustworthy, otherwise Unknown.</param>
/// <param name="Message">The outcome, in words.</param>
public sealed record RevocationAttempt(RevocationMethod Method, string Source, RevocationStatus Status, string Message)
{
    /// <summary>Gets when the certificate was revoked, for a Revoked status.</summary>
    public DateTimeOffset? RevokedAt { get; init; }

    /// <summary>Gets the RFC 5280 CRLReason code, when the CA gave one.</summary>
    public int? ReasonCode { get; init; }

    /// <summary>Gets when the CA produced this status (OCSP thisUpdate, CRL lastUpdate).</summary>
    public DateTimeOffset? ThisUpdate { get; init; }

    /// <summary>Gets when a newer status will be available (OCSP or CRL nextUpdate).</summary>
    public DateTimeOffset? NextUpdate { get; init; }

    /// <summary>Gets the CRL Number extension's value, used to match a delta CRL to the CRL it updates.</summary>
    internal BigInteger? CrlNumber { get; init; }

    /// <summary>Gets the CRL's own Freshest CRL distribution points: where its delta CRL is published.</summary>
    internal IReadOnlyList<CrlScope.Point> FreshestCrl { get; init; } = [];

    /// <summary>Gets a value indicating whether the attempt gave a trustworthy answer: Good or Revoked.</summary>
    public bool IsDefinitive => Status is RevocationStatus.Good or RevocationStatus.Revoked;

    /// <summary>Gets the method's display name, e.g. <c>OCSP</c>.</summary>
    public string MethodName => RevocationText.MethodName(Method);
}

/// <summary>Revocation outcome for one certificate in a chain.</summary>
public sealed record RevocationResult
{
    /// <summary>Gets the certificate's SHA-256 fingerprint.</summary>
    public required string Fingerprint { get; init; }

    /// <summary>Gets the certificate's display name.</summary>
    public required string Name { get; init; }

    /// <summary>Gets a value indicating whether this is the end-entity certificate.</summary>
    public required bool IsEndEntity { get; init; }

    /// <summary>
    /// Gets a value indicating whether the certificate is in a cross-signed path (see
    /// <see cref="ChainAnalysis.CrossSignedPaths"/>).
    /// </summary>
    public bool IsCrossSigned { get; init; }

    /// <summary>
    /// Gets <see cref="Name"/>, marked when the certificate is in a cross-signed path: a cross-signed copy usually has
    /// the same name as the root in the chain, so this says which one.
    /// </summary>
    public string DisplayName => IsCrossSigned ? $"{Name} (cross-signed copy)" : Name;

    /// <summary>Gets the revocation status.</summary>
    public required RevocationStatus Status { get; init; }

    /// <summary>Gets every source that was consulted, in order.</summary>
    public required IReadOnlyList<RevocationAttempt> Attempts { get; init; }

    /// <summary>Gets why the certificate was not checked, when <see cref="Status"/> is NotChecked.</summary>
    public string? Note { get; init; }

    /// <summary>Gets the attempt that decided the status, or null when none did.</summary>
    public RevocationAttempt? Decisive => Attempts.FirstOrDefault(a => a.IsDefinitive && a.Status == Status);

    /// <summary>Gets a short text for a certificate card, e.g. <c>Not revoked · OCSP</c>.</summary>
    public string ShortText => Status switch
    {
        RevocationStatus.Good => $"Not revoked · {Decisive?.MethodName ?? "checked"}",
        RevocationStatus.Revoked => "Revoked" +
                                    (Decisive?.RevokedAt is { } at ? $" {RevocationText.Date(at)}" : string.Empty) +
                                    (Decisive?.ReasonCode is { } code and not 0 ? $" · {RevocationText.Reason(code)}" : string.Empty),
        RevocationStatus.Unknown => "Revocation status unknown",
        RevocationStatus.NoInformation => "No revocation information",
        _ => "Revocation not checked",
    };

    /// <summary>Gets the severity of the status in findings and on certificate cards.</summary>
    public Severity Severity => Status switch
    {
        RevocationStatus.Good => Severity.Ok,
        RevocationStatus.Revoked => Severity.Error,
        RevocationStatus.Unknown => Severity.Warning,
        _ => Severity.Info,
    };
}

/// <summary>Revocation results for a chain (end-entity first; trust anchors are not checked).</summary>
/// <param name="Results">The result of each certificate checked.</param>
/// <param name="CheckedAt">When the check was made.</param>
public sealed record RevocationReport(IReadOnlyList<RevocationResult> Results, DateTimeOffset CheckedAt)
{
    /// <summary>Gets the findings built from the results.</summary>
    public IReadOnlyList<Finding> Findings { get; } = RevocationFindings.Build(Results);

    /// <summary>Gets a value indicating whether any certificate is revoked.</summary>
    public bool AnyRevoked => Results.Any(r => r.Status == RevocationStatus.Revoked);

    /// <summary>Returns the result for a certificate.</summary>
    /// <param name="fingerprint">The certificate's SHA-256 fingerprint.</param>
    /// <returns>The result, or null when the certificate was not checked.</returns>
    public RevocationResult? For(string fingerprint) => Results.FirstOrDefault(r => r.Fingerprint == fingerprint);

    /// <summary>Gets how the OCSP response stapled by a TLS server was judged, or null when none was sent.</summary>
    public RevocationAttempt? StapledResponse =>
        Results.FirstOrDefault(r => r.IsEndEntity)?.Attempts.FirstOrDefault(a => a.Method == RevocationMethod.StapledOcsp);
}

/// <summary>Turns revocation results into user-facing findings.</summary>
public static class RevocationFindings
{
    /// <summary>
    /// Builds the findings: one per revoked certificate, one per certificate whose status is unknown, has no revocation
    /// information or was not checked (with a note), and one summary of the certificates confirmed not revoked.
    /// </summary>
    /// <param name="results">The revocation results of a chain.</param>
    /// <returns>The findings.</returns>
    public static IReadOnlyList<Finding> Build(IEnumerable<RevocationResult> results)
    {
        var list = results.ToList();
        var findings = new List<Finding>();

        foreach (var result in list.Where(r => r.Status == RevocationStatus.Revoked))
        {
            var decisive = result.Decisive;
            var when = decisive?.RevokedAt is { } at ? $" on {RevocationText.DateTime(at)}" : string.Empty;
            var reason = decisive?.ReasonCode is { } code ? $" Reason given by the CA: {RevocationText.Reason(code)}." : string.Empty;
            var source = decisive is null ? string.Empty : $" Source: {decisive.MethodName} ({decisive.Source}).";
            var hold = decisive?.ReasonCode == 6
                ? " The certificate is on hold (suspended); the CA can release it, otherwise it stays revoked."
                : string.Empty;
            var advice = result.IsEndEntity
                ? " Browsers and clients that check revocation will refuse it. Request a new certificate (ideally with a new private key) and replace it everywhere it is installed."
                : result.IsCrossSigned
                    ? " The CA has withdrawn this cross-signed certificate, so clients that build the chain through it refuse the chain. " +
                      "Remove it from the chain, or replace it with the CA's current cross-signed certificate."
                    : " The CA has withdrawn this intermediate certificate. Download the CA's current intermediate and replace it in the chain.";
            findings.Add(new Finding(Severity.Error, FindingCode.CertificateRevoked,
                result.IsEndEntity ? "The certificate has been revoked"
                : result.IsCrossSigned ? $"Cross-signed certificate '{result.Name}' has been revoked"
                : $"Intermediate '{result.Name}' has been revoked",
                $"'{result.Name}' was revoked{when}.{reason}{hold}{source}{advice}", result.Fingerprint));
        }

        foreach (var result in list.Where(r => r.Status == RevocationStatus.Unknown))
        {
            var attempts = string.Join(" ", result.Attempts.Select(a => $"{a.MethodName} ({a.Source}): {a.Message.TrimEnd('.')}."));
            findings.Add(new Finding(Severity.Warning, FindingCode.RevocationUnknown,
                $"Could not confirm that {Named(result)} is not revoked",
                $"{attempts} Clients that require a revocation check may refuse the certificate; most browsers carry on if the CA can't be reached.",
                result.Fingerprint));
        }

        foreach (var result in list.Where(r => r.Status == RevocationStatus.NoInformation))
        {
            findings.Add(new Finding(Severity.Info, FindingCode.NoRevocationInfo,
                $"{Named(result)} has no revocation information",
                "The certificate lists no OCSP responder and no CRL address, so nobody can check whether it has been revoked. " +
                "This is normal for some private CAs; public CAs always include one.", result.Fingerprint));
        }

        foreach (var result in list.Where(r => r.Status == RevocationStatus.NotChecked && r.Note is not null))
        {
            findings.Add(new Finding(Severity.Info, FindingCode.RevocationNotChecked,
                $"Revocation of {Named(result)} was not checked", result.Note!, result.Fingerprint));
        }

        var good = list.Where(r => r.Status == RevocationStatus.Good).ToList();
        if (good.Count > 0)
        {
            var title = good.Count == list.Count(r => r.Status != RevocationStatus.NotChecked || r.Note is not null)
                ? good.Count == 1 ? "The certificate is not revoked" : "No certificate in the chain is revoked"
                : $"{(good.Count == 1 ? "1 certificate" : $"{good.Count} certificates")} confirmed not revoked";
            var lines = good.Select(r => $"• {r.DisplayName}: {Describe(r.Decisive)}");
            findings.Add(new Finding(Severity.Ok, FindingCode.NotRevoked, title, string.Join("\n", lines)));
        }

        return findings;
    }

    /// <summary>
    /// Returns the quoted name, marked for a cross-signed copy (see <see cref="RevocationResult.DisplayName"/>).
    /// </summary>
    private static string Named(RevocationResult result) => result.IsCrossSigned ? $"'{result.Name}' (cross-signed copy)" : $"'{result.Name}'";

    /// <summary>Describes the attempt that found a certificate not revoked, with the next update when known.</summary>
    private static string Describe(RevocationAttempt? attempt)
    {
        if (attempt is null)
        {
            return "not revoked";
        }

        var validity = attempt.NextUpdate is { } next ? $", next update {RevocationText.DateTime(next)}" : string.Empty;
        return $"not revoked according to the {attempt.MethodName} ({attempt.Source}){validity}.";
    }
}

/// <summary>Display helpers for revocation data.</summary>
public static class RevocationText
{
    /// <summary>Returns the display name of a revocation method, e.g. <c>stapled OCSP response</c>.</summary>
    /// <param name="method">The method.</param>
    /// <returns>The name.</returns>
    public static string MethodName(RevocationMethod method) => method switch
    {
        RevocationMethod.StapledOcsp => "stapled OCSP response",
        RevocationMethod.Ocsp => "OCSP",
        RevocationMethod.Crl => "CRL",
        _ => "delta CRL",
    };

    /// <summary>Returns the name of an RFC 5280 CRLReason code.</summary>
    /// <param name="code">The reason code.</param>
    /// <returns>The name, e.g. <c>Key compromise</c>.</returns>
    public static string Reason(int code) => code switch
    {
        0 => "Unspecified",
        1 => "Key compromise",
        2 => "CA compromise",
        3 => "Affiliation changed",
        4 => "Superseded",
        5 => "Cessation of operation",
        6 => "Certificate hold",
        8 => "Removed from CRL",
        9 => "Privilege withdrawn",
        10 => "AA compromise",
        _ => $"Reason code {code}",
    };

    /// <summary>Formats a date as <c>yyyy-MM-dd</c> in UTC.</summary>
    /// <param name="value">The time.</param>
    /// <returns>The date.</returns>
    public static string Date(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>Formats a time as <c>yyyy-MM-dd HH:mm UTC</c>.</summary>
    /// <param name="value">The time.</param>
    /// <returns>The date and time.</returns>
    public static string DateTime(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
}
