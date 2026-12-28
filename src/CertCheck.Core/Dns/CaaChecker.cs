using System.Text.RegularExpressions;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;

namespace CertCheck.Core.Dns;

/// <summary>How CertCheck knows which CAA domain names the certificate's CA recognizes.</summary>
public enum CaaIssuerKind
{
    /// <summary>The issuing CA is in CCADB's list, with its CAA domain names.</summary>
    Known,

    /// <summary>The issuing CA is in CCADB's list, but CCADB lists no CAA domain names for it.</summary>
    NoDomainsListed,

    /// <summary>The issuing CA isn't in CCADB's list, or the certificate doesn't say which CA key issued it.</summary>
    NotInList,

    /// <summary>CCADB's list isn't loaded (not downloaded yet, or the download failed).</summary>
    ListUnavailable,

    /// <summary>The chain doesn't lead to a public root: a private or internal CA, which doesn't check CAA.</summary>
    PrivateCa,
}

/// <summary>
/// The CAA record set that applies to one or more of the certificate's names (the "relevant RRset" of RFC 8659).
/// </summary>
/// <param name="Owner">
/// The name whose CAA query found the set (the name itself or a parent); for names without any CAA records, the highest
/// name queried (the top-level domain).
/// </param>
/// <param name="Records">The CAA records (empty when there are none, or when the lookup failed).</param>
/// <param name="Names">The certificate's names this set applies to.</param>
/// <param name="ViaCname">
/// The name the records were found at when <paramref name="Owner"/> is an alias (CNAME) for it, or null.
/// </param>
/// <param name="LookupFailure">
/// The reason the CAA lookup failed (e.g. "SERVFAIL (server failure) from 8.8.8.8:53"), or null.
/// </param>
/// <param name="Findings">The findings: what the set means for the issuing CA.</param>
public sealed record CaaRelevantSet(string Owner, IReadOnlyList<CaaProperty> Records, IReadOnlyList<string> Names, string? ViaCname,
    string? LookupFailure, IReadOnlyList<Finding> Findings)
{
    /// <summary>Gets the highest severity among the set's findings (Ok when there are none).</summary>
    public Severity Severity => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();

    /// <summary>Gets the records in zone-file form, e.g. <c>0 issue "letsencrypt.org"</c>.</summary>
    public IEnumerable<string> RecordTexts => Records.Select(CaaChecker.Format);
}

/// <summary>The CAA check of one certificate.</summary>
/// <param name="IssuerName">The issuing CA, as shown (e.g. "Let's Encrypt (E6)").</param>
/// <param name="IssuerDomains">
/// The CAA domain names the issuing CA recognizes, from CCADB (empty when not known).
/// </param>
/// <param name="IssuerKind">The way the issuing CA's CAA domain names were found, or why they weren't.</param>
/// <param name="Sets">One entry per distinct relevant CAA set, in the order of the certificate's names.</param>
/// <param name="Findings">The findings about the check as a whole (private CA, skipped names).</param>
/// <param name="SkippedNames">
/// The number of names beyond <see cref="CaaChecker.MaxNames"/> that were not checked.
/// </param>
public sealed record CaaReport(string IssuerName, IReadOnlyList<string> IssuerDomains, CaaIssuerKind IssuerKind, IReadOnlyList<CaaRelevantSet> Sets,
    IReadOnlyList<Finding> Findings, int SkippedNames)
{
    /// <summary>Gets the findings about the check as a whole, followed by the findings of each set.</summary>
    public IEnumerable<Finding> AllFindings => Findings.Concat(Sets.SelectMany(s => s.Findings));

    /// <summary>Gets the highest severity among all findings (Ok when there are none).</summary>
    public Severity Severity => AllFindings.Select(f => f.Severity).DefaultIfEmpty(Severity.Ok).Max();
}

/// <summary>
/// Checks the CAA records (RFC 8659) that apply to a certificate's DNS names, and whether they allow the CA that issued
/// it. CAA is only checked when a certificate is issued, so a CA that isn't allowed means the next issuance or renewal
/// from it will be refused, not that the certificate in use is invalid.
/// </summary>
/// <param name="resolver">The resolver that answers the CAA queries.</param>
/// <param name="identifiers">CCADB's CAA identifiers, or null when the list is not loaded.</param>
public sealed partial class CaaChecker(IDnsResolver resolver, CaaIdentifierList? identifiers)
{
    /// <summary>
    /// The most names checked per certificate; certificates with hundreds of names would otherwise take long.
    /// </summary>
    public const int MaxNames = 50;

    /// <summary>The most CAA queries in flight at the same time.</summary>
    public const int MaxConcurrentQueries = 8;

    /// <summary>
    /// Property tags defined by RFC 8659 and later RFCs; a critical property with any other tag forbids issuance.
    /// </summary>
    private static readonly HashSet<string> KnownTags = new(StringComparer.OrdinalIgnoreCase)
    {
        "issue", "issuewild", "iodef", "issuemail", "issuevmc", "contactemail", "contactphone",
    };

    /// <summary>
    /// Formats a CAA record in zone-file form, e.g. <c>0 issue "letsencrypt.org"</c>, with backslashes and quotes in
    /// the value escaped.
    /// </summary>
    /// <param name="property">The CAA property to format.</param>
    /// <returns>The flags, tag and quoted value, separated by spaces.</returns>
    public static string Format(CaaProperty property) =>
        $"{property.Flags} {property.Tag} \"{property.Value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal)}\"";

    /// <summary>
    /// Checks the CAA records for the DNS names of the end-entity certificate of <paramref name="analysis"/> (from a
    /// scan or a verified chain). Names that share a relevant CAA set are judged together, and at most
    /// <see cref="MaxNames"/> names are checked.
    /// </summary>
    /// <param name="analysis">The chain analysis whose end-entity certificate is checked.</param>
    /// <param name="cancellationToken">Cancels the CAA queries.</param>
    /// <returns>
    /// The report; for a certificate from a private CA, a report with no sets and a single finding saying CAA doesn't
    /// apply.
    /// </returns>
    /// <exception cref="OperationCanceledException">The check was cancelled.</exception>
    public async Task<CaaReport> CheckAsync(ChainAnalysis analysis, CancellationToken cancellationToken = default)
    {
        if (analysis.EndEntity is not { } leaf)
        {
            return new CaaReport("unknown", [], CaaIssuerKind.NotInList, [], [], 0);
        }

        var issuerCertificate = analysis.Chain.Count > 1 ? analysis.Chain[1].Certificate : null;
        var (kind, issuerName, issuerDomains) = Issuer(leaf, issuerCertificate, analysis);
        if (kind == CaaIssuerKind.PrivateCa)
        {
            return new CaaReport(issuerName, [], kind, [],
            [
                new Finding(Severity.Info, FindingCode.CaaPrivateCa, "CAA doesn't apply: private CA",
                    $"The certificate was issued by {issuerName}, which doesn't lead to a public root. CAA records only restrict public CAs, " +
                    "so they don't affect this certificate. They would apply if you moved these names to a public CA."),
            ], 0);
        }

        var names = leaf.DnsNames.Select(DnsNames.Trim).Where(n => n.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        var checkedNames = names.Take(MaxNames).ToList();
        var findings = new List<Finding>();
        if (names.Count > MaxNames)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.CaaNamesSkipped, $"{names.Count - MaxNames} names not checked for CAA",
                $"The certificate has {names.Count} DNS names; only the first {MaxNames} are checked, to keep the check's time bounded."));
        }

        using var gate = new SemaphoreSlim(MaxConcurrentQueries);
        var cache = new Dictionary<string, Task<DnsResponse>>(StringComparer.Ordinal);
        var lookups = checkedNames.Select(name => FindRelevantAsync(name.StartsWith("*.", StringComparison.Ordinal) ? name[2..] : name, cache, gate, cancellationToken)).ToList();
        var relevant = await Task.WhenAll(lookups).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        var issuer = new IssuerInfo(kind, issuerName, issuerDomains);
        var sets = checkedNames.Zip(relevant)
            .GroupBy(p => p.Second.Key, StringComparer.Ordinal)
            .Select(g => Evaluate(g.First().Second, g.Select(p => p.First).ToList(), issuer))
            .ToList();
        return new CaaReport(issuerName, issuerDomains, kind, sets, findings, Math.Max(0, names.Count - MaxNames));
    }

    /// <summary>
    /// Identifies the issuing CA: its display name and, from CCADB (looked up by the leaf's authority key identifier or
    /// the issuer's subject key identifier), its CAA domain names. A self-signed leaf, or a chain to a root outside the
    /// public root list, is a private CA.
    /// </summary>
    private (CaaIssuerKind Kind, string Name, IReadOnlyList<string> Domains) Issuer(CertificateInfo leaf, CertificateInfo? issuer, ChainAnalysis analysis)
    {
        var name = issuer?.Organization is { } organization && !string.Equals(organization, leaf.IssuerDisplayName, StringComparison.Ordinal)
            ? $"{organization} ({leaf.IssuerDisplayName})"
            : leaf.IssuerDisplayName;
        if (leaf.IsSelfSigned)
        {
            return (CaaIssuerKind.PrivateCa, $"{name} (self-signed)", []);
        }

        var entry = identifiers?.FindByKeyId(leaf.AuthorityKeyIdentifier) ?? identifiers?.FindByKeyId(issuer?.SubjectKeyIdentifier);
        if (entry is not null)
        {
            return (entry.Domains.Count > 0 ? CaaIssuerKind.Known : CaaIssuerKind.NoDomainsListed, name, entry.Domains);
        }

        var root = analysis.Chain.LastOrDefault(e => e.Role == ChainRole.Root);
        if (root?.InPublicRootList == false)
        {
            return (CaaIssuerKind.PrivateCa, name, []);
        }

        return (identifiers is null ? CaaIssuerKind.ListUnavailable : CaaIssuerKind.NotInList, name, []);
    }

    /// <summary>
    /// Finds the relevant CAA set for a name (RFC 8659 §3): the first non-empty CAA set when climbing from the name
    /// through its parents to the top-level domain. The climb stops at the first failed lookup.
    /// </summary>
    private async Task<Relevant> FindRelevantAsync(string name, Dictionary<string, Task<DnsResponse>> cache, SemaphoreSlim gate,
        CancellationToken cancellationToken)
    {
        var current = name;
        while (true)
        {
            DnsResponse response;
            try
            {
                response = await QueryAsync(current, cache, gate, cancellationToken).ConfigureAwait(false);
            }
            catch (DnsInputException ex)
            {
                return new Relevant(current, [], null, ex.Message);
            }

            if (response.Status is not (DnsResponseStatus.NoError or DnsResponseStatus.NameError))
            {
                return new Relevant(current, [], null, response.Responded ? $"{response.Describe()} from {response.Server}" : response.Describe());
            }

            var records = response.AnswersOf(DnsRecordType.CAA).Where(r => r.Caa is not null).ToList();
            if (records.Count > 0)
            {
                var at = records[0].Name;
                return new Relevant(current, records.Select(r => r.Caa!).ToList(), DnsNames.Equal(at, current) ? null : at, null);
            }

            // No CAA records here, or at the alias target when this name is an alias: the climb continues from this
            // name's parent, not the target's (RFC 8659 §3).
            var dot = current.IndexOf('.', StringComparison.Ordinal);
            if (dot < 0)
            {
                return new Relevant(current, [], null, null);
            }

            current = current[(dot + 1)..];
        }
    }

    /// <summary>
    /// Queries the CAA records of a name once per check: concurrent lookups of the same name share one query (through
    /// <paramref name="cache"/>), and <paramref name="gate"/> limits how many queries run at a time.
    /// </summary>
    private async Task<DnsResponse> QueryAsync(string name, Dictionary<string, Task<DnsResponse>> cache, SemaphoreSlim gate, CancellationToken cancellationToken)
    {
        Task<DnsResponse> query;
        lock (cache)
        {
            if (!cache.TryGetValue(name, out query!))
            {
                query = Run();
                cache[name] = query;
            }
        }

        return await query.ConfigureAwait(false);

        async Task<DnsResponse> Run()
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await resolver.QueryAsync(name, DnsRecordType.CAA, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
            }
        }
    }

    /// <summary>Judges one relevant set for the certificate names it applies to and builds its findings.</summary>
    private static CaaRelevantSet Evaluate(Relevant relevant, List<string> names, IssuerInfo issuer)
    {
        var findings = new List<Finding>();
        var at = relevant.ViaCname is null ? relevant.Owner : $"{relevant.Owner} (alias of {relevant.ViaCname})";
        if (relevant.Failure is { } failure)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.CaaLookupFailed, $"CAA lookup failed for {relevant.Owner}",
                $"{failure}. Names affected: {List(names)}. A CA that can't read the CAA records retries, and may refuse to issue; " +
                "for a DNSSEC-signed zone the CA/Browser Forum Baseline Requirements don't let it treat the failure as permission. " +
                "Check that the zone's name servers answer CAA queries (some old or broken servers fail on record types they don't know)."));
            return new CaaRelevantSet(relevant.Owner, [], names, null, failure, findings);
        }

        if (relevant.Records.Count == 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.CaaNone, $"No CAA records for {List(names)}",
                "No CAA records at these names or their parent domains: any public CA may issue certificates for them. " +
                "Publishing CAA records limits issuance to the CAs you use."));
            return new CaaRelevantSet(relevant.Owner, [], names, null, null, findings);
        }

        var properties = relevant.Records.Select(r => (Record: r, Parsed: Parse(r))).ToList();
        foreach (var malformed in properties.Where(p => p.Parsed is { Malformed: true }))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.CaaMalformed, $"Malformed CAA property at {relevant.Owner}",
                $"{Format(malformed.Record)}: the value doesn't follow the syntax of RFC 8659. CAs treat a property they can't parse as one that names no CA. " +
                "The value must be the CA's domain name, optionally followed by \"; parameter=value\"."));
        }

        var criticalUnknown = relevant.Records.Where(r => r.IsCritical && !KnownTags.Contains(r.Tag)).ToList();
        if (criticalUnknown.Count > 0)
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.CaaNoIssuance, $"No CA may issue for {List(names)}",
                $"CAA at {at} has a property marked critical (flag 128) that CAs don't know: {string.Join(", ", criticalUnknown.Select(Format))}. " +
                "A CA must refuse to issue when it finds an unknown critical property, so every renewal will be refused. Remove the record " +
                "or clear its critical flag."));
            return new CaaRelevantSet(relevant.Owner, relevant.Records, names, relevant.ViaCname, null, findings);
        }

        // Wildcard names use issuewild when the set has any, otherwise issue like the other names (RFC 8659 §4.3).
        // Names that use the same properties get the same answer, so they are judged together.
        var hasIssuewild = properties.Any(p => Is(p.Record, "issuewild"));
        foreach (var group in names.GroupBy(n => hasIssuewild && n.StartsWith("*.", StringComparison.Ordinal) ? "issuewild" : "issue"))
        {
            var tag = group.Key;
            var groupNames = group.ToList();
            var forWildcards = tag == "issuewild" ? " for wildcard certificates" : string.Empty;
            var applicable = properties.Where(p => Is(p.Record, tag)).ToList();
            if (applicable.Count == 0)
            {
                var none = groupNames.Any(n => n.StartsWith("*.", StringComparison.Ordinal)) ? "issue or issuewild" : "issue";
                findings.Add(new Finding(Severity.Info, FindingCode.CaaNone, $"CAA at {relevant.Owner} doesn't restrict issuance for {List(groupNames)}",
                    $"The CAA records at {at} have no {none} property, so any public CA may issue for these names."));
                continue;
            }

            var allowed = applicable.Where(p => p.Parsed is { Domain: not null, Malformed: false }).ToList();
            var allowedDomains = allowed.Select(p => p.Parsed!.Domain!).Distinct(StringComparer.Ordinal).ToList();
            if (allowedDomains.Count == 0)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.CaaNoIssuance, $"No CA may issue{forWildcards} for {List(groupNames)}",
                    $"Every {tag} property at {at} names no valid CA ({string.Join(", ", applicable.Select(p => Format(p.Record)))}), " +
                    $"so every CA must refuse to issue {(tag == "issuewild" ? "wildcard certificates" : "certificates")} for these names. " +
                    "If that is intended, nothing to do; otherwise add the CA's domain name."));
                continue;
            }

            if (issuer.Kind != CaaIssuerKind.Known)
            {
                findings.Add(new Finding(Severity.Info, FindingCode.CaaIssuerUnknown,
                    $"CAA at {relevant.Owner} allows only {string.Join(", ", allowedDomains)}{forWildcards}",
                    $"For {List(groupNames)} ({tag}). CertCheck can't tell whether {issuer.Name} is one of them: {UnknownReason(issuer)}"));
                continue;
            }

            var matched = allowed.Where(p => issuer.Domains.Contains(p.Parsed!.Domain!, StringComparer.Ordinal)).ToList();
            if (matched.Count == 0)
            {
                var suggestion = issuer.Domains.FirstOrDefault(d => !d.StartsWith("www.", StringComparison.Ordinal)) ?? issuer.Domains[0];
                findings.Add(new Finding(Severity.Warning, FindingCode.CaaNotAuthorized, $"CAA at {relevant.Owner} doesn't allow {issuer.Name}{forWildcards}",
                    $"Renewals and new certificates from {issuer.Name} for {List(groupNames)} will be refused. CAA at {at} ({tag}) allows " +
                    $"{string.Join(", ", allowedDomains)}; {issuer.Name} uses {string.Join(", ", issuer.Domains)} (CCADB). To keep using this CA, add " +
                    $"{relevant.Owner}. CAA 0 {tag} \"{suggestion}\". The certificate in use stays valid: CAA is only checked when a CA issues."));
                continue;
            }

            findings.Add(new Finding(Severity.Ok, FindingCode.CaaAuthorized, $"CAA at {relevant.Owner} allows {issuer.Name}{forWildcards}",
                $"For {List(groupNames)}: {tag} \"{matched[0].Parsed!.Domain}\" is one of {issuer.Name}'s CAA domains (CCADB)."));
            foreach (var limited in matched.Where(p => p.Parsed!.Parameters.Count > 0))
            {
                findings.Add(new Finding(Severity.Info, FindingCode.CaaParameters, $"Issuance by {issuer.Name} is further limited at {relevant.Owner}",
                    $"{Format(limited.Record)}: {string.Join("; ", limited.Parsed!.Parameters)}. CertCheck can't verify these: renewals must come " +
                    "from that CA account (accounturi) and use the listed validation methods (validationmethods)."));
            }
        }

        return new CaaRelevantSet(relevant.Owner, relevant.Records, names, relevant.ViaCname, null, findings);
    }

    /// <summary>Explains why CertCheck can't tell whether the issuing CA is one of the CAs a CAA set allows.</summary>
    private static string UnknownReason(IssuerInfo issuer) => issuer.Kind switch
    {
        CaaIssuerKind.NoDomainsListed => "CCADB lists no CAA domain names for this CA.",
        CaaIssuerKind.ListUnavailable => "CCADB's list of CAA identifiers isn't loaded (it is downloaded in the background at start; check the engine box in the sidebar).",
        _ => "the CA that issued it isn't in CCADB's list of CAA identifiers. If the CA is new, the list (refreshed weekly) may not have it yet.",
    };

    /// <summary>Returns whether a property has the given tag, ignoring case.</summary>
    private static bool Is(CaaProperty property, string tag) => property.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Parses an issue or issuewild value (RFC 8659 §4.2) into the CA's domain name and its parameters. A dot after the
    /// domain name is accepted, though the syntax has none.
    /// </summary>
    /// <param name="property">The CAA property to parse.</param>
    /// <returns>The parsed value, or null when the property is not an issue or issuewild property.</returns>
    internal static IssueValue? Parse(CaaProperty property)
    {
        if (!Is(property, "issue") && !Is(property, "issuewild"))
        {
            return null;
        }

        var semicolon = property.Value.IndexOf(';', StringComparison.Ordinal);
        var domain = (semicolon < 0 ? property.Value : property.Value[..semicolon]).Trim(' ', '\t').TrimEnd('.').ToLowerInvariant();
        var rest = semicolon < 0 ? string.Empty : property.Value[(semicolon + 1)..].Trim(' ', '\t');

        // "ca.example;" is valid, but a semicolon after the last parameter isn't: it leaves an empty one.
        var parameters = rest.Length == 0 ? [] : rest.Split(';').Select(p => p.Trim(' ', '\t')).ToList();
        var malformed = (domain.Length > 0 && !IssuerDomainName().IsMatch(domain)) || !parameters.All(p => IssueParameter().IsMatch(p));
        return new IssueValue(domain.Length == 0 ? null : domain, parameters, malformed);
    }

    /// <summary>
    /// Lists names for a message: all of them up to four, otherwise the first three and how many more.
    /// </summary>
    private static string List(IReadOnlyList<string> names) => names.Count <= 4
        ? string.Join(", ", names)
        : $"{string.Join(", ", names.Take(3))} and {names.Count - 3} more";

    /// <summary>
    /// Matches a valid issuer domain name: dot-separated labels of lower-case letters, digits and inner hyphens.
    /// </summary>
    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\z")]
    private static partial Regex IssuerDomainName();

    /// <summary>
    /// Matches a valid parameter, <c>tag=value</c>: a tag of letters, digits and inner hyphens, and a value of printable
    /// ASCII characters without spaces and semicolons (possibly empty), with optional white space around the equals sign.
    /// </summary>
    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?[ \t]*=[ \t]*[\x21-\x3A\x3C-\x7E]*\z")]
    private static partial Regex IssueParameter();

    /// <summary>A parsed issue or issuewild property value.</summary>
    /// <param name="Domain">The CA's domain name, or null for an empty value (no CA).</param>
    /// <param name="Parameters">The <c>tag=value</c> parameters, as published.</param>
    /// <param name="Malformed">A value indicating whether the value doesn't follow the syntax of RFC 8659.</param>
    internal sealed record IssueValue(string? Domain, IReadOnlyList<string> Parameters, bool Malformed);

    /// <summary>
    /// The issuing CA as identified for the check: how it was found, its display name and its CAA domains.
    /// </summary>
    private sealed record IssuerInfo(CaaIssuerKind Kind, string Name, IReadOnlyList<string> Domains);

    /// <summary>
    /// The relevant CAA set found for one name: the name the climb stopped at, its records and alias target, or why the
    /// lookup failed.
    /// </summary>
    private sealed record Relevant(string Owner, IReadOnlyList<CaaProperty> Records, string? ViaCname, string? Failure)
    {
        /// <summary>Gets the grouping key: names with the same key share one relevant set.</summary>
        public string Key => $"{Owner}|{Failure}";
    }
}
