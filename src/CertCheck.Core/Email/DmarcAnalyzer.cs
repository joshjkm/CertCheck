using System.Globalization;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Email;

/// <summary>
/// Checks a domain's DMARC policy (RFC 7489): finds the policy at <c>_dmarc.&lt;domain&gt;</c> (or inherited from its
/// Organizational Domain), checks its tags, and verifies that external report addresses have authorized receiving
/// reports.
/// </summary>
/// <param name="resolver">Resolves the DMARC records.</param>
/// <param name="publicSuffixes">
/// The Public Suffix List that determines Organizational Domains, or null for the built-in copy.
/// </param>
public sealed class DmarcAnalyzer(IDnsResolver resolver, PublicSuffixList? publicSuffixes = null)
{
    /// <summary>The Public Suffix List that determines Organizational Domains.</summary>
    private readonly PublicSuffixList _publicSuffixes = publicSuffixes ?? PublicSuffixList.BuiltIn;

    /// <summary>The tags receivers know; any other tag is reported as unknown.</summary>
    private static readonly HashSet<string> KnownTags = ["v", "p", "sp", "np", "rua", "ruf", "adkim", "aspf", "pct", "fo", "rf", "ri", "psd", "t"];

    /// <summary>
    /// The most report destinations in other domains whose authorization is looked up, which bounds the check's time.
    /// </summary>
    public const int MaxReportDestinations = 20;

    /// <summary>Finds and checks the DMARC policy that applies to a domain.</summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="cancellationToken">Cancels the lookups.</param>
    /// <returns>The DMARC section of the report.</returns>
    public async Task<EmailCheckSection> AnalyzeAsync(string domain, CancellationToken cancellationToken)
    {
        var section = new EmailCheckSection
        {
            Title = "DMARC",
            Purpose = "What receivers do with mail that fails SPF and DKIM",
            QueriedName = $"_dmarc.{domain} (TXT)",
            Summary = "Not checked",
            Findings = [],
        };

        // RFC 7489 §6.6.3: receivers look up the policy at the domain itself and, when it has none, at its
        // Organizational Domain (its public suffix plus one label, RFC 7489 §3.2), never at the names in between.
        var organizational = _publicSuffixes.OrganizationalDomain(domain);
        List<string> candidates = organizational is null || DnsNames.Equal(organizational, domain) ? [domain] : [domain, organizational];
        string? foundAt = null;
        List<string> records = [];
        IReadOnlyList<string> unusable = [];
        for (var i = 0; i < candidates.Count; i++)
        {
            var candidate = candidates[i];
            var response = await resolver.QueryAsync($"_dmarc.{candidate}", DnsRecordType.TXT, cancellationToken).ConfigureAwait(false);
            if (EmailChecker.LookupFailure(response, "DMARC") is { } failure)
            {
                return section with { Summary = "Lookup failed", Findings = [failure] };
            }

            var txt = response.TxtStrings();
            var dmarc = txt.Where(IsDmarcRecord).ToList();
            if (dmarc.Count > 0)
            {
                foundAt = candidate;
                records = dmarc;
                break;
            }

            if (i == 0)
            {
                // Receivers discard other TXT records (e.g. from a wildcard) and go on to the Organizational Domain.
                unusable = txt.ToList();
            }
        }

        if (foundAt is null && unusable.Count > 0)
        {
            return section with
            {
                Summary = "Invalid",
                Records = unusable,
                Findings =
                [
                    new Finding(Severity.Error, FindingCode.DmarcSyntaxError, "DMARC record doesn't start with v=DMARC1",
                        $"_dmarc.{domain} has a TXT record, but receivers only use one that starts with \"v=DMARC1;\". It is ignored."),
                ],
            };
        }

        if (foundAt is null)
        {
            return section with
            {
                QueriedName = $"{string.Join(", ", candidates.Select(c => $"_dmarc.{c}"))} (TXT)",
                Summary = "Not found",
                Findings =
                [
                    new Finding(Severity.Warning, FindingCode.DmarcMissing, "No DMARC record",
                        $"Without DMARC, receivers decide on their own what to do with mail that fails SPF and DKIM, and you get no reports about who sends " +
                        $"as @{domain}. Large mailbox providers require DMARC from bulk senders. Start with a TXT record at _dmarc.{domain}: " +
                        $"\"v=DMARC1; p=none; rua=mailto:dmarc-reports@{domain}\", then move to p=quarantine or p=reject once the reports look clean."),
                ],
            };
        }

        var inherited = !DnsNames.Equal(foundAt, domain);
        section = section with { QueriedName = $"_dmarc.{foundAt} (TXT){(inherited ? $", inherited by {domain}" : string.Empty)}", Records = records };
        if (records.Count > 1)
        {
            return section with
            {
                Summary = $"{records.Count} records",
                Findings =
                [
                    new Finding(Severity.Error, FindingCode.DmarcMultiple, $"{records.Count} DMARC records",
                        $"_dmarc.{foundAt} must have exactly one DMARC record; with more, receivers ignore DMARC for the domain. Delete all but one."),
                ],
            };
        }

        var findings = new List<Finding>();
        var record = records[0];
        var (tags, invalid) = TagList.Parse(record);
        if (!record.TrimStart().StartsWith('v') || tags.FirstOrDefault() is not { Key: "v", Value: { } version } || !version.StartsWith("DMARC1", StringComparison.Ordinal))
        {
            findings.Add(new Finding(Severity.Warning, FindingCode.DmarcSyntaxError, "Version tag should be exactly \"v=DMARC1\"",
                "The record must begin with v=DMARC1 (upper-case DMARC). Some receivers ignore other spellings."));
        }

        foreach (var part in invalid)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, $"Invalid part \"{part}\"", "Each part of a DMARC record must be tag=value, separated by semicolons."));
        }

        foreach (var unknown in tags.Select(t => t.Key).Where(k => !KnownTags.Contains(k)).Distinct())
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DmarcUnknownTag, $"Unknown tag \"{unknown}\"", "Receivers ignore tags they don't know. Check for a typo."));
        }

        var policy = tags.Get("p")?.ToLowerInvariant();
        var subdomainPolicy = tags.Get("sp")?.ToLowerInvariant();
        var nonexistentPolicy = tags.Get("np")?.ToLowerInvariant();
        var details = new List<ReportRow>();
        var rua = Addresses(tags.Get("rua"));
        var ruf = Addresses(tags.Get("ruf"));

        // RFC 7489 §6.6.3 (and RFC 9989 §4.10.1, which adds np=): with an invalid policy tag, whichever it is, receivers
        // don't apply the others either. They act as if the policy were none, or without rua= ignore the record.
        var invalidPolicy = !IsPolicy(policy) || (subdomainPolicy is not null && !IsPolicy(subdomainPolicy)) || (nonexistentPolicy is not null && !IsPolicy(nonexistentPolicy));
        var effective = invalidPolicy ? null : inherited ? subdomainPolicy ?? policy : policy;
        var consequence = rua.Any(IsReportUri)
            ? "Receivers then treat the whole record as p=none: mail that fails DMARC is delivered normally."
            : "Receivers then ignore the whole record, since it has no valid rua= either: DMARC doesn't protect the domain.";

        if (policy is null)
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, "No policy (p=)",
                $"The p= tag is required (p=none, p=quarantine or p=reject). {consequence}"));
        }
        else if (!IsPolicy(policy))
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, $"Invalid policy p={policy}", $"p= must be none, quarantine or reject. {consequence}"));
        }

        if (subdomainPolicy is not null && !IsPolicy(subdomainPolicy))
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, $"Invalid subdomain policy sp={subdomainPolicy}",
                $"sp= must be none, quarantine or reject. {consequence}"));
        }

        if (nonexistentPolicy is not null && !IsPolicy(nonexistentPolicy))
        {
            findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, $"Invalid policy for nonexistent subdomains np={nonexistentPolicy}",
                $"np= must be none, quarantine or reject. {consequence} Receivers that don't know np= (added by RFC 9989) ignore only this tag."));
        }

        details.Add(new ReportRow("Policy", Describe(policy)));
        if (subdomainPolicy is not null || inherited)
        {
            details.Add(new ReportRow("Subdomain policy", subdomainPolicy is null ? $"{Describe(policy)} (same as p=)" : Describe(subdomainPolicy)));
        }

        if (inherited)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DmarcInherited, $"Policy inherited from {foundAt}",
                $"{domain} has no DMARC record of its own, so receivers use {foundAt}'s record" +
                (invalidPolicy ? ", which has an invalid policy." : $" and its subdomain policy: {Describe(effective)}.")));
        }

        // Test mode lowers the policy by one level (RFC 9989 §4.7); older receivers don't know the tag. It has no effect on none.
        var testMode = effective is "quarantine" or "reject" && string.Equals(tags.Get("t"), "y", StringComparison.OrdinalIgnoreCase);
        switch (effective)
        {
            case "quarantine" or "reject" when testMode:
                findings.Add(new Finding(Severity.Warning, FindingCode.DmarcPartial, $"Test mode: p={effective} isn't fully applied (t=y)",
                    $"Receivers that follow RFC 9989 treat mail that fails DMARC as if the policy were {(effective == "reject" ? "quarantine" : "none")}; older ones ignore t= and apply {effective}. " +
                    "Remove t=y once you're confident."));
                break;
            case "none":
                findings.Add(new Finding(Severity.Warning, FindingCode.DmarcPolicyNone, "Policy is p=none (monitoring only)",
                    "Mail that fails DMARC is still delivered normally; the record only produces reports. Once the reports show that all legitimate mail " +
                    "passes SPF or DKIM, change to p=quarantine and then p=reject."));
                break;
            case "quarantine" or "reject":
                findings.Add(new Finding(Severity.Ok, FindingCode.DmarcPolicyEnforced, $"Policy is enforced: p={effective}",
                    effective == "reject"
                        ? "Receivers reject mail that fails DMARC, which stops direct spoofing of the domain."
                        : "Receivers deliver mail that fails DMARC to the spam / junk folder."));
                break;
        }

        if (!inherited && effective is "quarantine" or "reject" && subdomainPolicy == "none")
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DmarcSubdomainWeaker, "Subdomains are only monitored (sp=none)",
                $"Mail from subdomains of {domain} that fails DMARC is still delivered. Spoofers can use made-up subdomains; consider sp=quarantine or sp=reject."));
        }

        var pctText = tags.Get("pct");
        if (pctText is not null)
        {
            if (!int.TryParse(pctText, NumberStyles.None, CultureInfo.InvariantCulture, out var pct) || pct > 100)
            {
                findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, $"Invalid pct={pctText}", "pct= must be a number from 0 to 100."));
            }
            else if (pct < 100 && effective is "quarantine" or "reject")
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DmarcPartial, $"Policy applies to only {pct}% of failing mail (pct={pct})",
                    $"The rest is treated as {(effective == "reject" ? "p=quarantine" : "p=none")} (RFC 7489 §6.6.4). Use pct=100 (or remove pct) once you're confident."));
                details.Add(new ReportRow("Applied to", $"{pct}% of failing mail"));
            }
        }

        foreach (var (tag, label) in new[] { ("adkim", "DKIM alignment"), ("aspf", "SPF alignment") })
        {
            var value = tags.Get(tag)?.ToLowerInvariant();
            if (value is not null and not ("r" or "s"))
            {
                findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, $"Invalid {tag}={value}", $"{tag}= must be r (relaxed) or s (strict)."));
            }

            details.Add(new ReportRow(label, value == "s" ? "Strict" : "Relaxed"));
        }

        details.Add(new ReportRow("Aggregate reports (rua)", rua.Count == 0 ? "Not requested" : string.Join(", ", rua), rua.Count > 0));
        if (ruf.Count > 0)
        {
            details.Add(new ReportRow("Failure reports (ruf)", string.Join(", ", ruf), true));
        }

        if (rua.Count == 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.DmarcNoReports, "No aggregate reports requested (rua=)",
                $"Reports show which servers send mail as @{domain} and whether it passes. Add rua=mailto:<address> to receive them."));
        }

        findings.AddRange(await CheckReportAuthorizationAsync(foundAt, rua.Concat(ruf).ToList(), cancellationToken).ConfigureAwait(false));

        return section with
        {
            Summary = effective is null ? "Invalid" : inherited ? $"inherited · {effective}" : $"p={policy}",
            Details = details,
            Findings = findings,
        };
    }

    /// <summary>
    /// Returns whether a TXT string is a DMARC record: it starts with <c>v=DMARC1</c>, with or without spaces around the
    /// equals sign, in any case.
    /// </summary>
    private static bool IsDmarcRecord(string text)
    {
        var parts = text.Split('=', 2);
        return parts.Length == 2 && parts[0].Trim().Equals("v", StringComparison.OrdinalIgnoreCase) &&
               parts[1].TrimStart().StartsWith("DMARC1", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Returns whether a value is one that <c>p=</c>, <c>sp=</c> and <c>np=</c> may have.</summary>
    private static bool IsPolicy(string? value) => value is "none" or "quarantine" or "reject";

    /// <summary>Returns whether a report address is a valid URI, whatever its scheme, ignoring its size limit.</summary>
    private static bool IsReportUri(string text)
    {
        var uri = text.Split('!')[0];
        return uri.Contains(':') && Uri.TryCreate(uri, UriKind.Absolute, out var parsed) && (parsed.Scheme != Uri.UriSchemeMailto || uri.Contains('@'));
    }

    /// <summary>Describes a policy value for the report, e.g. <c>quarantine (spam folder)</c>.</summary>
    private static string Describe(string? policy) => policy switch
    {
        "none" => "none (monitor only)",
        "quarantine" => "quarantine (spam folder)",
        "reject" => "reject",
        null => "not set",
        _ => policy,
    };

    /// <summary>Splits a <c>rua=</c> or <c>ruf=</c> value into its report URIs.</summary>
    private static List<string> Addresses(string? value) =>
        string.IsNullOrWhiteSpace(value) ? [] : value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    /// <summary>
    /// Checks the report URIs: each must be a <c>mailto:</c> address, and a destination in another Organizational
    /// Domain than the policy domain must authorize receiving its reports with a <c>v=DMARC1</c> TXT record at
    /// <c>&lt;policy domain&gt;._report._dmarc.&lt;destination&gt;</c> (RFC 7489 §7.1).
    /// </summary>
    private async Task<List<Finding>> CheckReportAuthorizationAsync(string policyDomain, List<string> uris, CancellationToken cancellationToken)
    {
        var findings = new List<Finding>();
        var destinations = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var skipped = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var uri in uris)
        {
            if (!uri.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DmarcSyntaxError, $"Report address \"{uri}\" is not mailto:",
                    "Receivers only send DMARC reports to mailto: addresses."));
                continue;
            }

            // In mailto:name@example.com?subject=…!10m, neither the size limit (RFC 7489 §6.4) nor the header fields
            // (RFC 6068) are part of the address.
            var address = Uri.UnescapeDataString(uri[7..].Split(['!', '?'])[0]);
            var at = address.LastIndexOf('@');
            if (at <= 0 || at == address.Length - 1)
            {
                findings.Add(new Finding(Severity.Error, FindingCode.DmarcSyntaxError, $"Invalid report address \"{uri}\"", "Use mailto:name@example.com."));
                continue;
            }

            var destination = address[(at + 1)..].Trim().TrimEnd('.').ToLowerInvariant();
            // Reports to an address in the same Organizational Domain, e.g. from mail.example.com to
            // reports.example.com, need no authorization.
            if (_publicSuffixes.SameOrganization(destination, policyDomain) || destinations.ContainsKey(destination))
            {
                continue;
            }

            if (destinations.Count >= MaxReportDestinations)
            {
                skipped.Add(destination);
                continue;
            }

            try
            {
                destinations[destination] = DnsNames.Normalize($"{policyDomain}._report._dmarc.{destination}");
            }
            catch (DnsInputException)
            {
                findings.Add(new Finding(Severity.Warning, FindingCode.DmarcSyntaxError, $"Report address \"{uri}\" can't be checked",
                    $"\"{destination}\" isn't a valid domain name, so whether it accepts reports for {policyDomain} can't be looked up, and receivers are likely to drop " +
                    "the reports. Use mailto:name@example.com."));
            }
        }

        foreach (var (destination, name) in destinations)
        {
            var response = await resolver.QueryAsync(name, DnsRecordType.TXT, cancellationToken).ConfigureAwait(false);
            if (!response.Responded || response.Status is not (DnsResponseStatus.NoError or DnsResponseStatus.NameError))
            {
                continue;
            }

            findings.Add(response.TxtStrings().Any(IsDmarcRecord)
                ? new Finding(Severity.Ok, FindingCode.DmarcReportsAuthorized, $"{destination} accepts reports for {policyDomain}",
                    $"Authorization record found at {name}.")
                : new Finding(Severity.Warning, FindingCode.DmarcReportsUnauthorized, $"Reports to {destination} won't be sent",
                    $"Report addresses in another organization's domain must authorize receiving reports for {policyDomain} with a TXT record \"v=DMARC1\" at {name}. " +
                    "Without it, receivers drop the reports. Report services normally publish this when you sign up; ask the provider."));
        }

        if (skipped.Count > 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.EmailLookupFailed, $"{skipped.Count} report {(skipped.Count == 1 ? "destination" : "destinations")} not checked",
                $"Only the first {MaxReportDestinations} other domains that reports go to are checked for authorization, to keep the check's time bounded. Not checked: {EmailChecker.NameSome(skipped)}."));
        }

        return findings;
    }
}
