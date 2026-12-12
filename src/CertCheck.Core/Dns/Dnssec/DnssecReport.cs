using System.Globalization;
using System.Text;

namespace CertCheck.Core.Dns.Dnssec;

/// <summary>Display texts for DNSSEC results, shared by the page and the plain-text report.</summary>
public static class DnssecReport
{
    /// <summary>Returns the display text for a DNSSEC status.</summary>
    /// <param name="status">The status.</param>
    /// <returns>The display text, e.g. "Not signed".</returns>
    public static string StatusText(DnssecStatus status) => status switch
    {
        DnssecStatus.Secure => "Secure",
        DnssecStatus.Insecure => "Not signed",
        DnssecStatus.Bogus => "Validation fails (bogus)",
        _ => "Not checked",
    };

    /// <summary>Returns the display name of a zone: its name, or ". (root)".</summary>
    /// <param name="zone">The zone.</param>
    /// <returns>The display name.</returns>
    public static string ZoneTitle(DnsName zone) => zone.IsRoot ? ". (root)" : zone.ToString();

    /// <summary>
    /// Turns a reason into a sentence: the first letter upper-cased (unless the text starts with a domain name) and a
    /// final period.
    /// </summary>
    /// <param name="text">The reason.</param>
    /// <returns>The sentence, or empty text when the reason is empty.</returns>
    public static string Sentence(string text)
    {
        var trimmed = text.Trim().TrimEnd('.');
        if (trimmed.Length == 0)
        {
            return trimmed;
        }

        var first = trimmed.Split(' ', 2)[0];
        var capitalized = first.Contains('.', StringComparison.Ordinal) ? trimmed : char.ToUpperInvariant(trimmed[0]) + trimmed[1..];
        return capitalized + ".";
    }

    /// <summary>
    /// Returns a one-line description of a DS record, e.g. "DS 12345 · ECDSAP256SHA256 · SHA-256 → matches key 12345".
    /// </summary>
    /// <param name="ds">The DS record and what it matches.</param>
    /// <returns>The description.</returns>
    public static string DsText(DsInfo ds)
    {
        var match = ds.MatchedKeyTag is { } tag ? $"matches key {tag.ToString(CultureInfo.InvariantCulture)}" : "matches no key";
        var support = ds.Supported ? string.Empty : " · not supported by validators";
        return string.Create(CultureInfo.InvariantCulture,
            $"DS {ds.Data.KeyTag} · {DnssecCrypto.AlgorithmName(ds.Data.Algorithm)} · {DnssecCrypto.DigestName(ds.Data.DigestType)} → {match}{support}");
    }

    /// <summary>
    /// Returns a one-line description of a DNSKEY, e.g. "Key 12345 · KSK · ECDSAP256SHA256 · 256 bits · DS matches ·
    /// signs the key set".
    /// </summary>
    /// <param name="key">The DNSKEY and what was found about it.</param>
    /// <returns>The description.</returns>
    public static string KeyText(KeyInfo key)
    {
        var parts = new List<string>
        {
            string.Create(CultureInfo.InvariantCulture, $"Key {key.Data.KeyTag}"),
            key.Role,
            DnssecCrypto.AlgorithmName(key.Data.Algorithm),
        };
        if (key.Bits > 0)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"{key.Bits} bits"));
        }

        if (key.MatchedByDs)
        {
            parts.Add("DS matches");
        }

        if (key.SignsKeySet)
        {
            parts.Add("signs the key set");
        }

        if (key.Data.IsRevoked)
        {
            parts.Add("revoked");
        }

        return string.Join(" · ", parts);
    }

    /// <summary>
    /// Returns a one-line description of a signature, e.g. "RRSIG A · key 12345 (ECDSAP256SHA256) · 2026-11-01 →
    /// 2026-12-31 · valid".
    /// </summary>
    /// <param name="signature">The signature and what checking it gave.</param>
    /// <returns>The description.</returns>
    public static string SignatureText(SignatureInfo signature) =>
        string.Create(CultureInfo.InvariantCulture,
            $"RRSIG {RrType.Name(signature.Data.TypeCovered)} · key {signature.Data.KeyTag} ({signature.AlgorithmName}) · {Date(signature.Inception)} → {Date(signature.Expiration)} · {StateText(signature.State)}");

    /// <summary>Returns the display text for a signature state.</summary>
    /// <param name="state">The state.</param>
    /// <returns>The display text, e.g. "expired".</returns>
    public static string StateText(SignatureState state) => state switch
    {
        SignatureState.Valid => "valid",
        SignatureState.BadSignature => "doesn't verify",
        SignatureState.Expired => "expired",
        SignatureState.NotYetValid => "not yet valid",
        SignatureState.KeyNotFound => "key not found",
        SignatureState.UnsupportedAlgorithm => "unsupported algorithm",
        _ => "doesn't match the records",
    };

    /// <summary>
    /// Returns a one-line description of NSEC3 parameters, e.g. "NSEC3 · 0 extra iterations · salt none".
    /// </summary>
    /// <param name="parameters">The NSEC3 parameters.</param>
    /// <returns>The description.</returns>
    public static string Nsec3Text(Nsec3ParamData parameters) =>
        string.Create(CultureInfo.InvariantCulture,
            $"NSEC3 · {parameters.Iterations} extra iterations · salt {(parameters.Salt.Length == 0 ? "none" : Convert.ToHexString(parameters.Salt))}");

    /// <summary>Returns a one-line description of what one name server address answered.</summary>
    /// <remarks>
    /// For example: "ns1.example.com (192.0.2.53) · UDP ✔ · TCP ✔ · authoritative · serial 2026112501 · keys 12345,
    /// 23456 · signatures valid until 2026-12-01".
    /// </remarks>
    /// <param name="server">The server's result.</param>
    /// <returns>The description.</returns>
    public static string ServerText(ServerResult server)
    {
        var parts = new List<string> { server.Label, $"UDP {(server.Udp ? "✔" : "✘")}", $"TCP {(server.Tcp ? "✔" : "✘")}" };
        if (server.Problem is { } problem)
        {
            parts.Add(problem);
            return string.Join(" · ", parts);
        }

        parts.Add("authoritative");
        if (server.SoaSerial is { } serial)
        {
            parts.Add(string.Create(CultureInfo.InvariantCulture, $"serial {serial}"));
        }

        if (server.KeyTags.Count > 0)
        {
            parts.Add($"keys {string.Join(", ", server.KeyTags)}");
        }

        if (server.Signatures is { } state)
        {
            parts.Add(state == SignatureState.Valid && server.SignaturesExpire is { } until ? $"signatures valid until {Date(until)}" : $"signatures {StateText(state)}");
        }

        return string.Join(" · ", parts);
    }

    /// <summary>Lists names separated by commas, or "(none found)".</summary>
    private static string Names(IReadOnlyList<DnsName> names) => names.Count == 0 ? "(none found)" : string.Join(", ", names);

    /// <summary>Formats a date as yyyy-MM-dd in UTC.</summary>
    private static string Date(DateTimeOffset date) => date.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

    /// <summary>Builds a plain-text version of the result, for tickets and e-mail.</summary>
    /// <param name="result">The DNSSEC result.</param>
    /// <returns>The report text.</returns>
    public static string ToText(DnssecResult result)
    {
        var text = new StringBuilder();
        text.AppendLine(CultureInfo.InvariantCulture, $"CertCheck DNSSEC check: {result.Name} {RrType.Name(result.Type)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Data from: {result.Source}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Result: {StatusText(result.Status)}. {Sentence(result.Reason)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Resolver AD flag: {(result.ResolverAuthenticated ? "set" : "not set")} (the resolver's own claim; CertCheck validates itself)");

        text.AppendLine().AppendLine("== Chain of trust ==");
        foreach (var zone in result.Chain)
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"{ZoneTitle(zone.Zone)}: {StatusText(zone.Status)}. {Sentence(zone.Reason)}");
            foreach (var line in zone.Ds.Select(DsText)
                         .Concat(zone.Keys.Select(KeyText))
                         .Concat(zone.DsSignatures.Concat(zone.KeySignatures).Select(SignatureText))
                         .Concat(zone.Cds.Concat(zone.Cdnskey).Select(r => r.ToString()))
                         .Concat(zone.Nsec3 is { } p ? [Nsec3Text(p)] : []))
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {line}");
            }
        }

        if (result.Answer.Count > 0)
        {
            text.AppendLine().AppendLine("== Answer ==");
            foreach (var rrset in result.Answer)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"{rrset.Owner} {RrType.Name(rrset.Type)}: {StatusText(rrset.Status)}. {Sentence(rrset.Reason)}");
                foreach (var record in rrset.Records)
                {
                    text.AppendLine(CultureInfo.InvariantCulture, $"  {record}");
                }

                foreach (var signature in rrset.Signatures)
                {
                    text.AppendLine(CultureInfo.InvariantCulture, $"  {SignatureText(signature)}");
                }
            }
        }

        if (result.Denial is { } denial)
        {
            text.AppendLine().AppendLine(CultureInfo.InvariantCulture, $"== {(denial.NameError ? "Name doesn't exist (NXDOMAIN)" : "No such records (NODATA)")} ==");
            text.AppendLine(CultureInfo.InvariantCulture, $"{StatusText(denial.Status)}. {Sentence(denial.Reason)}");
            foreach (var record in denial.Records.Where(r => r.Type != RrType.RRSIG))
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {record}");
            }

            foreach (var signature in denial.Signatures)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {SignatureText(signature)}");
            }
        }

        if (result.Servers is { } servers)
        {
            text.AppendLine().AppendLine(CultureInfo.InvariantCulture, $"== Name servers of {servers.Zone} ==");
            text.AppendLine(CultureInfo.InvariantCulture, $"Delegated by the parent: {Names(servers.ParentNameServers)}");
            text.AppendLine(CultureInfo.InvariantCulture, $"Listed by the zone: {Names(servers.ZoneNameServers)}");
            foreach (var server in servers.Servers)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"  {ServerText(server)}");
            }
        }

        text.AppendLine().AppendLine("== Findings ==");
        foreach (var finding in result.Findings.OrderByDescending(f => f.Severity))
        {
            text.AppendLine(CultureInfo.InvariantCulture, $"[{finding.Severity}] {finding.Title}");
        }

        return text.ToString();
    }
}
