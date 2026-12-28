using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Email;

/// <summary>A mail server from the MX records, with its addresses.</summary>
/// <param name="Preference">The MX preference; senders try lower values first.</param>
/// <param name="Host">The host the MX record names (or the IP address it wrongly names).</param>
/// <param name="Addresses">The host's IP addresses, as text; empty when it does not resolve.</param>
/// <param name="AliasOf">The name at the end of the host's CNAME chain, or null when the host is not an alias.</param>
public sealed record MailServer(int Preference, string Host, IReadOnlyList<string> Addresses, string? AliasOf);

/// <summary>
/// Checks the MX records (RFC 5321, RFC 7505): which servers receive mail for the domain and whether each resolves.
/// </summary>
/// <param name="resolver">Resolves the MX records and the hosts' addresses.</param>
public sealed class MxAnalyzer(IDnsResolver resolver)
{
    /// <summary>
    /// The most MX records whose hosts are checked, in preference order, which bounds the check's time.
    /// </summary>
    public const int MaxHosts = 32;

    /// <summary>
    /// MX host names of well-known mail services. A suffix that starts with a dot matches any name ending in it; any
    /// other matches only that exact name.
    /// </summary>
    private static readonly (string Suffix, string Provider)[] Providers =
    [
        (".mail.protection.outlook.com", "Microsoft 365"),
        (".mx.microsoft", "Microsoft 365"),
        ("aspmx.l.google.com", "Google Workspace"),
        (".aspmx.l.google.com", "Google Workspace"),
        ("smtp.google.com", "Google Workspace"),
        (".googlemail.com", "Google Workspace"),
        (".pphosted.com", "Proofpoint"),
        (".ppe-hosted.com", "Proofpoint Essentials"),
        (".mimecast.com", "Mimecast"),
        (".iphmx.com", "Cisco Secure Email"),
        (".barracudanetworks.com", "Barracuda"),
        (".messagelabs.com", "Symantec Email Security"),
        (".mx.cloudflare.net", "Cloudflare Email Routing"),
        (".zoho.com", "Zoho Mail"),
        (".secureserver.net", "GoDaddy"),
        (".amazonaws.com", "Amazon SES / WorkMail"),
    ];

    /// <summary>The result of the MX check.</summary>
    /// <param name="Section">The MX section of the report.</param>
    /// <param name="Servers">The mail servers checked (at most <see cref="MaxHosts"/>), in MX preference order.</param>
    /// <param name="Provider">The mail service of the first recognized MX host, or null when none is known.</param>
    /// <param name="DomainMissing">True when the domain does not exist (NXDOMAIN); the other checks are then
    /// skipped.</param>
    public sealed record Result(EmailCheckSection Section, IReadOnlyList<MailServer> Servers, string? Provider, bool DomainMissing);

    /// <summary>Returns the well-known mail service an MX host belongs to.</summary>
    /// <param name="host">The MX host name.</param>
    /// <returns>The service's name, e.g. <c>Microsoft 365</c>, or null when it is not a known one.</returns>
    public static string? ProviderFor(string host)
    {
        var name = DnsNames.Trim(host);
        return Providers.FirstOrDefault(p => p.Suffix.StartsWith('.') ? name.EndsWith(p.Suffix, StringComparison.Ordinal) : name == p.Suffix).Provider;
    }

    /// <summary>Looks up the domain's MX records and resolves each host's addresses.</summary>
    /// <param name="domain">The mail domain.</param>
    /// <param name="cancellationToken">Cancels the lookups.</param>
    /// <returns>The MX section of the report and the mail servers found.</returns>
    public async Task<Result> AnalyzeAsync(string domain, CancellationToken cancellationToken)
    {
        var section = new EmailCheckSection
        {
            Title = "MX",
            Purpose = "Which servers receive mail for the domain",
            QueriedName = $"{domain} (MX)",
            Summary = "Not checked",
            Findings = [],
        };

        var response = await resolver.QueryAsync(domain, DnsRecordType.MX, cancellationToken).ConfigureAwait(false);
        if (response.Status == DnsResponseStatus.NameError)
        {
            return new Result(section with
            {
                Summary = "Domain not found",
                Findings =
                [
                    response.MissingAliasTarget is { } target
                        ? new Finding(Severity.Error, FindingCode.EmailDomainNotFound, $"{domain} is an alias for {target}, which does not exist",
                            $"{response.Server} has a CNAME record for {domain}, but answered NXDOMAIN for the name it leads to, so {domain} can't receive mail or have mail records. " +
                            "Point the CNAME at a name that exists, or replace it with the domain's own records.")
                        : new Finding(Severity.Error, FindingCode.EmailDomainNotFound, $"{domain} does not exist",
                            $"{response.Server} answered NXDOMAIN: there are no DNS records at all for this name. Check the spelling."),
                ],
            }, [], null, true);
        }

        if (EmailChecker.LookupFailure(response, "MX") is { } failure)
        {
            return new Result(section with { Summary = "Lookup failed", Findings = [failure] }, [], null, false);
        }

        var mx = response.AnswersOf(DnsRecordType.MX).OrderBy(r => r.Preference).ThenBy(r => r.Target, StringComparer.Ordinal).ToList();
        var findings = new List<Finding>();
        if (mx.Count == 0)
        {
            var addresses = await resolver.ResolveAddressesAsync(domain, cancellationToken).ConfigureAwait(false);
            findings.Add(addresses.Addresses.Count > 0
                ? new Finding(Severity.Warning, FindingCode.MxImplicit, "No MX record; mail goes to the domain's own address",
                    $"Senders fall back to {domain}'s A/AAAA record ({string.Join(", ", addresses.Addresses)}) — usually a web server, not a mail server. " +
                    $"Publish MX records for your mail service, or a \"null MX\" (MX 0 .) if {domain} shouldn't receive mail.")
                : new Finding(Severity.Warning, FindingCode.MxMissing, "No MX record",
                    $"{domain} can't receive mail. If that's intended, publish a \"null MX\" (MX 0 .) so senders fail immediately instead of retrying (RFC 7505)."));
            return new Result(section with { Summary = "Not found", Findings = findings }, [], null, false);
        }

        var records = mx.Select(r => r.Data).ToList();
        if (mx.Any(r => string.IsNullOrEmpty(r.Target)))
        {
            findings.Add(mx.Count == 1
                ? new Finding(Severity.Info, FindingCode.NullMx, "Null MX: this domain does not accept mail",
                    "The domain publishes \"MX 0 .\" (RFC 7505), so senders reject mail to it immediately. Make sure SPF is \"v=spf1 -all\" and DMARC is p=reject too.")
                : new Finding(Severity.Error, FindingCode.NullMx, "Null MX mixed with other MX records",
                    "\"MX 0 .\" means the domain accepts no mail and must be the only MX record. Remove it, or remove the others."));
            return new Result(section with { Summary = mx.Count == 1 ? "Null MX (no mail)" : "Invalid", Records = records, Findings = findings }, [], null, false);
        }

        var skipped = mx.Skip(MaxHosts).Select(r => r.Target!).ToList();
        var lookups = mx.Take(MaxHosts).Select(async record =>
        {
            var host = record.Target!;
            if (DnsServerAddress.TryParseAddress(host, out _))
            {
                return (record, Host: host, Addresses: (DnsAddressResult?)null);
            }

            return (record, Host: host, Addresses: (DnsAddressResult?)await resolver.ResolveAddressesAsync(host, cancellationToken).ConfigureAwait(false));
        }).ToList();
        var resolved = await Task.WhenAll(lookups).ConfigureAwait(false);

        var servers = new List<MailServer>();
        var details = new List<ReportRow>();
        foreach (var (record, host, addresses) in resolved)
        {
            if (addresses is null)
            {
                findings.Add(new Finding(Severity.Error, FindingCode.MxIsAddress, $"MX points to an IP address ({host})",
                    "An MX record must name a host, not an address. Many senders won't deliver. Create an A record (e.g. mail.example.com) and point the MX at that name."));
                servers.Add(new MailServer(record.Preference ?? 0, host, [], null));
                continue;
            }

            var alias = addresses.AliasChain.Count > 0 ? addresses.AliasChain[^1].Target : null;
            var list = addresses.Addresses.Select(a => a.ToString()).ToList();
            if (alias is not null)
            {
                // Pointing the MX at the alias's target only helps when the target has an address.
                findings.Add(new Finding(Severity.Warning, FindingCode.MxIsAlias, $"MX host {host} is an alias (CNAME)",
                    $"{host} is a CNAME for {alias}. MX targets must not be aliases (RFC 2181 §10.3); most senders cope, some don't. " +
                    (list.Count > 0 ? $"Point the MX at {alias} directly." : "Point the MX at a name that has its own A or AAAA record.")));
            }

            if (list.Count == 0)
            {
                findings.Add(new Finding(Severity.Error, FindingCode.MxHostUnresolved, $"MX host {host} doesn't resolve",
                    $"{host} has no address ({addresses.FailureText}), so senders can't deliver to it. " +
                    (alias is null ? "Fix the host's A record or remove the MX record."
                        : $"It is an alias for {alias}: add an A record there, point the MX at a mail server that has one, or remove the MX record.")));
            }

            servers.Add(new MailServer(record.Preference ?? 0, host, list, alias));
            details.Add(new ReportRow($"Priority {record.Preference}", $"{host} → {(list.Count == 0 ? "no address" : string.Join(", ", list))}", true));
        }

        var provider = servers.Select(s => ProviderFor(s.Host)).FirstOrDefault(p => p is not null);
        if (provider is not null)
        {
            details.Insert(0, new ReportRow("Mail service", provider));
        }

        if (findings.All(f => f.Severity < Severity.Error))
        {
            findings.Insert(0, new Finding(Severity.Ok, FindingCode.MxFound,
                servers.Count == 1 ? "1 mail server, and it resolves"
                    : skipped.Count > 0 ? $"The first {servers.Count} of {mx.Count} mail servers all resolve"
                    : $"{servers.Count} mail servers, all resolve",
                $"Mail for {domain} is delivered to {string.Join(", ", servers.Select(s => s.Host))}{(skipped.Count > 0 ? " and others" : string.Empty)}{(provider is null ? "." : $" ({provider}).")}"));
        }

        if (skipped.Count > 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.MailTlsAddressesSkipped, $"{skipped.Count} mail {(skipped.Count == 1 ? "server" : "servers")} not checked",
                $"{domain} has {mx.Count} MX records; only the first {MaxHosts} mail servers are checked (addresses, MTA-STS, DANE and TLS), to keep the check's time bounded. " +
                $"Not checked: {EmailChecker.NameSome(skipped)}."));
        }

        return new Result(section with
        {
            Summary = mx.Count == 1 ? "1 mail server" : $"{mx.Count} mail servers",
            Records = records,
            Details = details,
            Findings = findings,
        }, servers, provider, false);
    }
}
