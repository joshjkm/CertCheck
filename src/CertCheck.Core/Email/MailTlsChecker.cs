using System.Globalization;
using System.Net;
using System.Net.Sockets;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Email;

/// <summary>
/// The mail server TLS step of the email check: connects to every address of every MX host on the mail port, runs SMTP
/// up to STARTTLS and checks the certificate. The addresses come from the MX check (nothing is resolved here) and no
/// mail is sent. Findings are ranked for the domain's MTA-STS mode by <see cref="MailTlsFindings"/>.
/// </summary>
/// <param name="scanner">Runs the STARTTLS scans.</param>
/// <param name="port">The port: 25, or 587 or 465 for the submission ports.</param>
/// <param name="service">What the port is for: relay (MX, ranked by MTA-STS, DANE) or mail client submission.</param>
public sealed class MailTlsChecker(TlsScanner scanner, int port = 25, MailService service = MailService.Relay)
{
    /// <summary>The most scans running at the same time, over all hosts and addresses together.</summary>
    public const int MaxConcurrentMailScans = 6;

    /// <summary>
    /// The most addresses scanned per MX host, which bounds the worst-case time; the rest are counted as skipped.
    /// </summary>
    public const int MaxAddressesPerHost = 16;

    /// <summary>
    /// The upper bound for one address's connect, SMTP exchange and handshake, so that a server trickling bytes cannot
    /// hold the check up.
    /// </summary>
    public static readonly TimeSpan MailScanDeadline = TimeSpan.FromSeconds(30);

    /// <summary>The longest SMTP greeting kept for display (<see cref="MailAddressResult.Banner"/>).</summary>
    public const int MaxBannerLength = 120;

    /// <summary>
    /// Returns how the MTA-STS mode is shown next to a mail server, on the page and in the report, e.g.
    /// <c>MTA-STS: enforce</c>.
    /// </summary>
    /// <param name="mode">The domain's MTA-STS mode.</param>
    /// <returns>The text to show.</returns>
    public static string DescribeMode(MtaStsMode mode) => mode switch
    {
        MtaStsMode.Enforce => "MTA-STS: enforce",
        MtaStsMode.Testing => "MTA-STS: testing",
        MtaStsMode.None => "MTA-STS: none",
        MtaStsMode.PolicyNotRead => "MTA-STS: policy not read (treated as not enforce)",
        _ => "No MTA-STS record",
    };

    /// <summary>
    /// Describes one address in one line, the same on the page and in the report, e.g.
    /// <c>192.0.2.1 · STARTTLS yes · TLS 1.3 · expires 2027-02-01 (68 d) · name ✔ · chain ✔</c>, or the address and why
    /// its scan failed.
    /// </summary>
    /// <param name="address">The address's scan result.</param>
    /// <param name="now">The time days left are counted from.</param>
    /// <param name="withBanner">True to add the server's greeting after the address, unless the failure quotes
    /// it already.</param>
    /// <returns>The line.</returns>
    public static string DescribeAddress(MailAddressResult address, DateTimeOffset now, bool withBanner = false)
    {
        var head = withBanner && address.Banner is { } banner && address.FailureText?.Contains(banner, StringComparison.Ordinal) != true
            ? $"{address.Address} · banner \"{banner}\""
            : address.Address;
        var tlsStart = address.Service == MailService.Submissions ? string.Empty : " · STARTTLS yes";
        if (address.Scan is not { } scan)
        {
            var reason = address.FailureText ?? "not checked";
            return address.FailureKind == TlsFailureKind.StartTlsNotOffered ? $"{head} · STARTTLS no · {reason}" : $"{head} · {reason}";
        }

        var leaf = scan.Analysis.EndEntity ?? scan.ServedCertificates.FirstOrDefault();
        var expiry = leaf is null ? "no certificate" : Expiry(leaf, now);
        var version = scan.Protocol switch
        {
            null => "TLS version unknown",
            "TLSv1" => "TLS 1.0",
            var protocol => protocol.Replace("TLSv", "TLS ", StringComparison.Ordinal),
        };
        var name = scan.Analysis.Findings.Any(f => f.Code == FindingCode.HostnameMismatch) ? "name ✘" : "name ✔";
        var chain = scan.Analysis.IsTrusted && scan.Analysis.IsComplete && !scan.Analysis.IsOutOfOrder ? "chain ✔" : "chain ✘";
        var dane = address.Dane?.Result switch
        {
            TlsaMatch.Match => " · DANE ✔",
            TlsaMatch.NoMatch => " · DANE ✘",
            _ => string.Empty,
        };
        return $"{head}{tlsStart} · {version} · {expiry} · {name} · {chain}{dane}";
    }

    /// <summary>Describes when the certificate expires or expired, with the days left or since.</summary>
    private static string Expiry(CertificateInfo leaf, DateTimeOffset now)
    {
        var date = leaf.NotAfter.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        var days = leaf.DaysRemaining(now);
        return days < 0 ? $"expired {date} ({-days} d ago)" : $"expires {date} ({days} d)";
    }

    /// <summary>
    /// Scans the addresses of the MX hosts, in the given order, and ranks what it finds for <paramref name="mode"/>.
    /// One address failing never affects another.
    /// </summary>
    /// <param name="servers">The MX hosts and their addresses, from the MX check.</param>
    /// <param name="mode">The domain's MTA-STS mode.</param>
    /// <param name="timeout">The timeout for each step of one scan (connect, each SMTP reply, the handshake).</param>
    /// <param name="now">The time certificates are checked at, or null for the current time.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <param name="dane">The DANE lookups of the MX hosts (see <see cref="DaneAnalyzer"/>): each address's certificate
    /// is matched against its host's TLSA records when senders use them.</param>
    /// <param name="mailDomains">The mail domain, and the name it is an alias for if any: DANE-TA accepts a certificate
    /// for them as well as one for the MX host (RFC 7672 §3.2.2).</param>
    /// <returns>The report, or null when no host has an address to scan.</returns>
    /// <exception cref="OperationCanceledException">The check was cancelled.</exception>
    public async Task<MailTlsReport?> CheckAsync(IReadOnlyList<MailServer> servers, MtaStsMode mode, TimeSpan timeout,
        DateTimeOffset? now = null, CancellationToken cancellationToken = default, IReadOnlyList<MailDane>? dane = null, IReadOnlyList<string>? mailDomains = null)
    {
        var hosts = servers.Where(s => s.Addresses.Count > 0).ToList();
        if (hosts.Count == 0)
        {
            return null;
        }

        // Every task ends, closing its socket, before WhenAll does, even on cancellation, so the gate can be disposed.
        using var gate = new SemaphoreSlim(MaxConcurrentMailScans);
        var scans = hosts
            .Select(server => server.Addresses.Take(MaxAddressesPerHost)
                .Select(address => ScanAsync(server.Host, address, timeout, now, gate, cancellationToken)).ToList())
            .ToList();
        await Task.WhenAll(scans.SelectMany(s => s)).ConfigureAwait(false);

        // A scan cut short by cancellation may have ended as a failure rather than a cancellation.
        cancellationToken.ThrowIfCancellationRequested();

        var outcomes = scans.Select(s => s.Select(t => t.Result).ToList()).ToList();
        var portBlocked = outcomes.SelectMany(o => o).All(o => !o.Connected);
        var results = hosts.Select((server, i) => HostResult(server, outcomes[i], mode, portBlocked,
            dane?.FirstOrDefault(d => string.Equals(d.Host, server.Host, StringComparison.OrdinalIgnoreCase)), mailDomains ?? [], now)).ToList();
        return new MailTlsReport(mode, results, portBlocked, portBlocked ? [PortBlockedFinding()] : [], port, service);
    }

    /// <summary>
    /// Scans one address once <paramref name="gate"/> lets it; any failure other than the caller's cancellation is
    /// returned as the outcome instead of thrown.
    /// </summary>
    private async Task<Outcome> ScanAsync(string host, string address, TimeSpan timeout, DateTimeOffset? now, SemaphoreSlim gate,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(address, out var ip))
        {
            // Never resolve names here: the MX check already did, and passes only addresses.
            return new Outcome(address, null, new TlsScanException($"'{address}' is not an IP address."));
        }

        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var request = new TlsScanRequest
            {
                Target = ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]:{port}" : $"{address}:{port}",
                ServerNameOverride = host,
                StartTls = service == MailService.Submissions ? StartTlsProtocol.None : StartTlsProtocol.Smtp,
                ProbeProtocolVersions = false,
                CheckRevocation = true,
                Timeout = timeout,
                OverallTimeout = MailScanDeadline,
                Now = now,
            };
            return new Outcome(address, await scanner.ScanAsync(request, cancellationToken).ConfigureAwait(false), null);
        }
        catch (TlsScanException ex)
        {
            return new Outcome(address, null, ex);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // Anything unexpected is this address's failure; it must not end the check of the others.
            return new Outcome(address, null, new TlsScanException(ex.Message, ex));
        }
        finally
        {
            gate.Release();
        }
    }

    /// <summary>
    /// Builds the result of one MX host: on port 25, each address's findings ranked for the MTA-STS mode and matched
    /// against DANE, then merged for the host; submission ports are handled by <see cref="ClientHostResult"/>.
    /// </summary>
    private MailHostTls HostResult(MailServer server, List<Outcome> outcomes, MtaStsMode mode, bool portBlocked, MailDane? dane, IReadOnlyList<string> mailDomains,
        DateTimeOffset? now)
    {
        if (service != MailService.Relay)
        {
            return ClientHostResult(server, outcomes, portBlocked);
        }

        var ipv4Connected = outcomes.Any(o => o.Connected && !IsIpv6(o.Address));
        var addresses = outcomes
            .Select(o =>
            {
                var match = dane is { Applies: true } && o.Scan is { } scan
                    ? TlsaMatcher.Match(dane.Records, scan, now, mailDomains.Prepend(dane.TlsaHost).Distinct(StringComparer.OrdinalIgnoreCase).ToList())
                    : null;
                var findings = AddressFindings(o, mode, portBlocked, ipv4Connected).Concat(DaneFindings(server.Host, o, dane, match)).ToList();
                return new MailAddressResult(o.Address, o.Scan, o.Failure?.Message, o.Failure?.Kind, findings, Shorten(o.Scan?.SmtpBanner ?? o.Failure?.Banner), match);
            })
            .ToList();

        var findings = MailTlsFindings.Merge(addresses.Select(a => (a.Address, a.Findings)).ToList()).ToList();
        var scanned = addresses.Count(a => a.Scan is not null);
        if (scanned > 0 && findings.All(f => f.Severity < Severity.Warning))
        {
            findings.Insert(0, new Finding(Severity.Ok, FindingCode.MailTlsOk, $"STARTTLS and certificate OK on {Addresses(scanned)}",
                $"Every address of {server.Host} that accepted a connection offered STARTTLS and presented a trusted certificate valid for {server.Host}."));
        }

        var skipped = server.Addresses.Count - addresses.Count;
        if (skipped > 0)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.MailTlsAddressesSkipped, $"{Addresses(skipped)} of {server.Host} not checked",
                $"{server.Host} has {server.Addresses.Count} addresses; only the first {MaxAddressesPerHost} of each mail server are checked, to keep the check's time bounded."));
        }

        return new MailHostTls(server, addresses, findings, skipped, dane);
    }

    /// <summary>
    /// Returns what DANE means for one address. These findings are not ranked by the MTA-STS mode: senders that use
    /// DANE hold the mail on these failures whatever MTA-STS says.
    /// </summary>
    private static IEnumerable<Finding> DaneFindings(string host, Outcome outcome, MailDane? dane, TlsaMatchResult? match)
    {
        if (dane is not { Applies: true })
        {
            yield break;
        }

        if (outcome.Failure?.Kind == TlsFailureKind.StartTlsNotOffered)
        {
            yield return new Finding(Severity.Error, FindingCode.DaneStartTlsMissing, $"{host} doesn't offer STARTTLS, but its TLSA records require it",
                $"{dane.TlsaName} has TLSA records, so senders that use DANE (such as Postfix and Exchange Online) only deliver over TLS with a matching certificate; without STARTTLS they hold the mail. Turn STARTTLS back on, or remove the TLSA records.");
            yield break;
        }

        // TLSA records make TLS mandatory (RFC 7672 §2.2), so these failures hold the mail like a missing STARTTLS does.
        if (outcome.Failure?.Kind is TlsFailureKind.StartTlsRefused or TlsFailureKind.HandshakeFailed)
        {
            var what = outcome.Failure.Kind == TlsFailureKind.StartTlsRefused ? "STARTTLS fails" : "The TLS handshake fails";
            yield return new Finding(Severity.Error, FindingCode.DaneStartTlsMissing, $"{what} on {host}, but its TLSA records require TLS",
                $"{dane.TlsaName} has TLSA records, so senders that use DANE (such as Postfix and Exchange Online) only deliver over TLS with a matching certificate; while TLS fails for them too, they hold the mail. Fix TLS on the mail server, or remove the TLSA records.");
            yield break;
        }

        switch (match?.Result)
        {
            case TlsaMatch.Match:
                yield return new Finding(Severity.Ok, FindingCode.DaneMatch, $"DANE: the certificate matches TLSA {match.Matched!.Parameters}", $"{DnssecReport.Sentence(match.Detail)}");
                break;
            case TlsaMatch.NoMatch:
                yield return new Finding(Severity.Error, FindingCode.DaneNoMatch, $"The certificate doesn't match {host}'s TLSA records",
                    $"{DnssecReport.Sentence(match.Detail)} Senders that use DANE (such as Postfix and Exchange Online) won't deliver to this server. " +
                    "Publish a TLSA record for the certificate in use (wait for the old records' TTL before removing them), or put back the certificate that matches. " +
                    "Next time, publish the new key's TLSA record before installing a new certificate.",
                    outcome.Scan!.ServedCertificates.FirstOrDefault()?.Sha256Fingerprint);
                break;
        }
    }

    /// <summary>Returns the findings for one address on port 25, ranked for the MTA-STS mode.</summary>
    private IReadOnlyList<Finding> AddressFindings(Outcome outcome, MtaStsMode mode, bool portBlocked, bool hostHasConnectedIpv4)
    {
        if (outcome.Scan is { } scan)
        {
            return MailTlsFindings.FromScan(scan.AllFindings, mode, scan.Protocol);
        }

        var failure = outcome.Failure!;
        if (failure.Kind != TlsFailureKind.ConnectFailed)
        {
            return [MailTlsFindings.FromFailure(failure, mode)];
        }

        if (portBlocked)
        {
            // Reported once for the whole check instead.
            return [];
        }

        // Not ranked by the MTA-STS mode: an address that senders cannot reach either is not a TLS problem.
        return IsIpv6(outcome.Address) && hostHasConnectedIpv4
            ? [new Finding(Severity.Info, FindingCode.MailTlsIpv6Unreachable, "Could not connect over IPv6",
                $"{failure.Message} An IPv4 address of this host accepted a connection, so this network may just have no IPv6 connectivity. " +
                "Senders fall back to IPv4 when IPv6 fails; if the server should be reachable over IPv6, check its IPv6 address and firewall.")]
            : [new Finding(Severity.Warning, FindingCode.MailTlsConnectFailed, "Could not connect to the mail server",
                $"{failure.Message} Other mail server addresses accepted a connection from this network, so port {port} isn't simply blocked here: " +
                "this address may be down or behind a firewall. Senders that try it have to fall back to another address or server, which delays mail.")];
    }

    /// <summary>
    /// Builds the result of one host on a submission port (587 or 465): what mail clients would see. Not ranked by
    /// MTA-STS and not matched against DANE, which are both for mail between servers. A port that no address of the
    /// host accepts is only Info, since submission is often handled elsewhere.
    /// </summary>
    private MailHostTls ClientHostResult(MailServer server, List<Outcome> outcomes, bool portBlocked)
    {
        var hostConnected = outcomes.Any(o => o.Connected);
        var ipv4Connected = outcomes.Any(o => o.Connected && !IsIpv6(o.Address));

        // When every address refuses, or accepts the connection and then drops it without TLS (or an SMTP greeting),
        // the service is not there (front ends often accept any port). That is said once for the host, as Info, since
        // submission is often handled elsewhere. A failure on only some addresses, SMTP without STARTTLS, or a handshake
        // that fails after the server agreed to STARTTLS, is still reported as a problem.
        var notOffered = outcomes.All(o => o.Scan is null &&
                                           (o.Failure?.Kind is TlsFailureKind.ConnectFailed or TlsFailureKind.NoGreeting ||
                                            (service == MailService.Submissions && o.Failure?.Kind == TlsFailureKind.HandshakeFailed)));
        var addresses = outcomes
            .Select(o => new MailAddressResult(o.Address, o.Scan, o.Failure?.Message, o.Failure?.Kind,
                notOffered ? [] : ClientAddressFindings(o, hostConnected, ipv4Connected), Shorten(o.Scan?.SmtpBanner ?? o.Failure?.Banner), Service: service))
            .ToList();

        var findings = MailTlsFindings.Merge(addresses.Select(a => (a.Address, a.Findings)).ToList()).ToList();
        if (!hostConnected && !portBlocked)
        {
            findings.Add(new Finding(Severity.Info, FindingCode.MailTlsPortClosed, $"Port {port} isn't open on {server.Host}",
                $"None of its addresses accepted a connection on port {port} ({MailServices.Name(service)}). That is normal when mail clients send through another server " +
                "(e.g. smtp.office365.com or smtp.gmail.com) or don't use this port; if clients are meant to send mail through this server, check its firewall."));
        }
        else if (notOffered && hostConnected)
        {
            var failure = outcomes.First(o => o.Connected).Failure!;
            findings.Add(new Finding(Severity.Info, FindingCode.MailTlsPortClosed, $"Port {port} isn't usable on {server.Host}",
                $"Its addresses accept connections on port {port} but don't offer {(service == MailService.Submissions ? "TLS" : "SMTP")} there ({failure.Message}). " +
                "Front ends and firewalls often accept connections on any port like this. That is normal when mail clients send through another server; " +
                "if clients are meant to use this port on this server, the service isn't running or is blocked behind the front end."));
        }

        var scanned = addresses.Count(a => a.Scan is not null);
        if (scanned > 0 && findings.All(f => f.Severity < Severity.Warning))
        {
            findings.Insert(0, new Finding(Severity.Ok, FindingCode.MailTlsOk, $"Port {port}: {(service == MailService.Submissions ? "TLS" : "STARTTLS")} and certificate OK on {Addresses(scanned)}",
                $"Every address of {server.Host} that accepted a connection on port {port} presented a trusted certificate valid for {server.Host}."));
        }

        return new MailHostTls(server, addresses, findings, server.Addresses.Count - addresses.Count);
    }

    /// <summary>Returns the findings for one address on a submission port, as mail clients would see them.</summary>
    private IReadOnlyList<Finding> ClientAddressFindings(Outcome outcome, bool hostConnected, bool hostHasConnectedIpv4)
    {
        if (outcome.Scan is { } scan)
        {
            return MailTlsFindings.ForClients(scan.AllFindings, scan.Protocol, port);
        }

        var failure = outcome.Failure!;
        if (failure.Kind != TlsFailureKind.ConnectFailed)
        {
            return [MailTlsFindings.ClientFailure(failure, port)];
        }

        if (!hostConnected)
        {
            // Reported once for the host (or for the whole check) instead.
            return [];
        }

        return IsIpv6(outcome.Address) && hostHasConnectedIpv4
            ? [new Finding(Severity.Info, FindingCode.MailTlsIpv6Unreachable, $"Port {port}: could not connect over IPv6",
                $"{failure.Message} An IPv4 address of this host accepted a connection, so this network may just have no IPv6 connectivity.")]
            : [new Finding(Severity.Warning, FindingCode.MailTlsConnectFailed, $"Port {port}: could not connect to this address",
                $"{failure.Message} Other addresses of this server accepted a connection on port {port}: this one may be down or behind a firewall. Mail clients that pick it fail or wait.")];
    }

    /// <summary>
    /// Builds the finding for a check in which no address accepted a connection: Info on a submission port, a warning
    /// on port 25 (probably blocked on this network).
    /// </summary>
    private Finding PortBlockedFinding() => service != MailService.Relay
        ? new Finding(Severity.Info, FindingCode.MailTlsPortClosed, $"Port {port} isn't open on any mail server",
            $"None of the mail servers' addresses accepted a connection on port {port} ({MailServices.Name(service)}). That is normal when mail clients send through " +
            "other servers (e.g. smtp.office365.com or smtp.gmail.com), or this network may block the port. If clients are meant to send mail through these servers, check their firewall.")
        : new(Severity.Warning, FindingCode.MailTlsPortBlocked,
        $"Mail server TLS wasn't checked: port {port} looks blocked from this network",
        $"None of the mail servers accepted a connection on port {port}. Some networks (many home, office and cloud connections) block outbound " +
        $"port {port}, or the servers don't accept connections. The DNS checks above are unaffected. Run the check from a network that allows " +
        $"outbound port {port} to see the mail servers' certificates. Untick Check mail server TLS (port 25) to skip this check on this network.");

    /// <summary>Formats an address count, e.g. <c>1 address</c> or <c>3 addresses</c>.</summary>
    private static string Addresses(int count) => count == 1 ? "1 address" : $"{count} addresses";

    /// <summary>Truncates an SMTP greeting to <see cref="MaxBannerLength"/> characters for display.</summary>
    private static string? Shorten(string? banner) =>
        banner is null || banner.Length <= MaxBannerLength ? banner : banner[..MaxBannerLength] + "…";

    /// <summary>Returns whether an address is IPv6; an IPv4-mapped IPv6 address counts as IPv4.</summary>
    private static bool IsIpv6(string address) =>
        IPAddress.TryParse(address, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6 && !ip.IsIPv4MappedToIPv6;

    /// <summary>One address's scan, or why it failed.</summary>
    /// <param name="Address">The IP address scanned.</param>
    /// <param name="Scan">The scan, or null when it failed.</param>
    /// <param name="Failure">Why the scan failed, or null when it succeeded.</param>
    private sealed record Outcome(string Address, TlsScanResult? Scan, TlsScanException? Failure)
    {
        /// <summary>Gets a value indicating whether a TCP connection was made, whatever happened afterwards.</summary>
        public bool Connected => Failure?.Kind != TlsFailureKind.ConnectFailed;
    }
}
