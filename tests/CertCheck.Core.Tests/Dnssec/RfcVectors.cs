using System.Globalization;
using System.Text.RegularExpressions;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests.Dnssec;

/// <summary>An example response from an RFC appendix.</summary>
/// <param name="Title">The example's title, e.g. <c>B.1 Answer</c>.</param>
/// <param name="Name">The queried name.</param>
/// <param name="Type">The queried type.</param>
/// <param name="Rcode">The response code.</param>
/// <param name="Answer">The records of the answer section.</param>
/// <param name="Authority">The records of the authority section.</param>
/// <param name="Additional">The records of the additional section.</param>
public sealed record RfcResponse(string Title, DnsName Name, int Type, int Rcode, List<WireRecord> Answer, List<WireRecord> Authority, List<WireRecord> Additional)
{
    /// <summary>Returns <see cref="Title"/>, which names the example in test output.</summary>
    /// <returns>The title.</returns>
    public override string ToString() => Title;
}

/// <summary>
/// The signed example zones and responses of RFC 4035 (NSEC, RSA/SHA-1) and RFC 5155 (NSEC3, RSASHA1-NSEC3-SHA1).
/// </summary>
public static partial class RfcVectors
{
    /// <summary>A validation time inside the RFC 4035 signatures' validity (2004-04-09 to 2004-05-09).</summary>
    public static readonly DateTimeOffset Rfc4035Now = new(2004, 4, 20, 0, 0, 0, TimeSpan.Zero);

    /// <summary>A validation time inside the RFC 5155 signatures' validity (2005-10-21 to 2015-04-20).</summary>
    public static readonly DateTimeOffset Rfc5155Now = new(2010, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>The apex of the RFC example zones, <c>example</c>.</summary>
    public static readonly DnsName Example = DnsName.Parse("example");

    /// <summary>Returns the signed example zone of an RFC.</summary>
    /// <param name="rfc"><c>rfc4035</c> or <c>rfc5155</c>.</param>
    /// <returns>The zone's records.</returns>
    public static List<WireRecord> Zone(string rfc) => ZoneText.Parse(Read($"{rfc}-zone.txt"));

    /// <summary>Returns the example responses of an RFC's appendix.</summary>
    /// <param name="rfc"><c>rfc4035</c> or <c>rfc5155</c>.</param>
    /// <returns>The responses, in the order of the appendix.</returns>
    public static List<RfcResponse> Responses(string rfc)
    {
        var result = new List<RfcResponse>();
        // Each example starts with "#case" and its title, and has a header line with the RCODE, then ";; Question",
        // ";; Answer", ";; Authority" and ";; Additional" sections.
        foreach (var block in Read($"{rfc}-responses.txt").Split("#case ", StringSplitOptions.RemoveEmptyEntries).Skip(1))
        {
            var lines = block.Split('\n');
            var title = lines[0].Trim();
            var rcode = int.Parse(RcodePattern().Match(block).Groups[1].Value, CultureInfo.InvariantCulture);
            var question = lines.SkipWhile(l => !l.StartsWith(";; Question", StringComparison.Ordinal)).Skip(1)
                .First(l => l.Trim().Length > 0 && !l.StartsWith(';')).Split(' ', StringSplitOptions.RemoveEmptyEntries);
            result.Add(new RfcResponse(title, DnsName.Parse(question[0]), RrType.Parse(question[^1])!.Value, rcode,
                Section(lines, "Answer"), Section(lines, "Authority"), Section(lines, "Additional")));
        }

        return result;
    }

    /// <summary>Returns the one example response whose title starts with <paramref name="titlePrefix"/>.</summary>
    /// <param name="rfc"><c>rfc4035</c> or <c>rfc5155</c>.</param>
    /// <param name="titlePrefix">
    /// The start of the title, e.g. <c>"B.2 "</c> (the space keeps B.2 from matching B.2.1).
    /// </param>
    /// <returns>The response.</returns>
    public static RfcResponse Response(string rfc, string titlePrefix) => Responses(rfc).Single(r => r.Title.StartsWith(titlePrefix, StringComparison.Ordinal));

    /// <summary>
    /// Returns the records of each RRset in <paramref name="records"/> whose RRSIG, also among them, verifies with
    /// <paramref name="keys"/>.
    /// </summary>
    /// <param name="records">The records and their RRSIGs.</param>
    /// <param name="keys">The zone's DNSKEY records.</param>
    /// <param name="now">The validation time.</param>
    /// <returns>The verified records, without the RRSIGs.</returns>
    public static List<WireRecord> Verified(IEnumerable<WireRecord> records, List<WireRecord> keys, DateTimeOffset now)
    {
        var list = records.ToList();
        var verified = new List<WireRecord>();
        foreach (var rrset in list.Where(r => r.Type != RrType.RRSIG).GroupBy(r => (r.Owner, r.Type)))
        {
            var sigs = list.Where(r => r.Type == RrType.RRSIG && r.Owner == rrset.Key.Owner && r.AsRrsig().TypeCovered == rrset.Key.Type);
            if (sigs.Any(s => RrsigCheck.Check(s, rrset.ToList(), keys, now, out _) == SignatureState.Valid))
            {
                verified.AddRange(rrset);
            }
        }

        return verified;
    }

    /// <summary>Parses the records of one section of an example response.</summary>
    private static List<WireRecord> Section(string[] lines, string name)
    {
        var body = lines.SkipWhile(l => !Regex.IsMatch(l, $@"^;; {name}\s*$")).Skip(1)
            .TakeWhile(l => !SectionPattern().IsMatch(l));
        return ZoneText.Parse(string.Join('\n', body));
    }

    /// <summary>Reads a test vector file copied to the output folder.</summary>
    private static string Read(string file) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Dnssec", "Vectors", file));

    /// <summary>Matches the response code in an example's header line.</summary>
    [GeneratedRegex(@"RCODE=(\d+)")]
    private static partial Regex RcodePattern();

    /// <summary>Matches the line that starts a section of an example response.</summary>
    [GeneratedRegex(@"^;; (Answer|Authority|Additional)\s*$")]
    private static partial Regex SectionPattern();
}
