using CertCheck.Core.Analysis;
using CertCheck.Core.Email;
using CertCheck.Core.Tls;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="MailTlsFindings"/>: ranking a mail server's scan findings and failures by the domain's MTA-STS
/// mode, and merging them across addresses.
/// </summary>
public class MailTlsFindingsTests
{
    /// <summary>Every MTA-STS mode.</summary>
    private static readonly MtaStsMode[] AllModes = Enum.GetValues<MtaStsMode>();

    /// <summary>Gets every MTA-STS mode, as theory data.</summary>
    public static TheoryData<MtaStsMode> Modes => new(AllModes);

    /// <summary>
    /// Creates a finding with <paramref name="severity"/>, <paramref name="code"/>, a title made from the code and
    /// <paramref name="detail"/>.
    /// </summary>
    private static Finding F(Severity severity, FindingCode code, string detail = "Detail.") =>
        new(severity, code, $"{code} title", detail);

    /// <summary>
    /// Returns the severity a mode-dependent finding gets in <paramref name="mode"/>: error under enforce, warning
    /// otherwise.
    /// </summary>
    private static Severity Expected(MtaStsMode mode) => mode == MtaStsMode.Enforce ? Severity.Error : Severity.Warning;

    /// <summary>
    /// Verifies that an expired certificate stays an error, with its detail unchanged, in every MTA-STS mode.
    /// </summary>
    [Theory]
    [MemberData(nameof(Modes))]
    public void Expired_StaysError_InEveryMode(MtaStsMode mode)
    {
        var result = MailTlsFindings.FromScan([F(Severity.Error, FindingCode.Expired)], mode, "TLSv1.3");

        var finding = Assert.Single(result);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.Equal("Detail.", finding.Detail);
    }

    /// <summary>Verifies that a certificate that expires soon stays a warning in every MTA-STS mode.</summary>
    [Theory]
    [MemberData(nameof(Modes))]
    public void ExpiringSoon_StaysWarning(MtaStsMode mode)
    {
        var result = MailTlsFindings.FromScan([F(Severity.Warning, FindingCode.ExpiringSoon)], mode, "TLSv1.3");

        Assert.Equal(Severity.Warning, Assert.Single(result).Severity);
    }

    /// <summary>Verifies that revoked and not yet valid certificates stay errors in every MTA-STS mode.</summary>
    [Theory]
    [MemberData(nameof(Modes))]
    public void RevokedAndNotYetValid_StayError_InEveryMode(MtaStsMode mode)
    {
        var result = MailTlsFindings.FromScan(
            [F(Severity.Error, FindingCode.CertificateRevoked), F(Severity.Error, FindingCode.NotYetValid)], mode, null);

        Assert.All(result, f => Assert.Equal(Severity.Error, f.Severity));
        Assert.Equal(2, result.Count);
    }

    /// <summary>
    /// Verifies that a host name mismatch is an error under enforce and a warning otherwise, with the mode sentence
    /// added to its detail.
    /// </summary>
    [Theory]
    [MemberData(nameof(Modes))]
    public void HostnameMismatch_ErrorUnderEnforce_WarningOtherwise(MtaStsMode mode)
    {
        var result = MailTlsFindings.FromScan([F(Severity.Error, FindingCode.HostnameMismatch)], mode, "TLSv1.3");

        var finding = Assert.Single(result);
        Assert.Equal(Expected(mode), finding.Severity);
        Assert.Equal(FindingCode.HostnameMismatch, finding.Code);
        Assert.Equal("Detail. " + MailTlsFindings.ModeSentence(mode, mode == MtaStsMode.Enforce), finding.Detail);
    }

    /// <summary>Gets the finding codes whose severity depends on the MTA-STS mode.</summary>
    public static TheoryData<FindingCode> ModeDependentCodes =>
    [
        FindingCode.HostnameMismatch, FindingCode.RootNotTrusted, FindingCode.RootNotInPublicList, FindingCode.RootDistrusted, FindingCode.CertificateDistrusted,
        FindingCode.SelfSignedLeaf, FindingCode.MissingIntermediate, FindingCode.WrongIssuerCertificate, FindingCode.OrderIncorrect,
        FindingCode.OpenSslVerifyFailed, FindingCode.KeyIdentifierMismatch, FindingCode.IssuerNotCa, FindingCode.IssuerCannotSign,
        FindingCode.PathLengthExceeded, FindingCode.LegacyOnly, FindingCode.NoModernProtocol, FindingCode.HandshakeIncomplete,
    ];

    /// <summary>
    /// Verifies that every mode-dependent finding is an error under enforce and a warning otherwise, with the mode
    /// sentence at the end of its detail.
    /// </summary>
    [Theory]
    [MemberData(nameof(ModeDependentCodes))]
    public void EveryModeDependentCode_ErrorUnderEnforce_WarningOtherwise_WithModeSentence(FindingCode code)
    {
        foreach (var mode in AllModes)
        {
            var finding = Assert.Single(MailTlsFindings.FromScan([F(Severity.Error, code)], mode, null));

            Assert.Equal(code, finding.Code);
            Assert.Equal(Expected(mode), finding.Severity);
            Assert.EndsWith(MailTlsFindings.ModeSentence(mode, mode == MtaStsMode.Enforce), finding.Detail);
        }
    }

    /// <summary>Verifies that a chain sent out of order, normally a warning, becomes an error under enforce.</summary>
    [Theory]
    [MemberData(nameof(Modes))]
    public void OrderIncorrect_WarningBecomesErrorUnderEnforce(MtaStsMode mode)
    {
        var result = MailTlsFindings.FromScan([F(Severity.Warning, FindingCode.OrderIncorrect)], mode, "TLSv1.3");

        Assert.Equal(Expected(mode), Assert.Single(result).Severity);
    }

    /// <summary>
    /// Verifies that a mode-dependent finding below warning severity is left unchanged in every MTA-STS mode.
    /// </summary>
    [Theory]
    [MemberData(nameof(Modes))]
    public void ModeDependentFindingBelowWarning_IsUnchanged(MtaStsMode mode)
    {
        var info = F(Severity.Info, FindingCode.RootNotInPublicList);

        var result = MailTlsFindings.FromScan([info], mode, "TLSv1.3");

        Assert.Equal(info, Assert.Single(result));
    }

    /// <summary>
    /// Verifies that OK findings and OCSP stapling findings are dropped, while other findings are kept.
    /// </summary>
    [Fact]
    public void OkAndOcspFindingsDropped()
    {
        var kept = F(Severity.Info, FindingCode.UnrelatedCertificate);
        var result = MailTlsFindings.FromScan(
        [
            F(Severity.Ok, FindingCode.ChainComplete),
            F(Severity.Ok, FindingCode.OcspStapled),
            F(Severity.Info, FindingCode.OcspNotStapled),
            F(Severity.Warning, FindingCode.OcspStapleInvalid),
            kept,
        ], MtaStsMode.Enforce, "TLSv1.3");

        Assert.Equal(kept, Assert.Single(result));
    }

    /// <summary>
    /// Verifies that the protocol findings (legacy protocols only, no modern protocol, incomplete handshake) are ranked
    /// by the MTA-STS mode too.
    /// </summary>
    [Theory]
    [MemberData(nameof(Modes))]
    public void LegacyOnlyAndHandshakeIncomplete_FollowTheSameRule(MtaStsMode mode)
    {
        var result = MailTlsFindings.FromScan(
        [
            F(Severity.Error, FindingCode.LegacyOnly),
            F(Severity.Error, FindingCode.HandshakeIncomplete),
            F(Severity.Error, FindingCode.NoModernProtocol),
        ], mode, null);

        Assert.Equal(3, result.Count);
        Assert.All(result, f => Assert.Equal(Expected(mode), f.Severity));
    }

    /// <summary>
    /// Verifies that negotiating TLS 1.0 or 1.1 adds an old protocol finding ranked by the MTA-STS mode, unless a
    /// legacy-only finding already covers it.
    /// </summary>
    [Theory]
    [InlineData("TLSv1", true)]
    [InlineData("TLSv1.1", true)]
    [InlineData("TLSv1.2", false)]
    [InlineData("TLSv1.3", false)]
    [InlineData(null, false)]
    public void OldNegotiatedProtocol_AddsFindingOnlyWithoutLegacyOnly(string? protocol, bool adds)
    {
        foreach (var mode in AllModes)
        {
            var result = MailTlsFindings.FromScan([], mode, protocol);

            if (adds)
            {
                var finding = Assert.Single(result);
                Assert.Equal(FindingCode.MailTlsOldProtocol, finding.Code);
                Assert.Equal(Expected(mode), finding.Severity);
                Assert.Contains(protocol!, finding.Detail);
                Assert.EndsWith(MailTlsFindings.ModeSentence(mode, mode == MtaStsMode.Enforce), finding.Detail);
            }
            else
            {
                Assert.Empty(result);
            }

            // Already reported as LegacyOnly: no second finding about the same thing.
            var withLegacy = MailTlsFindings.FromScan([F(Severity.Error, FindingCode.LegacyOnly)], mode, protocol);
            Assert.DoesNotContain(withLegacy, f => f.Code == FindingCode.MailTlsOldProtocol);
        }
    }

    /// <summary>
    /// Verifies that only mode-dependent findings get the mode sentence, including one that is already an error, and a
    /// downgraded one gets the sentence for its mode.
    /// </summary>
    [Fact]
    public void ModeDependentFindingsGetModeSentence_OthersDoNot()
    {
        var enforce = MailTlsFindings.FromScan(
        [
            F(Severity.Error, FindingCode.Expired, "Expired."),
            F(Severity.Warning, FindingCode.OrderIncorrect, "Out of order."),
            F(Severity.Error, FindingCode.HostnameMismatch, "Wrong name."),
            F(Severity.Info, FindingCode.RootNotInPublicList, "Not listed."),
        ], MtaStsMode.Enforce, "TLSv1.3");

        var enforceSentence = MailTlsFindings.ModeSentence(MtaStsMode.Enforce, true);
        Assert.Equal("Expired.", enforce.Single(f => f.Code == FindingCode.Expired).Detail);
        Assert.Equal("Not listed.", enforce.Single(f => f.Code == FindingCode.RootNotInPublicList).Detail);
        Assert.Equal("Out of order. " + enforceSentence, enforce.Single(f => f.Code == FindingCode.OrderIncorrect).Detail);
        // Already an Error under enforce: still explained.
        Assert.Equal("Wrong name. " + enforceSentence, enforce.Single(f => f.Code == FindingCode.HostnameMismatch).Detail);

        var downgraded = MailTlsFindings.FromScan([F(Severity.Error, FindingCode.HostnameMismatch, "Wrong name.")], MtaStsMode.Testing, null);
        Assert.Equal("Wrong name. " + MailTlsFindings.ModeSentence(MtaStsMode.Testing, false), Assert.Single(downgraded).Detail);
    }

    /// <summary>
    /// Verifies that the mode sentence explains what the MTA-STS mode means for delivery, naming the mode.
    /// </summary>
    [Fact]
    public void ModeSentence_Wording()
    {
        Assert.Equal("This domain's MTA-STS policy is in enforce mode, so senders that support MTA-STS will refuse to deliver to this server.",
            MailTlsFindings.ModeSentence(MtaStsMode.Enforce, true));
        Assert.Equal("Mail still arrives today because this domain isn't in MTA-STS enforce mode (no MTA-STS record), but strict senders, and a switch to enforce, would break.",
            MailTlsFindings.ModeSentence(MtaStsMode.NotConfigured, false));
        Assert.Contains("(policy not read)", MailTlsFindings.ModeSentence(MtaStsMode.PolicyNotRead, false));
        Assert.Contains("(testing)", MailTlsFindings.ModeSentence(MtaStsMode.Testing, false));
        Assert.Contains("(none)", MailTlsFindings.ModeSentence(MtaStsMode.None, false));
    }

    /// <summary>Verifies that the rank sentence says which MTA-STS mode ranked the finding, naming the mode.</summary>
    [Fact]
    public void RankSentence_Wording()
    {
        Assert.Equal("Ranked as an error because this domain's MTA-STS policy is in enforce mode.",
            MailTlsFindings.RankSentence(MtaStsMode.Enforce, true));
        Assert.Equal("Ranked as a warning because this domain isn't in MTA-STS enforce mode (no MTA-STS record).",
            MailTlsFindings.RankSentence(MtaStsMode.NotConfigured, false));
        Assert.Contains("(policy not read)", MailTlsFindings.RankSentence(MtaStsMode.PolicyNotRead, false));
        Assert.Contains("(testing)", MailTlsFindings.RankSentence(MtaStsMode.Testing, false));
        Assert.Contains("(none)", MailTlsFindings.RankSentence(MtaStsMode.None, false));
    }

    /// <summary>
    /// Verifies that each kind of scan failure gets its own finding code, ranked by the MTA-STS mode, with the failure
    /// message first and the mode named.
    /// </summary>
    [Theory]
    [InlineData(TlsFailureKind.NoGreeting, FindingCode.MailTlsNoGreeting)]
    [InlineData(TlsFailureKind.BadGreeting, FindingCode.MailTlsBadGreeting)]
    [InlineData(TlsFailureKind.EhloRejected, FindingCode.MailTlsEhloRejected)]
    [InlineData(TlsFailureKind.StartTlsNotOffered, FindingCode.MailTlsStartTlsNotOffered)]
    [InlineData(TlsFailureKind.StartTlsRefused, FindingCode.MailTlsStartTlsRefused)]
    [InlineData(TlsFailureKind.HandshakeFailed, FindingCode.MailTlsHandshakeFailed)]
    [InlineData(TlsFailureKind.Other, FindingCode.MailTlsFailed)]
    public void FromFailure_EachKindGetsItsCode_AndSeverity(TlsFailureKind kind, FindingCode code)
    {
        foreach (var mode in AllModes)
        {
            var failure = new TlsScanException("554 go away", kind: kind);

            var finding = MailTlsFindings.FromFailure(failure, mode);

            Assert.Equal(code, finding.Code);
            Assert.Equal(Expected(mode), finding.Severity);
            Assert.False(string.IsNullOrWhiteSpace(finding.Title));
            Assert.StartsWith("554 go away ", finding.Detail);

            // Every failure says which MTA-STS mode ranked it.
            Assert.Contains(mode == MtaStsMode.Enforce ? "MTA-STS policy is in enforce mode" : "isn't in MTA-STS enforce mode", finding.Detail);
        }
    }

    /// <summary>
    /// Verifies that STARTTLS and handshake failures end with the mode sentence about what MTA-STS senders do.
    /// </summary>
    [Theory]
    [InlineData(TlsFailureKind.StartTlsNotOffered)]
    [InlineData(TlsFailureKind.StartTlsRefused)]
    [InlineData(TlsFailureKind.HandshakeFailed)]
    public void FromFailure_TlsFailures_ExplainWhatMtaStsSendersDo(TlsFailureKind kind)
    {
        foreach (var mode in AllModes)
        {
            var finding = MailTlsFindings.FromFailure(new TlsScanException("Failed.", kind: kind), mode);

            Assert.Equal("Failed. " + MailTlsFindings.ModeSentence(mode, mode == MtaStsMode.Enforce), finding.Detail);
        }
    }

    /// <summary>
    /// Verifies that failures before TLS say they affect every sender and may be caused by this computer's IP address,
    /// with the rank sentence instead of the mode sentence.
    /// </summary>
    [Theory]
    [InlineData(TlsFailureKind.NoGreeting)]
    [InlineData(TlsFailureKind.BadGreeting)]
    [InlineData(TlsFailureKind.EhloRejected)]
    public void FromFailure_BeforeTls_AffectsEverySender_AndMayBeThisComputer(TlsFailureKind kind)
    {
        foreach (var mode in AllModes)
        {
            var finding = MailTlsFindings.FromFailure(new TlsScanException("421 too busy", kind: kind), mode);

            // Neither "mail still arrives" nor "only MTA-STS senders refuse" is true when the server turns everyone
            // away.
            Assert.DoesNotContain("Mail still arrives", finding.Detail);
            Assert.DoesNotContain("senders that support MTA-STS will refuse", finding.Detail);
            Assert.Contains(MailTlsFindings.RankSentence(mode, mode == MtaStsMode.Enforce), finding.Detail);
            Assert.Contains("every sender", finding.Detail);
            Assert.Contains("not only those that support MTA-STS", finding.Detail);
            Assert.Contains("this computer's IP address", finding.Detail);
            Assert.Contains("check from another network before treating it as an outage", finding.Detail);
        }
    }

    /// <summary>
    /// Verifies that a rejected EHLO gets its own title, without STARTTLS, and names the EHLO name CertCheck uses.
    /// </summary>
    [Fact]
    public void FromFailure_EhloRejected_NamesTheEhloIdentity()
    {
        var finding = MailTlsFindings.FromFailure(new TlsScanException("The server rejected EHLO: 550 no.", kind: TlsFailureKind.EhloRejected),
            MtaStsMode.Testing);

        Assert.Equal("Mail server rejected EHLO", finding.Title);
        Assert.Contains($"CertCheck introduces itself as {SmtpStartTls.EhloName}", finding.Detail);
        Assert.DoesNotContain("STARTTLS", finding.Title);
    }

    /// <summary>
    /// Verifies that a scan that missed its overall deadline is a generic failure with only the rank sentence added.
    /// </summary>
    [Fact]
    public void FromFailure_Deadline_OnlySaysWhichModeRankedIt()
    {
        foreach (var mode in AllModes)
        {
            var finding = MailTlsFindings.FromFailure(new TlsScanException("The scan did not finish within its overall deadline of 30 seconds."), mode);

            Assert.Equal(FindingCode.MailTlsFailed, finding.Code);
            Assert.Equal("The scan did not finish within its overall deadline of 30 seconds. " + MailTlsFindings.RankSentence(mode, mode == MtaStsMode.Enforce),
                finding.Detail);
        }
    }

    /// <summary>Returns <paramref name="count"/> documentation addresses, from 192.0.2.1 up.</summary>
    private static string[] Addresses(int count) => Enumerable.Range(1, count).Select(i => $"192.0.2.{i}").ToArray();

    /// <summary>
    /// Verifies that the same finding for the same certificate on every address is merged into one that says it affects
    /// all of them.
    /// </summary>
    [Fact]
    public void Merge_IdenticalFindingsAcrossAddresses_BecomeOne()
    {
        // Eight nodes sharing one certificate.
        var perAddress = Addresses(8)
            .Select(a => (a, (IReadOnlyList<Finding>)[F(Severity.Error, FindingCode.HostnameMismatch, "Wrong name.") with { CertificateFingerprint = "AA" }]))
            .ToList();

        var merged = MailTlsFindings.Merge(perAddress);

        var finding = Assert.Single(merged);
        Assert.Equal("Wrong name. Affects all 8 addresses.", finding.Detail);
        Assert.Equal(FindingCode.HostnameMismatch, finding.Code);
        Assert.Equal("AA", finding.CertificateFingerprint);
    }

    /// <summary>
    /// Verifies that findings with the same title for different certificates stay separate, each listing its addresses.
    /// </summary>
    [Fact]
    public void Merge_SameTitleButDifferentCertificates_StaySeparate()
    {
        // Two nodes behind one MX with separately issued certificates for the same name: each keeps its own days left.
        static Finding Expiring(string fingerprint, int days) => new(Severity.Warning, FindingCode.ExpiringSoon,
            "Certificate expires soon: mail.example.test", $"Expires in {days} days.", fingerprint);

        var merged = MailTlsFindings.Merge(
        [
            ("192.0.2.1", [Expiring("AA", 25)]),
            ("192.0.2.2", [Expiring("BB", 3)]),
            ("192.0.2.3", [Expiring("AA", 25)]),
        ]);

        Assert.Equal(2, merged.Count);
        Assert.Equal("Expires in 25 days. Affects: 192.0.2.1, 192.0.2.3.", merged[0].Detail);
        Assert.Equal("AA", merged[0].CertificateFingerprint);
        Assert.Equal("Expires in 3 days. Affects: 192.0.2.2.", merged[1].Detail);
        Assert.Equal("BB", merged[1].CertificateFingerprint);
    }

    /// <summary>
    /// Verifies that an address without findings counts towards the total, so a finding on the other addresses lists
    /// them.
    /// </summary>
    [Fact]
    public void Merge_AddressWithoutFindings_CountsTowardsTheTotal()
    {
        var mismatch = F(Severity.Warning, FindingCode.HostnameMismatch, "Wrong name.") with { CertificateFingerprint = "AA" };

        var merged = MailTlsFindings.Merge([("192.0.2.1", [mismatch]), ("192.0.2.2", [mismatch]), ("192.0.2.3", [])]);

        Assert.Equal("Wrong name. Affects: 192.0.2.1, 192.0.2.2.", Assert.Single(merged).Detail);
    }

    /// <summary>
    /// Verifies that findings that differ between addresses, including in severity, stay separate in first-seen order
    /// and list their addresses.
    /// </summary>
    [Fact]
    public void Merge_DifferingFindings_StayAndNameTheirAddress()
    {
        var common = F(Severity.Warning, FindingCode.OrderIncorrect, "Out of order.");
        var onlyFirst = F(Severity.Error, FindingCode.Expired, "Expired.");
        var onlySecond = F(Severity.Error, FindingCode.HostnameMismatch, "Wrong name.");
        var thirdSeverity = common with { Severity = Severity.Error };

        var merged = MailTlsFindings.Merge(
        [
            ("192.0.2.1", [onlyFirst, common]),
            ("192.0.2.2", [common, onlySecond]),
            ("192.0.2.3", [thirdSeverity]),
        ]);

        Assert.Equal(
            [FindingCode.Expired, FindingCode.OrderIncorrect, FindingCode.HostnameMismatch, FindingCode.OrderIncorrect],
            merged.Select(f => f.Code));
        Assert.Equal("Expired. Affects: 192.0.2.1.", merged[0].Detail);
        Assert.Equal("Out of order. Affects: 192.0.2.1, 192.0.2.2.", merged[1].Detail);
        Assert.Equal("Wrong name. Affects: 192.0.2.2.", merged[2].Detail);
        Assert.Equal(Severity.Error, merged[3].Severity);
        Assert.Equal("Out of order. Affects: 192.0.2.3.", merged[3].Detail);
    }

    /// <summary>Verifies that with a single address the detail gets no list of affected addresses.</summary>
    [Fact]
    public void Merge_SingleAddress_NoSuffix()
    {
        var merged = MailTlsFindings.Merge([("192.0.2.1", [F(Severity.Error, FindingCode.Expired, "Expired.")])]);

        Assert.Equal("Expired.", Assert.Single(merged).Detail);
    }

    /// <summary>Verifies that merging addresses without findings, or no addresses, gives no findings.</summary>
    [Fact]
    public void Merge_NoFindings_IsEmpty()
    {
        Assert.Empty(MailTlsFindings.Merge([("192.0.2.1", [])]));
        Assert.Empty(MailTlsFindings.Merge([]));
    }
}
