using System.Collections.ObjectModel;
using System.Text;
using CertCheck.App.Services;
using CertCheck.Core.Analysis;
using CertCheck.Core.Certificates;
using CertCheck.Core.Pfx;
using CertCheck.Core.Revocation;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>"Verify &amp; Build PFX": checks a certificate, chain and key, and exports a PFX.</summary>
#pragma warning disable CA1001 // Lives as long as the application, so its cancellation sources are never left behind.
public sealed partial class VerifyViewModel : ViewModelBase
#pragma warning restore CA1001
{
    private readonly IPlatformServices _platform;
    private readonly ISettingsStore _settings;
    private readonly Func<ITrustStore> _trustStore;
    private readonly IAiaDownloader _downloader;
    private readonly IRevocationTransport _revocationTransport;
    /// <summary>
    /// The fingerprints of the certificates downloaded through AIA, which get a "Downloaded via AIA" badge.
    /// </summary>
    private readonly HashSet<string> _downloaded = new(StringComparer.Ordinal);
    /// <summary>The revocation results by certificate fingerprint, kept so they survive re-analysis.</summary>
    private readonly Dictionary<string, RevocationResult> _revocation = new(StringComparer.Ordinal);
    /// <summary>The outcome of the last analysis, shown again with the results of a revocation check.</summary>
    private AnalysisOutcome? _lastOutcome;
    /// <summary>Cancels the automatic analysis that is waiting for the inputs to settle.</summary>
    private CancellationTokenSource? _debounce;
    /// <summary>
    /// Cancels the running analysis's wait for the operating system's root lookup when a newer analysis starts.
    /// </summary>
    private CancellationTokenSource? _analysisCancellation;
    /// <summary>
    /// Incremented by each analysis: one that finishes after a newer one started doesn't show its outcome.
    /// </summary>
    private int _analysisVersion;

    /// <summary>
    /// Changes when the inputs are replaced (<see cref="Clear"/>, <see cref="LoadChain"/>,
    /// <see cref="LoadFilesAsync"/>), not when they are edited: a download or revocation check started before then
    /// ignores its outcome.
    /// </summary>
    private int _inputsVersion;

    /// <summary>
    /// The friendly name last suggested, so a new suggestion replaces it but not a name the user typed.
    /// </summary>
    private string? _autoFriendlyName;
    private ChainAnalysis? _analysis;
    /// <summary>The inputs of the analysis shown; exports wait while they differ from the boxes.</summary>
    private InputSnapshot? _analyzedInputs;

    /// <summary>
    /// Initializes a new instance of the <see cref="VerifyViewModel"/> class with the export options last used.
    /// </summary>
    /// <param name="platform">The platform services (file and folder pickers, clipboard, opening folders).</param>
    /// <param name="settings">The settings, which keep the export options.</param>
    /// <param name="trustStore">Returns the trust store the chain is checked against.</param>
    /// <param name="downloader">Downloads missing intermediate certificates from their AIA addresses.</param>
    /// <param name="revocationTransport">Network access for OCSP and CRL checks.</param>
    public VerifyViewModel(IPlatformServices platform, ISettingsStore settings, Func<ITrustStore> trustStore, IAiaDownloader downloader,
        IRevocationTransport revocationTransport)
    {
        _platform = platform;
        _settings = settings;
        _trustStore = trustStore;
        _downloader = downloader;
        _revocationTransport = revocationTransport;
        CompatibilityOptions =
        [
            new ChoiceOption<PfxCompatibility>(PfxCompatibility.Modern, "Modern (AES-256)",
                "AES-256 encryption with a SHA-256 MAC. Windows 10 1709+ / Server 2019+, current OpenSSL and Java."),
            new ChoiceOption<PfxCompatibility>(PfxCompatibility.Legacy, "Compatible (3DES)",
                "Triple-DES with a SHA-1 MAC. Use for Windows Server 2016 and older, or older appliances."),
        ];
        _selectedCompatibility = CompatibilityOptions.FirstOrDefault(o => o.Value == settings.Settings.PfxCompatibility) ?? CompatibilityOptions[0];
        _outputFolder = settings.Settings.OutputFolder ?? AppSettings.DefaultOutputFolder;
        _writePemFiles = settings.Settings.WritePemFiles;
    }

    /// <summary>
    /// Gets or sets a value indicating whether the inputs are analyzed automatically shortly after they change.
    /// </summary>
    public bool AutoAnalyze { get; set; } = true;

    /// <summary>Gets or sets how long after the last change of the inputs the automatic analysis runs.</summary>
    public TimeSpan AutoAnalyzeDelay { get; set; } = TimeSpan.FromMilliseconds(400);

    // ---- Inputs ----

    /// <summary>Gets or sets the Certificate box: the certificate, in PEM form.</summary>
    [ObservableProperty] private string _certificateText = string.Empty;
    /// <summary>Gets or sets the Chain box: the intermediate (and any other) certificates, in PEM form.</summary>
    [ObservableProperty] private string _chainText = string.Empty;
    /// <summary>Gets or sets the Private key box, in PEM form.</summary>
    [ObservableProperty] private string _keyText = string.Empty;
    /// <summary>Gets or sets the passphrase of an encrypted private key.</summary>
    [ObservableProperty] private string _keyPassphrase = string.Empty;
    /// <summary>
    /// Gets or sets the host names to check the certificate against, separated by commas, semicolons or white space.
    /// </summary>
    [ObservableProperty] private string _hostNames = string.Empty;
    /// <summary>Gets or sets a value indicating whether one of the boxes holds an encrypted private key.</summary>
    [ObservableProperty] private bool _isKeyEncrypted;
    /// <summary>Gets or sets the summary of what was supplied, e.g. "2 certificates · no private key".</summary>
    [ObservableProperty] private string _inputSummary = "Nothing supplied yet";
    /// <summary>
    /// Gets or sets what loading files did, or why they couldn't be read; null when there is nothing to say.
    /// </summary>
    [ObservableProperty] private string? _inputMessage;

    /// <summary>Notes whether the inputs hold an encrypted key and schedules an analysis.</summary>
    partial void OnCertificateTextChanged(string value) => PemInputsChanged();
    /// <summary>Notes whether the inputs hold an encrypted key and schedules an analysis.</summary>
    partial void OnChainTextChanged(string value) => PemInputsChanged();
    /// <summary>Notes whether the inputs hold an encrypted key and schedules an analysis.</summary>
    partial void OnKeyTextChanged(string value) => PemInputsChanged();
    /// <summary>Schedules an analysis.</summary>
    partial void OnKeyPassphraseChanged(string value) => InputsChanged();
    /// <summary>Schedules an analysis.</summary>
    partial void OnHostNamesChanged(string value) => InputsChanged();

    // ---- Results ----

    /// <summary>Gets or sets a value indicating whether an analysis is running.</summary>
    [ObservableProperty] private bool _isBusy;
    /// <summary>Gets or sets a value indicating whether a result is shown.</summary>
    [ObservableProperty] private bool _hasResult;
    /// <summary>Gets or sets the verdict of the result shown.</summary>
    [ObservableProperty] private VerdictViewModel? _verdict;
    /// <summary>
    /// Gets or sets the sentence saying whether the private key matches the certificate; null without a key.
    /// </summary>
    [ObservableProperty] private string? _keyStatus;
    /// <summary>Gets or sets a value indicating whether the key comparison is shown.</summary>
    [ObservableProperty] private bool _hasKeyComparison;

    /// <summary>Gets all the findings of the result, in display order.</summary>
    public ObservableCollection<FindingViewModel> Findings { get; } = [];
    /// <summary>Gets the certificate cards of the chain, from the certificate up, then a missing issuer.</summary>
    public ObservableCollection<ChainItemViewModel> ChainItems { get; } = [];
    /// <summary>Gets the certificate cards of the cross-signed paths, each followed by its root.</summary>
    public ObservableCollection<ChainItemViewModel> CrossSignedItems { get; } = [];
    /// <summary>
    /// Gets the cards of the supplied certificates that aren't part of the chain or a cross-signed path.
    /// </summary>
    public ObservableCollection<ChainItemViewModel> UnusedItems { get; } = [];
    /// <summary>Gets the rows comparing the private key with the certificate's public key.</summary>
    public ObservableCollection<DetailRow> KeyComparison { get; } = [];

    /// <summary>
    /// Gets or sets a value indicating whether the missing issuer has AIA addresses to download it from.
    /// </summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(FetchMissingCommand))]
    private bool _canFetchMissing;

    /// <summary>Gets or sets a value indicating whether the missing issuer is being downloaded.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(FetchMissingCommand))]
    private bool _isFetching;

    /// <summary>Gets or sets the status line of the download, revocation check and chain copy, or null.</summary>
    [ObservableProperty] private string? _fetchStatus;

    /// <summary>Gets or sets a value indicating whether there is a chain whose revocation can be checked.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckRevocationCommand))]
    private bool _canCheckRevocation;

    /// <summary>Gets or sets a value indicating whether revocation is being checked.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckRevocationCommand))]
    private bool _isCheckingRevocation;

    /// <summary>Gets a value indicating whether there are cross-signed paths.</summary>
    public bool HasCrossSigned => CrossSignedItems.Count > 0;

    /// <summary>Gets a value indicating whether there are certificates that aren't used.</summary>
    public bool HasUnused => UnusedItems.Count > 0;

    // ---- Export ----

    /// <summary>Gets the PFX encryption options, with the systems each works with.</summary>
    public IReadOnlyList<ChoiceOption<PfxCompatibility>> CompatibilityOptions { get; }

    /// <summary>Gets or sets the password that protects the PFX.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BuildPfxCommand))]
    private string _pfxPassword = string.Empty;

    /// <summary>Gets or sets the PFX password typed again, which must match.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BuildPfxCommand))]
    private string _pfxPasswordConfirm = string.Empty;

    /// <summary>
    /// Gets or sets the PFX's friendly name; suggested from the certificate's name and expiry date until edited.
    /// </summary>
    [ObservableProperty] private string _friendlyName = string.Empty;
    /// <summary>Gets or sets a value indicating whether exports include the root CA certificate.</summary>
    [ObservableProperty] private bool _includeRoot;
    /// <summary>Gets or sets a value indicating whether there is a root that exports can include.</summary>
    [ObservableProperty] private bool _canIncludeRoot;

    /// <summary>The text of the "include the root" option when there is no root to name.</summary>
    private const string DefaultIncludeRootText = "Include the root CA certificate (optional; clients already trust it)";

    /// <summary>
    /// Gets or sets the text of the "include the root" option, naming the root exports would add (see
    /// <see cref="ChainAnalysis.ExportRoot"/>).
    /// </summary>
    [ObservableProperty] private string _includeRootText = DefaultIncludeRootText;
    /// <summary>
    /// Gets or sets a value indicating whether exports include the cross-signed copy of an intermediate that only some
    /// clients need (see <see cref="ChainAnalysis.OptionalCrossSignedPath"/>).
    /// </summary>
    [ObservableProperty] private bool _includeCrossSigned;
    /// <summary>Gets or sets a value indicating whether there is such a copy.</summary>
    [ObservableProperty] private bool _canIncludeCrossSigned;
    /// <summary>Gets or sets the text of that option, naming the copy.</summary>
    [ObservableProperty] private string _includeCrossSignedText = string.Empty;
    /// <summary>Gets or sets what the option means for clients that don't have the copy's root.</summary>
    [ObservableProperty] private string _includeCrossSignedNote = string.Empty;

    /// <summary>The fingerprint of the copy the option is about, or null without one.</summary>
    private string? _optionalCopy;

    /// <summary>Shows what exports include now, and whether that blocks them (e.g. a revoked copy).</summary>
    partial void OnIncludeCrossSignedChanged(bool value)
    {
        if (_lastOutcome is { Analysis.OptionalCrossSignedPath: not null } outcome)
        {
            Apply(outcome);
        }
    }

    /// <summary>Gets or sets the chosen PFX encryption.</summary>
    [ObservableProperty] private ChoiceOption<PfxCompatibility> _selectedCompatibility;
    /// <summary>Gets or sets the folder the PFX is saved in.</summary>
    [ObservableProperty] private string _outputFolder;
    /// <summary>Gets or sets a value indicating whether PEM files are also written with the PFX.</summary>
    [ObservableProperty] private bool _writePemFiles;

    /// <summary>Gets or sets why a PFX can't be built yet, or null when it can.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BuildPfxCommand))]
    private string? _exportBlockedReason = "Paste the certificate and private key first.";

    /// <summary>Gets or sets a value indicating whether the PFX is being built.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(BuildPfxCommand))]
    private bool _isExporting;

    /// <summary>Gets or sets what the export did, or why it failed; null before an export.</summary>
    [ObservableProperty] private string? _exportMessage;
    /// <summary>Gets or sets a value indicating whether the last export succeeded.</summary>
    [ObservableProperty] private bool _exportSucceeded;
    /// <summary>Gets or sets the folder of the last export, or null.</summary>
    [ObservableProperty] private string? _lastExportFolder;

    /// <summary>Gets what is wrong with the PFX password (empty, or the two don't match), or null.</summary>
    public string? PasswordProblem =>
        PfxPassword.Length == 0 ? "Choose a password to protect the PFX."
        : PfxPassword != PfxPasswordConfirm ? "The passwords do not match."
        : null;

    /// <summary>Gets a tip when the PFX password is shorter than 8 characters, or null.</summary>
    public string? PasswordAdvice => PfxPassword.Length is > 0 and < 8 ? "Tip: use at least 8 characters." : null;

    /// <summary>Raises the change notifications of the password problem and advice.</summary>
    partial void OnPfxPasswordChanged(string value) => NotifyPassword();
    /// <summary>Raises the change notifications of the password problem and advice.</summary>
    partial void OnPfxPasswordConfirmChanged(string value) => NotifyPassword();

    /// <summary>
    /// Raises the change notifications of <see cref="PasswordProblem"/> and <see cref="PasswordAdvice"/>.
    /// </summary>
    private void NotifyPassword()
    {
        OnPropertyChanged(nameof(PasswordProblem));
        OnPropertyChanged(nameof(PasswordAdvice));
    }

    // ---- Input handling ----

    /// <summary>
    /// Notes whether any box holds an encrypted private key, then handles the change like any other input.
    /// </summary>
    private void PemInputsChanged()
    {
        IsKeyEncrypted = new[] { CertificateText, ChainText, KeyText }
            .SelectMany(PemParser.Parse)
            .Any(b => b.Kind == PemKind.EncryptedPrivateKey);

        // The status line describes the previous certificates (while a check runs, it shows the progress).
        if (!IsFetching && !IsCheckingRevocation)
        {
            FetchStatus = null;
        }

        InputsChanged();
    }

    /// <summary>
    /// Holds exports back until the new inputs are analyzed, and schedules an automatic analysis when
    /// <see cref="AutoAnalyze"/> is on.
    /// </summary>
    private void InputsChanged()
    {
        BuildPfxCommand.NotifyCanExecuteChanged();
        if (AutoAnalyze)
        {
            ScheduleAnalysis();
        }
    }

    /// <summary>
    /// Analyzes the inputs once they haven't changed for <see cref="AutoAnalyzeDelay"/>; a later change restarts the
    /// wait. An unexpected failure is shown on the page instead of ending the app, since nothing awaits this method.
    /// </summary>
    private async void ScheduleAnalysis()
    {
        _debounce?.Cancel();
        var cts = _debounce = new CancellationTokenSource();
        try
        {
            await Task.Delay(AutoAnalyzeDelay, cts.Token);
            await AnalyzeAsync();
        }
        catch (OperationCanceledException)
        {
            // A later change, or an analysis that already covers this one, cancelled the wait.
        }
        catch (Exception ex)
        {
            ShowFailure(ex);
        }
    }

    /// <summary>Gets a value indicating whether a certificate, chain or key was supplied.</summary>
    private bool HasAnyInput => !string.IsNullOrWhiteSpace(CertificateText) || !string.IsNullOrWhiteSpace(ChainText) || !string.IsNullOrWhiteSpace(KeyText);

    /// <summary>
    /// Analyzes the inputs now and shows the result; with no inputs, clears the results. Only the newest analysis shows
    /// its outcome.
    /// </summary>
    [RelayCommand]
    public async Task AnalyzeAsync()
    {
        var version = Interlocked.Increment(ref _analysisVersion);

        // This analysis covers the inputs as they are now: an automatic one still waiting would only repeat it.
        _debounce?.Cancel();

        // The previous analysis is replaced: stop it waiting for the operating system's root lookup (which keeps
        // running, and this analysis uses its answer).
        _analysisCancellation?.Cancel();
        var cancellation = _analysisCancellation = new CancellationTokenSource();
        try
        {
            if (!HasAnyInput)
            {
                ResetResults();
                return;
            }

            var snapshot = Snapshot();
            IsBusy = true;
            var outcome = await Task.Run(() => RunAnalysis(snapshot, _trustStore(), cancellation.Token));
            if (version == _analysisVersion)
            {
                _analyzedInputs = snapshot;
                Apply(outcome);
                BuildPfxCommand.NotifyCanExecuteChanged();
            }
        }
        catch (Exception ex)
        {
            if (version == _analysisVersion)
            {
                ShowFailure(ex);
            }
        }
        finally
        {
            if (version == _analysisVersion)
            {
                IsBusy = false;
            }
        }
    }

    /// <summary>Captures the inputs, with the host names split, so background work doesn't read the boxes.</summary>
    private InputSnapshot Snapshot() => new(CertificateText, ChainText, KeyText, KeyPassphrase,
        HostNames.Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    /// <summary>
    /// Parses the inputs and analyzes the chain and key. Without a certificate, there are only the input findings, plus
    /// an error asking for the certificate when they have no error already.
    /// </summary>
    private static AnalysisOutcome RunAnalysis(InputSnapshot input, ITrustStore trustStore, CancellationToken cancellationToken)
    {
        using var parsed = InputParser.Parse(input.Certificate, input.Chain, input.Key, input.Passphrase);
        var summary = DescribeInput(parsed);
        if (parsed.Certificates.Count == 0)
        {
            var findings = parsed.Findings.ToList();
            if (!findings.Any(f => f.Severity == Severity.Error))
            {
                findings.Add(new Finding(Severity.Error, FindingCode.NoCertificates, "No certificate supplied",
                    "Paste the certificate (-----BEGIN CERTIFICATE-----) into the Certificate box."));
            }

            return new AnalysisOutcome(null, findings, summary, parsed.PrivateKey is not null);
        }

        var analysis = new ChainAnalyzer(trustStore).Analyze(parsed.Certificates, parsed.PrivateKey,
            new ChainAnalysisOptions { HostNames = input.HostNames }, cancellationToken);
        return new AnalysisOutcome(analysis, parsed.Findings, summary, parsed.PrivateKey is not null);
    }

    /// <summary>Describes what was supplied, e.g. "2 certificates · encrypted private key (locked)".</summary>
    private static string DescribeInput(ParsedInput parsed)
    {
        var parts = new List<string> { VerdictViewModel.Plural(parsed.Certificates.Count, "certificate") };
        if (parsed.PrivateKey is not null)
        {
            parts.Add($"private key ({parsed.PrivateKey.Details.Description}{(parsed.KeyIsEncrypted ? ", unlocked" : string.Empty)})");
        }
        else if (parsed.PassphraseRequired)
        {
            parts.Add("encrypted private key (locked)");
        }
        else
        {
            parts.Add("no private key");
        }

        return string.Join(" · ", parts);
    }

    /// <summary>
    /// Shows an analysis: the findings, the chain, cross-signed and unused certificate cards with their kept revocation
    /// results, the key comparison, the verdict and what blocks an export.
    /// </summary>
    private void Apply(AnalysisOutcome outcome)
    {
        _analysis = outcome.Analysis;
        _lastOutcome = outcome;
        InputSummary = outcome.Summary;
        UpdateCrossSignedOption(outcome.Analysis);
        var now = DateTimeOffset.UtcNow;

        var revocation = CurrentRevocation(outcome.Analysis);
        var revocationByFingerprint = revocation.ToDictionary(r => r.Fingerprint, StringComparer.Ordinal);

        // A certificate that isn't exported (e.g. a cross-signed path that isn't used) still shows what its CA said.
        RevocationResult? RevocationFor(CertificateInfo certificate) =>
            revocationByFingerprint.GetValueOrDefault(certificate.Sha256Fingerprint) ??
            (_revocation.GetValueOrDefault(certificate.Sha256Fingerprint) is { Status: not RevocationStatus.NotChecked } kept ? kept : null);

        var allFindings = outcome.InputFindings.Concat(outcome.Analysis?.Findings ?? []).Concat(RevocationFindings.Build(revocation)).ToList();

        Findings.Clear();
        foreach (var finding in FindingViewModel.Sort(allFindings))
        {
            Findings.Add(finding);
        }

        ChainItems.Clear();
        CrossSignedItems.Clear();
        UnusedItems.Clear();
        KeyComparison.Clear();
        var analysis = outcome.Analysis;
        if (analysis is not null)
        {
            foreach (var element in analysis.Chain)
            {
                var badges = new List<string>();
                if (element.ProvidedIndex is { } index)
                {
                    badges.Add($"Input #{index + 1}");
                }
                else
                {
                    badges.Add(ChainItemViewModel.SourceBadge(element));
                }

                if (element.IsTrustedRoot)
                {
                    badges.Add("Trusted root");
                }
                else if (element.Source == CertificateSource.PublicRootList)
                {
                    badges.Add("Not trusted on this computer");
                }

                if (ChainItemViewModel.PublicListBadge(element) is { } publicList)
                {
                    badges.Add(publicList);
                }

                if (_downloaded.Contains(element.Certificate.Sha256Fingerprint))
                {
                    badges.Add("Downloaded via AIA");
                }

                ChainItems.Add(ChainItemViewModel.FromCertificate(element.Certificate, ChainItemViewModel.RoleText(element.Role),
                    element.Findings, badges, now, RevocationFor(element.Certificate)));
            }

            if (analysis.Missing is not null)
            {
                ChainItems.Add(ChainItemViewModel.ForMissing(analysis.Missing));
            }

            for (var i = 0; i < ChainItems.Count; i++)
            {
                ChainItems[i].ShowConnector = i < ChainItems.Count - 1;
            }

            var exportRoot = analysis.ExportRoot?.Sha256Fingerprint;
            foreach (var path in analysis.CrossSignedPaths)
            {
                string ExportBadge(CertificateInfo certificate) =>
                    IncludeCrossSigned && ReferenceEquals(path, analysis.OptionalCrossSignedPath) && !certificate.IsSelfSigned &&
                    path.Certificates.Any(c => c.Sha256Fingerprint == certificate.Sha256Fingerprint) ? "Included in export"
                    : !path.IsIncluded
                        ? !path.IsCurrent ? "Not exported (path not currently valid)"
                        : path.ExceedsPathLength ? "Not exported (path length limit exceeded)"
                        : "Not exported"
                    : exportRoot == certificate.Sha256Fingerprint ? "Exported when the root is included"
                    : certificate.IsSelfSigned ? "Not exported"
                    : "Included in export";

                var start = CrossSignedItems.Count;
                for (var j = 0; j < path.Certificates.Count; j++)
                {
                    var certificate = path.Certificates[j];
                    var (role, badges) = ChainItemViewModel.CrossSignedRole(analysis, certificate)!.Value;
                    badges.Insert(0, $"Input #{path.ProvidedIndices[j] + 1}");
                    badges.Add(ExportBadge(certificate));

                    var related = analysis.Findings.Where(f => f.CertificateFingerprint == certificate.Sha256Fingerprint).ToList();
                    CrossSignedItems.Add(ChainItemViewModel.FromCertificate(certificate, role, related, badges, now, RevocationFor(certificate)));
                }

                if (path.Root is { } root &&
                    ChainItemViewModel.ForCrossSignedRoot(path, "ROOT CA · CROSS-SIGNED PATH", [ExportBadge(root)], now) is { } rootCard)
                {
                    CrossSignedItems.Add(rootCard);
                }

                for (var i = start; i < CrossSignedItems.Count; i++)
                {
                    CrossSignedItems[i].ShowConnector = i < CrossSignedItems.Count - 1;
                }
            }

            var crossSigned = analysis.CrossSignedPaths.SelectMany(p => p.Certificates).Select(c => c.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal);
            foreach (var unused in analysis.UnusedCertificates.Where(c => !crossSigned.Contains(c.Sha256Fingerprint)))
            {
                var related = analysis.Findings.Where(f => f.CertificateFingerprint == unused.Sha256Fingerprint).ToList();
                UnusedItems.Add(ChainItemViewModel.FromCertificate(unused, ChainItemViewModel.UnusedVersionRole(unused, related) ?? "NOT PART OF THE CHAIN", related, [], now));
            }

            BuildKeyComparison(analysis);
        }

        OnPropertyChanged(nameof(HasCrossSigned));
        OnPropertyChanged(nameof(HasUnused));
        HasKeyComparison = KeyComparison.Count > 0;
        CanFetchMissing = analysis?.Missing?.CaIssuerUrls.Count > 0;
        CanCheckRevocation = analysis?.Chain.Count > 1;
        var notRevoked = revocation.Count > 0 && revocation.All(r => r.Status == RevocationStatus.Good);
        Verdict = VerdictViewModel.FromFindings(allFindings, "Everything checks out", notRevoked
            ? "The key matches, the chain is complete and in order, and no certificate has been revoked. Ready to build the PFX."
            : "The key matches, the chain is complete and in order. Ready to build the PFX.");
        HasResult = true;

        UpdateExportState(outcome, revocation);
    }

    /// <summary>
    /// Fills in the key status and the rows comparing the private key with the certificate's public key.
    /// </summary>
    private void BuildKeyComparison(ChainAnalysis analysis)
    {
        var match = analysis.KeyMatch;
        if (match is null)
        {
            KeyStatus = null;
            return;
        }

        KeyStatus = match.Matches ? "The private key matches the certificate." : "The private key does NOT match the certificate.";
        KeyComparison.Add(new DetailRow("Key type", $"Key: {match.Key.Description}   ·   Certificate: {match.CertificateKey.Description}"));
        if (match.Key.ModulusMd5 is not null || match.CertificateKey.ModulusMd5 is not null)
        {
            KeyComparison.Add(new DetailRow("Key modulus MD5", match.Key.ModulusMd5 ?? "—", true));
            KeyComparison.Add(new DetailRow("Certificate modulus MD5", match.CertificateKey.ModulusMd5 ?? "—", true));
        }

        KeyComparison.Add(new DetailRow("Key public key SHA-256", match.Key.PublicKeySha256, true));
        KeyComparison.Add(new DetailRow("Certificate public key SHA-256", match.CertificateKey.PublicKeySha256, true));
        if (match.KeyConsistent == false)
        {
            KeyComparison.Add(new DetailRow("Consistency", "FAILED — the key file is corrupted"));
        }
    }

    /// <summary>
    /// Returns the kept revocation results for the chain and the cross-signed path exports include, labeled for where
    /// each certificate is in <paramref name="analysis"/>. Results are kept per certificate so they survive
    /// re-analysis, but the inputs can change which certificates are exported and where (e.g. a cross-signed copy that
    /// moves into the chain), so the labels from the check aren't trusted. A "not checked" note describes the chain it
    /// was checked in, so it is dropped when the certificate moved.
    /// </summary>
    private List<RevocationResult> CurrentRevocation(ChainAnalysis? analysis)
    {
        if (analysis is null || analysis.Chain.Count == 0)
        {
            return [];
        }

        var leaf = analysis.Chain[0].Certificate.Sha256Fingerprint;
        var places = analysis.Chain.Select(e => (e.Certificate, CrossSigned: false))
            .Concat((analysis.IncludedCrossSignedPath?.Certificates ?? []).Select(c => (Certificate: c, CrossSigned: true)))
            .Concat((IncludeCrossSigned ? analysis.OptionalCrossSignedPath?.Certificates ?? [] : []).Select(c => (Certificate: c, CrossSigned: true)));
        var list = new List<RevocationResult>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (certificate, crossSigned) in places)
        {
            var fingerprint = certificate.Sha256Fingerprint;
            if (!seen.Add(fingerprint) || !_revocation.TryGetValue(fingerprint, out var result))
            {
                continue;
            }

            var isEndEntity = fingerprint == leaf;
            if (result.IsCrossSigned == crossSigned && result.IsEndEntity == isEndEntity)
            {
                list.Add(result);
            }
            else if (result.Status != RevocationStatus.NotChecked)
            {
                list.Add(result with { IsCrossSigned = crossSigned, IsEndEntity = isEndEntity });
            }
        }

        return list;
    }

    /// <summary>
    /// Offers to include the cross-signed copy of an intermediate that only some clients need, unticked when it is another
    /// copy than before.
    /// </summary>
    private void UpdateCrossSignedOption(ChainAnalysis? analysis)
    {
        var path = analysis?.OptionalCrossSignedPath;
        var copy = path?.Certificates[0];
        if (copy?.Sha256Fingerprint != _optionalCopy)
        {
            _optionalCopy = copy?.Sha256Fingerprint;
            IncludeCrossSigned = false;
        }

        CanIncludeCrossSigned = copy is not null;
        IncludeCrossSignedText = copy is null ? string.Empty
            : $"Include '{copy.DisplayName}' cross-signed by '{copy.IssuerDisplayName}', for clients that use Mozilla's root list (Firefox, curl, most Linux systems)";
        IncludeCrossSignedNote = copy is null ? string.Empty
            : $"It is placed before the version that leads to '{analysis!.Chain[^1].Certificate.DisplayName}'. Clients that trust only that root and don't try " +
              "other paths (OpenSSL-based ones) then reject the chain.";
    }

    /// <summary>
    /// Updates the export options: why a PFX can't be built yet, whether and which root can be included, and the
    /// suggested friendly name.
    /// </summary>
    /// <param name="outcome">The analysis shown.</param>
    /// <param name="revocation">From <see cref="CurrentRevocation"/>: only the certificates exports include.</param>
    private void UpdateExportState(AnalysisOutcome outcome, IReadOnlyList<RevocationResult> revocation)
    {
        var analysis = outcome.Analysis;
        string? reason = null;
        if (analysis is null || analysis.Chain.Count == 0)
        {
            reason = "Paste the certificate first.";
        }
        else if (outcome.InputFindings.Any(f => f.Severity == Severity.Error))
        {
            reason = outcome.InputFindings.Any(f => f.Code == FindingCode.PassphraseRequired)
                ? "Unlock the private key with its passphrase first."
                : "Fix the input problems listed in the findings first.";
        }
        else if (!outcome.HasKey)
        {
            reason = "Add the private key to build a PFX.";
        }
        else if (analysis.KeyMatch is { Matches: false })
        {
            reason = "The private key does not match the certificate.";
        }
        else if (revocation.Any(r => r.Status == RevocationStatus.Revoked && !r.IsCrossSigned))
        {
            reason = "A certificate in the chain has been revoked by its CA. Request a new certificate instead.";
        }
        else if (revocation.FirstOrDefault(r => r.Status == RevocationStatus.Revoked && r.IsCrossSigned) is { } revokedCopy)
        {
            reason = $"The cross-signed certificate '{revokedCopy.Name}' has been revoked by its CA, and exports would include it. " +
                     (analysis.OptionalCrossSignedPath?.Certificates.Any(c => c.Sha256Fingerprint == revokedCopy.Fingerprint) == true
                         ? "Untick the option to include it first."
                         : "Remove it from the chain first.");
        }
        else if (analysis.Missing is not null)
        {
            reason = "The chain is incomplete. Fetch or paste the missing intermediate first.";
        }
        else if (analysis.Findings.Any(f => f.Code == FindingCode.ChainTooLong))
        {
            reason = "The chain is too long to follow to its root, so exports would be incomplete.";
        }
        else if (analysis.Findings.Any(f => f.Code is FindingCode.WrongIssuerCertificate or FindingCode.KeyInconsistent))
        {
            reason = "Resolve the errors above (wrong intermediate or corrupted key) first.";
        }

        ExportBlockedReason = reason;
        var exportRoot = analysis?.ExportRoot;
        CanIncludeRoot = exportRoot is not null;
        if (!CanIncludeRoot)
        {
            IncludeRoot = false;
        }

        IncludeRootText = exportRoot is null ? DefaultIncludeRootText
            : analysis?.IncludedCrossSignedPath?.Certificates[0] is { } copy && exportRoot.Sha256Fingerprint != analysis.Chain[^1].Certificate.Sha256Fingerprint
                ? $"Include the root CA certificate '{exportRoot.DisplayName}', which cross-signed '{copy.DisplayName}' (optional; clients already trust it)"
                : $"Include the root CA certificate '{exportRoot.DisplayName}' (optional; clients already trust it)";

        if (analysis?.EndEntity is { } leaf)
        {
            var suggested = $"{leaf.DisplayName} ({ChainItemViewModel.Date(leaf.NotAfter)})";
            if (string.IsNullOrWhiteSpace(FriendlyName) || FriendlyName == _autoFriendlyName)
            {
                FriendlyName = suggested;
                _autoFriendlyName = suggested;
            }
        }
    }

    /// <summary>Clears every result and export state, as when nothing is supplied.</summary>
    private void ResetResults()
    {
        _analysis = null;
        _analyzedInputs = null;
        _lastOutcome = null;
        IsBusy = false;
        CanCheckRevocation = false;
        HasResult = false;
        Verdict = null;
        Findings.Clear();
        ChainItems.Clear();
        CrossSignedItems.Clear();
        UnusedItems.Clear();
        KeyComparison.Clear();
        HasKeyComparison = false;
        KeyStatus = null;
        CanFetchMissing = false;
        FetchStatus = null;
        InputSummary = "Nothing supplied yet";
        ExportBlockedReason = "Paste the certificate and private key first.";
        UpdateCrossSignedOption(null);
        CanIncludeRoot = false;
        IncludeRoot = false;
        IncludeRootText = DefaultIncludeRootText;
        OnPropertyChanged(nameof(HasCrossSigned));
        OnPropertyChanged(nameof(HasUnused));
    }

    /// <summary>
    /// Shows an analysis that failed with an exception as an error finding and verdict, and blocks exports.
    /// </summary>
    private void ShowFailure(Exception ex)
    {
        Findings.Clear();
        Findings.Add(new FindingViewModel(new Finding(Severity.Error, FindingCode.InputParseError, "Analysis failed", ex.Message)));
        Verdict = new VerdictViewModel(Severity.Error, "Analysis failed", ex.Message);
        HasResult = true;
        ExportBlockedReason = "Analysis failed.";
        CanCheckRevocation = false;
    }

    // ---- Commands ----

    /// <summary>
    /// Clears the inputs, the passwords, the downloads and the kept revocation results, without an automatic analysis;
    /// running work is cancelled or ignores its outcome.
    /// </summary>
    [RelayCommand]
    private void Clear()
    {
        var auto = AutoAnalyze;
        AutoAnalyze = false;
        CertificateText = ChainText = KeyText = KeyPassphrase = HostNames = string.Empty;
        PfxPassword = PfxPasswordConfirm = string.Empty;
        FriendlyName = string.Empty;
        ExportMessage = null;
        ExportSucceeded = false;
        InputMessage = null;
        _downloaded.Clear();
        _revocation.Clear();
        _inputsVersion++;
        AutoAnalyze = auto;
        _debounce?.Cancel();
        _analysisCancellation?.Cancel();
        FetchMissingCommand.Cancel();
        CheckRevocationCommand.Cancel();
        Interlocked.Increment(ref _analysisVersion);
        ResetResults();
    }

    /// <summary>Lets the user choose certificate, chain or key files and adds them to the inputs.</summary>
    [RelayCommand]
    private async Task OpenFilesAsync()
    {
        PickedFiles picked;
        try
        {
            picked = await _platform.OpenFilesAsync("Open certificate, chain or private key files");
        }
        catch (Exception ex)
        {
            // The picker itself failed (e.g. a folder that can't be listed).
            InputMessage = ex.Message;
            return;
        }

        await LoadFilesAsync(picked.Files, picked.Problems);
    }

    /// <summary>
    /// Adds files (from the picker or drag &amp; drop) to the inputs, classified by content: the first certificate goes
    /// in an empty Certificate box and the others are appended to the chain; a key replaces the one in the Private key
    /// box.
    /// </summary>
    /// <param name="files">The files, read into memory.</param>
    /// <param name="problems">
    /// Why other files couldn't be read (e.g. dropped files that were too large); shown with the result, also when no
    /// file was loaded.
    /// </param>
    public async Task LoadFilesAsync(IReadOnlyList<PickedFile> files, IReadOnlyList<string>? problems = null)
    {
        problems ??= [];
        if (files.Count == 0)
        {
            if (problems.Count > 0)
            {
                InputMessage = string.Join(Environment.NewLine, problems);
            }

            return;
        }

        var loaded = await Task.Run(() => InputFileLoader.Load(files.Select(f => (f.Name, f.Content))));
        if (loaded.CertificatePems.Count > 0 || loaded.KeyPems.Count > 0)
        {
            _inputsVersion++;
        }

        var certificates = loaded.CertificatePems.ToList();
        if (certificates.Count > 0 && string.IsNullOrWhiteSpace(CertificateText))
        {
            CertificateText = certificates[0];
            certificates.RemoveAt(0);
        }

        if (certificates.Count > 0)
        {
            ChainText = AppendBlocks(ChainText, certificates);
        }

        if (loaded.KeyPems.Count > 0)
        {
            KeyText = loaded.KeyPems[0];
        }

        var loadedSummary = $"Loaded {VerdictViewModel.Plural(loaded.CertificatePems.Count, "certificate")} and " +
                            $"{VerdictViewModel.Plural(loaded.KeyPems.Count, "private key")} from {VerdictViewModel.Plural(files.Count, "file")}.";
        InputMessage = string.Join(Environment.NewLine, new[] { loadedSummary }.Concat(loaded.Messages).Concat(problems));
    }

    /// <summary>
    /// Loads a certificate chain (e.g. from a website scan) into the inputs, replacing the certificate and chain.
    /// </summary>
    /// <param name="leafPem">The certificate, in PEM form.</param>
    /// <param name="chainPem">The issuer certificates, in PEM form.</param>
    public void LoadChain(string leafPem, string chainPem)
    {
        _inputsVersion++;
        CertificateText = leafPem;
        ChainText = chainPem;
        ExportMessage = null;
    }

    /// <summary>Appends PEM blocks to a box's text, each on its own lines.</summary>
    private static string AppendBlocks(string existing, IEnumerable<string> pems)
    {
        var builder = new StringBuilder(existing.TrimEnd());
        foreach (var pem in pems)
        {
            if (builder.Length > 0)
            {
                builder.Append('\n');
            }

            builder.Append(pem.TrimEnd()).Append('\n');
        }

        return builder.ToString();
    }

    /// <summary>Returns whether the missing issuer can be downloaded and no download is running.</summary>
    private bool CanFetch() => CanFetchMissing && !IsFetching;

    /// <summary>
    /// Downloads the missing issuer from its AIA addresses, appends what was downloaded to the Chain box and analyzes
    /// again; ignores its outcome when the inputs are replaced by the time the download ends.
    /// </summary>
    /// <param name="cancellationToken">Cancels the download; the inputs stay as they are.</param>
    [RelayCommand(CanExecute = nameof(CanFetch), IncludeCancelCommand = true)]
    private async Task FetchMissingAsync(CancellationToken cancellationToken)
    {
        var missing = _analysis?.Missing;
        if (missing is null)
        {
            return;
        }

        // Inputs cleared or replaced by the time the download ends aren't the ones it completes.
        var inputs = _inputsVersion;
        bool Replaced() => inputs != _inputsVersion;

        IsFetching = true;
        var status = FetchStatus = "Downloading the missing certificate from the issuer's AIA address…";
        var snapshot = Snapshot();
        try
        {
            var (pems, log, reachedTrusted) = await Task.Run(async () =>
            {
                using var parsed = InputParser.Parse(snapshot.Certificate, snapshot.Chain, snapshot.Key, snapshot.Passphrase);
                var start = parsed.Certificates.FirstOrDefault(c => c.Sha256Fingerprint == missing.NeededByFingerprint)
                            ?? throw new InvalidOperationException("The certificate that needs an issuer is no longer in the input.");
                var result = await new IntermediateFetcher(_downloader, _trustStore()).FetchAsync(start, cancellationToken);
                var list = result.Certificates.Select(c => (c.Sha256Fingerprint, Pem: c.ToPem(), c.Info.DisplayName)).ToList();
                foreach (var certificate in result.Certificates)
                {
                    certificate.Dispose();
                }

                return (list, result.Log, result.ReachedTrustedRoot);
            }, cancellationToken);

            if (Replaced())
            {
                return;
            }

            // Cancel can come after the last step that notices it.
            cancellationToken.ThrowIfCancellationRequested();

            if (pems.Count == 0 && reachedTrusted)
            {
                // The missing issuer is a root this computer trusts (Windows downloads roots on first use): nothing to
                // add.
                FetchStatus = "Nothing to add. " + (log.LastOrDefault() ?? string.Empty);
                await AnalyzeAsync();
                return;
            }

            if (pems.Count == 0)
            {
                FetchStatus = "Could not download the missing certificate. " + (log.LastOrDefault() ?? string.Empty);
                return;
            }

            foreach (var (fingerprint, _, _) in pems)
            {
                _downloaded.Add(fingerprint);
            }

            var edited = !SameCertificatesAndKey(snapshot);
            ChainText = AppendBlocks(ChainText, pems.Select(p => $"# Downloaded by CertCheck (AIA): {p.DisplayName}\n{p.Pem}"));
            FetchStatus = $"Downloaded and verified {VerdictViewModel.Plural(pems.Count, "certificate")}: " +
                          string.Join(", ", pems.Select(p => p.DisplayName)) +
                          (reachedTrusted && !edited ? ". The chain now reaches a trusted root." : ".");
            await AnalyzeAsync();
        }
        catch (Exception) when (Replaced())
        {
            // The download belongs to inputs that are gone.
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            FetchStatus = "Download cancelled.";
        }
        catch (Exception ex)
        {
            FetchStatus = $"Download failed: {ex.Message}";
        }
        finally
        {
            IsFetching = false;
            if (Replaced() && FetchStatus == status)
            {
                FetchStatus = null;
            }
        }
    }

    /// <summary>Returns whether there is a chain to check and no revocation check is running.</summary>
    private bool CanRunRevocationCheck() => CanCheckRevocation && !IsCheckingRevocation;

    /// <summary>
    /// Asks each CA (OCSP responder, else CRL) whether the certificates in the chain have been revoked, keeps the
    /// results and shows the analysis again with them.
    /// </summary>
    /// <param name="cancellationToken">Cancels the check; results from an earlier check are kept.</param>
    [RelayCommand(CanExecute = nameof(CanRunRevocationCheck), IncludeCancelCommand = true)]
    private async Task CheckRevocationAsync(CancellationToken cancellationToken)
    {
        // Inputs cleared or replaced by the time the check ends aren't the ones it checked.
        var inputs = _inputsVersion;
        bool Replaced() => inputs != _inputsVersion;

        var snapshot = Snapshot();
        var trustStore = _trustStore();
        IsCheckingRevocation = true;
        var status = FetchStatus = "Asking the certificate authorities whether any certificate has been revoked (OCSP / CRL)…";
        try
        {
            var (report, optional) = await Task.Run(async () =>
            {
                // Analyzed with the key, like the analysis shown: the key decides the end-entity certificate, and so
                // the chain and the exported cross-signed path.
                using var parsed = InputParser.Parse(snapshot.Certificate, snapshot.Chain, snapshot.Key, snapshot.Passphrase);
                var analysis = new ChainAnalyzer(trustStore).Analyze(parsed.Certificates, parsed.PrivateKey, cancellationToken: cancellationToken);
                return (await new RevocationChecker(_revocationTransport).CheckAsync(analysis, parsed.Certificates, cancellationToken: cancellationToken),
                    analysis.OptionalCrossSignedPath?.Certificates.Select(c => c.Sha256Fingerprint).ToHashSet(StringComparer.Ordinal) ?? []);
            }, cancellationToken);

            if (Replaced())
            {
                return;
            }

            var results = report.Results.Select(KeepRevoked).ToList();
            foreach (var result in results)
            {
                _revocation[result.Fingerprint] = result;
            }

            FetchStatus = SameCertificatesAndKey(snapshot)
                ? DescribeRevocation(results.Where(r => IncludeCrossSigned || !r.IsCrossSigned || !optional.Contains(r.Fingerprint)).ToList())
                : "The certificates changed while revocation was being checked. Check again.";
            if (_lastOutcome is not null)
            {
                Apply(_lastOutcome);
            }
        }
        catch (Exception) when (Replaced())
        {
            // The check belongs to inputs that are gone.
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            FetchStatus = "Revocation check cancelled.";
        }
        catch (Exception ex)
        {
            FetchStatus = $"The revocation check failed: {ex.Message}";
        }
        finally
        {
            IsCheckingRevocation = false;
            if (Replaced() && FetchStatus == status)
            {
                FetchStatus = null;
            }
        }
    }

    /// <summary>
    /// Returns a new result, or the kept one when that says revoked and the new check couldn't tell (e.g. offline): only
    /// a good answer lifts it (a certificate hold can be removed).
    /// </summary>
    private RevocationResult KeepRevoked(RevocationResult result) =>
        result.Status is RevocationStatus.Unknown or RevocationStatus.NotChecked &&
        _revocation.GetValueOrDefault(result.Fingerprint) is { Status: RevocationStatus.Revoked } revoked
            ? revoked with { IsCrossSigned = result.IsCrossSigned, IsEndEntity = result.IsEndEntity }
            : result;

    /// <summary>
    /// Summarizes revocation results for the status line: what was revoked, what couldn't be confirmed, or all clear.
    /// </summary>
    private static string DescribeRevocation(IReadOnlyList<RevocationResult> results)
    {
        var revoked = results.Where(r => r.Status == RevocationStatus.Revoked).Select(r => r.DisplayName).ToList();
        if (revoked.Count > 0)
        {
            return $"Revoked by the CA: {string.Join(", ", revoked)}. See the findings below.";
        }

        var unknown = results.Count(r => r.Status == RevocationStatus.Unknown);
        if (unknown > 0)
        {
            return $"The revocation status of {VerdictViewModel.Plural(unknown, "certificate")} could not be confirmed. See the findings below.";
        }

        return results.Count > 0 && results.All(r => r.Status == RevocationStatus.Good)
            ? "Checked with the CAs: no certificate in the chain has been revoked."
            : "Revocation check complete. See the findings below.";
    }

    /// <summary>
    /// Copies the chain to the clipboard in PEM form, in the order exports write it (the certificate first), with the
    /// root when <see cref="IncludeRoot"/> is on and the optional cross-signed copy when <see cref="IncludeCrossSigned"/> is.
    /// </summary>
    [RelayCommand]
    private async Task CopyChainAsync()
    {
        if (_analysis is null || _analysis.Chain.Count == 0)
        {
            return;
        }

        var certificates = _analysis.IssuerCertificates(IncludeRoot, IncludeCrossSigned).Prepend(_analysis.Chain[0].Certificate);
        FetchStatus = await _platform.TryCopyTextAsync(CertificateExporter.ToPemBundle(certificates),
            "Chain copied to the clipboard in the correct order (certificate first).");
    }

    /// <summary>Lets the user choose the folder the PFX is saved in.</summary>
    [RelayCommand]
    private async Task BrowseOutputFolderAsync()
    {
        var (folder, pickProblem) = await _platform.TryPickFolderAsync("Choose where to save the PFX", OutputFolder);
        if (pickProblem is not null)
        {
            ExportSucceeded = false;
            ExportMessage = pickProblem;
        }

        if (!string.IsNullOrEmpty(folder))
        {
            OutputFolder = folder;
        }
    }

    /// <summary>Opens the folder of the last export.</summary>
    [RelayCommand]
    private void OpenExportFolder()
    {
        if (LastExportFolder is not null)
        {
            _platform.OpenFolder(LastExportFolder);
        }
    }

    /// <summary>
    /// Returns whether nothing blocks an export, the analysis shown is of the inputs as they are now, no export is
    /// running and the password is acceptable.
    /// </summary>
    private bool CanBuildPfx() => ExportBlockedReason is null && IsAnalysisCurrent && !IsExporting && PasswordProblem is null;

    /// <summary>
    /// Gets a value indicating whether the analysis shown is of the certificates, key and passphrase in the boxes now. The
    /// host names don't affect an export.
    /// </summary>
    private bool IsAnalysisCurrent =>
        _analyzedInputs is { } analyzed && SameCertificatesAndKey(analyzed) && analyzed.Passphrase == KeyPassphrase;

    /// <summary>Returns whether the certificate, chain and key boxes still hold what they held at an earlier moment.</summary>
    private bool SameCertificatesAndKey(InputSnapshot inputs) =>
        inputs.Certificate == CertificateText && inputs.Chain == ChainText && inputs.Key == KeyText;

    /// <summary>
    /// Builds the PFX (and the PEM files when asked) from the inputs, clears the passwords and saves the export options
    /// in the settings.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanBuildPfx))]
    private async Task BuildPfxAsync()
    {
        if (PasswordProblem is { } problem)
        {
            ExportSucceeded = false;
            ExportMessage = problem;
            return;
        }

        if (!IsAnalysisCurrent)
        {
            ExportSucceeded = false;
            ExportMessage = "The certificates or key changed. Analyze them first.";
            return;
        }

        var snapshot = Snapshot();
        var password = PfxPassword;
        var friendlyName = FriendlyName.Trim();
        var includeRoot = IncludeRoot;
        var includeCrossSigned = IncludeCrossSigned;
        var compatibility = SelectedCompatibility.Value;
        var folder = string.IsNullOrWhiteSpace(OutputFolder) ? AppSettings.DefaultOutputFolder : OutputFolder.Trim();
        var writePem = WritePemFiles;
        var trustStore = _trustStore();
        var time = DateTime.Now;
        var written = new WrittenFiles(folder, time);

        IsExporting = true;
        ExportMessage = null;
        try
        {
            var result = await Task.Run(() => Export(snapshot, trustStore, password, friendlyName, includeRoot, includeCrossSigned, compatibility, folder, writePem, time));
            ExportSucceeded = true;
            LastExportFolder = result.Folder;
            ExportMessage = $"Saved {Path.GetFileName(result.PfxPath)} — contains the private key, the certificate and " +
                            $"{VerdictViewModel.Plural(result.Verified.CaCertificates.Count, "CA certificate")} (verified by reading it back)." +
                            (result.AllFiles.Count > 1 ? $" Also wrote {result.AllFiles.Count - 1} PEM file(s)." : string.Empty);
            PfxPassword = PfxPasswordConfirm = string.Empty;

            _settings.Settings.OutputFolder = folder;
            _settings.Settings.PfxCompatibility = compatibility;
            _settings.Settings.WritePemFiles = writePem;
            _settings.Save();
        }
        catch (Exception ex)
        {
            ExportSucceeded = false;
            ExportMessage = written.Describe() is { Length: > 0 } partial
                ? $"The export did not finish: {ex.Message}{partial}"
                : $"The PFX was not created: {ex.Message}";
        }
        finally
        {
            IsExporting = false;
        }
    }

    /// <summary>
    /// Parses and analyzes the inputs again, then writes the PFX with the certificate, the private key and the chain in
    /// the order exports use: the intermediates, then a supplied cross-signed copy of the root.
    /// </summary>
    /// <param name="snapshot">The inputs.</param>
    /// <param name="trustStore">The trust store the chain is checked against.</param>
    /// <param name="password">The password that protects the PFX.</param>
    /// <param name="friendlyName">The PFX's friendly name; empty for none.</param>
    /// <param name="includeRoot">Whether the root CA certificate is included.</param>
    /// <param name="includeCrossSigned">Whether the optional cross-signed copy of an intermediate is included.</param>
    /// <param name="compatibility">The PFX encryption.</param>
    /// <param name="folder">The folder the files are written in.</param>
    /// <param name="writePem">Whether PEM files are also written.</param>
    /// <param name="localTime">The local time in the file names, or null for the current time.</param>
    /// <returns>The files written and the PFX as read back.</returns>
    /// <exception cref="InvalidOperationException">
    /// There is no usable private key, the key doesn't match or the chain is incomplete, or a certificate of the chain
    /// is no longer in the inputs.
    /// </exception>
    internal static ExportResult Export(InputSnapshot snapshot, ITrustStore trustStore, string password, string friendlyName,
        bool includeRoot, bool includeCrossSigned, PfxCompatibility compatibility, string folder, bool writePem, DateTime? localTime = null)
    {
        using var parsed = InputParser.Parse(snapshot.Certificate, snapshot.Chain, snapshot.Key, snapshot.Passphrase);
        if (parsed.PrivateKey is null)
        {
            throw new InvalidOperationException("No usable private key.");
        }

        var analysis = new ChainAnalyzer(trustStore).Analyze(parsed.Certificates, parsed.PrivateKey);
        if (analysis.KeyMatch is not { Matches: true } || analysis.Missing is not null || analysis.Findings.Any(f => f.Code == FindingCode.ChainTooLong))
        {
            throw new InvalidOperationException("The key and chain did not pass verification.");
        }

        var resolved = analysis.ResolveChain(parsed.Certificates);
        if (resolved.Count != analysis.Chain.Count)
        {
            throw new InvalidOperationException("A certificate in the chain is no longer available.");
        }

        // The chain's intermediates, then a supplied cross-signed copy of its root (for clients without that root).
        if (includeCrossSigned && analysis.OptionalCrossSignedPath is null)
        {
            // E.g. the trusted roots or Mozilla's list changed since the analysis shown.
            throw new InvalidOperationException("The cross-signed certificate chosen for the export no longer applies. Analyze the certificates again.");
        }

        var issuers = analysis.IssuerCertificates(includeRoot, includeCrossSigned);
        var chain = analysis.Resolve(issuers, parsed.Certificates);
        if (chain.Count != issuers.Count)
        {
            throw new InvalidOperationException("A certificate in the chain is no longer available.");
        }

        var leaf = resolved[0];

        return CertificateExporter.Export(new ExportRequest
        {
            OutputFolder = folder,
            WritePemFiles = writePem,
            LocalTime = localTime,
            Pfx = new PfxRequest
            {
                Certificate = leaf,
                PrivateKey = parsed.PrivateKey,
                Chain = chain,
                Password = password,
                FriendlyName = string.IsNullOrWhiteSpace(friendlyName) ? null : friendlyName,
                Compatibility = compatibility,
            },
        });
    }

    /// <summary>The inputs at one moment, for work that runs in the background.</summary>
    /// <param name="Certificate">The text of the Certificate box.</param>
    /// <param name="Chain">The text of the Chain box.</param>
    /// <param name="Key">The text of the Private key box.</param>
    /// <param name="Passphrase">The private key's passphrase.</param>
    /// <param name="HostNames">The host names to check the certificate against.</param>
    internal sealed record InputSnapshot(string Certificate, string Chain, string Key, string Passphrase, IReadOnlyList<string> HostNames);

    /// <summary>The outcome of one analysis of the inputs.</summary>
    /// <param name="Analysis">The chain analysis, or null when no certificate was supplied.</param>
    /// <param name="InputFindings">The findings about the inputs themselves (parsing, passphrase).</param>
    /// <param name="Summary">The summary of what was supplied.</param>
    /// <param name="HasKey">Whether a usable private key was supplied.</param>
    private sealed record AnalysisOutcome(ChainAnalysis? Analysis, IReadOnlyList<Finding> InputFindings, string Summary, bool HasKey);
}
