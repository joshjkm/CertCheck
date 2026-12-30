using System.Globalization;
using CertCheck.Core.Analysis;
using CertCheck.Core.Tls;

namespace CertCheck.App.ViewModels;

/// <summary>Where a Scan List row is in its scan.</summary>
public enum ScanListRowState
{
    /// <summary>Waiting to be scanned.</summary>
    Queued,
    /// <summary>Being scanned.</summary>
    Scanning,
    /// <summary>Scanned; the columns show the result.</summary>
    Done,
    /// <summary>The target couldn't be parsed or scanned.</summary>
    Failed,
    /// <summary>The scan was cancelled before the row was scanned.</summary>
    Cancelled,
}

/// <summary>One host in the Scan List table: its scan state and a one-line presentation of the result.</summary>
/// <param name="target">The target as typed in the list.</param>
public sealed class ScanListRowViewModel(string target) : SeverityItem
{
    /// <summary>Shown in a column that has no value.</summary>
    private const string Dash = "–";

    /// <summary>The codes of the findings about the chain, which the Chain column reports.</summary>
    private static readonly HashSet<FindingCode> ChainCodes =
    [
        FindingCode.MissingIntermediate, FindingCode.OrderIncorrect, FindingCode.UnrelatedCertificate,
        FindingCode.WrongIssuerCertificate, FindingCode.DuplicateCertificate, FindingCode.CrossSignedExtra, FindingCode.SameNameDifferentKey,
        FindingCode.PathLengthExceeded, FindingCode.RootNotTrusted, FindingCode.RootDistrusted, FindingCode.CertificateDistrusted,
        FindingCode.KeyIdentifierMismatch, FindingCode.IssuerNotCa, FindingCode.IssuerCannotSign, FindingCode.SelfSignedLeaf,
    ];

    private ScanListRowState _state = ScanListRowState.Queued;
    private Severity _severity = Severity.Info;
    private string _resultText = "Queued";
    private string _expiresText = Dash;
    private string _chainText = Dash;
    private int? _daysRemaining;
    private bool _isExpired;
    private bool _isExpiringSoon;
    private TlsScanResult? _result;

    /// <summary>Gets the target as typed in the list.</summary>
    public string Target { get; } = target;
    /// <summary>Gets where the row is in its scan.</summary>
    public ScanListRowState State => _state;
    /// <summary>Gets the Result column: the state, "OK", the summary of the verdict, or why the scan failed.</summary>
    public string ResultText => _resultText;
    /// <summary>Gets the Expires column, e.g. "2027-02-01 (68 d)", or a dash.</summary>
    public string ExpiresText => _expiresText;
    /// <summary>Gets the Chain column: the title of the worst chain problem, "OK", or a dash.</summary>
    public string ChainText => _chainText;
    /// <summary>Gets the days until the server certificate expires, or null when it isn't known.</summary>
    public int? DaysRemaining => _daysRemaining;
    /// <summary>Gets a value indicating whether the server certificate has expired.</summary>
    public bool IsExpired => _isExpired;
    /// <summary>Gets a value indicating whether the server certificate expires soon (and hasn't expired).</summary>
    public bool IsExpiringSoon => _isExpiringSoon;
    /// <summary>Gets a value indicating whether the Chain column names a problem.</summary>
    public bool HasChainProblem => _chainText != "OK" && _chainText != Dash;
    /// <summary>Gets the scan result, or null when the row hasn't been scanned.</summary>
    public TlsScanResult? Result => _result;
    /// <summary>
    /// Gets the row's severity: the verdict's for a finished scan, Error for a failure, otherwise Info.
    /// </summary>
    public override Severity Severity => _severity;

    /// <summary>
    /// Gets a value indicating whether the row can be opened on the Scan Website page: it was scanned, or it failed and
    /// is scanned there live.
    /// </summary>
    public bool CanOpen => _state is ScanListRowState.Done or ScanListRowState.Failed;

    /// <summary>
    /// Gets the sort key: failed first, then finished scans by days left (soonest first), then everything else.
    /// </summary>
    public (int Group, int Days) SortKey => _state switch
    {
        ScanListRowState.Failed => (0, 0),
        ScanListRowState.Done => (1, _daysRemaining ?? int.MaxValue),
        _ => (2, 0),
    };

    /// <summary>Marks the row as waiting to be scanned.</summary>
    public void MarkQueued() => Apply(ScanListRowState.Queued, Severity.Info, "Queued");

    /// <summary>Marks the row as being scanned.</summary>
    public void MarkScanning() => Apply(ScanListRowState.Scanning, Severity.Info, "Scanning…");

    /// <summary>Marks the row as cancelled.</summary>
    public void MarkCancelled() => Apply(ScanListRowState.Cancelled, Severity.Info, "Cancelled");

    /// <summary>Marks the row as failed.</summary>
    /// <param name="message">Why the target couldn't be parsed or scanned, shown in the Result column.</param>
    public void MarkFailed(string message) => Apply(ScanListRowState.Failed, Severity.Error, message);

    /// <summary>Marks the row as scanned and fills in its columns from the result.</summary>
    /// <param name="result">The scan result.</param>
    /// <param name="now">The time the days left are counted from.</param>
    public void MarkDone(TlsScanResult result, DateTimeOffset now)
    {
        var findings = result.AllFindings.ToList();
        var verdict = VerdictViewModel.FromFindings(findings, "OK", string.Empty);
        var leaf = result.Analysis.Chain.Count > 0
            ? result.Analysis.Chain[0].Certificate
            : result.ServedCertificates.FirstOrDefault();

        int? days = leaf?.DaysRemaining(now);
        var expiresText = leaf is null || days is null
            ? Dash
            : string.Create(CultureInfo.InvariantCulture, $"{ChainItemViewModel.Date(leaf.NotAfter)} ({days} d)");
        var expired = findings.Any(f => f.Code == FindingCode.Expired);
        var expiringSoon = !expired && findings.Any(f => f.Code == FindingCode.ExpiringSoon);
        var chainText = result.Analysis.Findings
            .Where(f => f.Severity >= Severity.Warning && ChainCodes.Contains(f.Code))
            .OrderByDescending(f => f.Severity)
            .FirstOrDefault()?.Title ?? "OK";

        Apply(ScanListRowState.Done, verdict.Severity, verdict.Severity == Severity.Ok ? "OK" : verdict.Summary,
            expiresText, chainText, days, expired, expiringSoon, result);
    }

    /// <summary>
    /// Sets the row's state and columns, and raises change notifications for the computed properties that changed.
    /// </summary>
    private void Apply(ScanListRowState state, Severity severity, string resultText, string expiresText = Dash, string chainText = Dash,
        int? days = null, bool expired = false, bool expiringSoon = false, TlsScanResult? result = null)
    {
        var sortKeyBefore = SortKey;
        var canOpenBefore = CanOpen;
        var chainProblemBefore = HasChainProblem;
        var severityBefore = _severity;

        var stateChanged = SetProperty(ref _state, state, nameof(State));
        SetProperty(ref _severity, severity, nameof(Severity));
        SetProperty(ref _resultText, resultText, nameof(ResultText));
        SetProperty(ref _expiresText, expiresText, nameof(ExpiresText));
        SetProperty(ref _chainText, chainText, nameof(ChainText));
        SetProperty(ref _daysRemaining, days, nameof(DaysRemaining));
        SetProperty(ref _isExpired, expired, nameof(IsExpired));
        SetProperty(ref _isExpiringSoon, expiringSoon, nameof(IsExpiringSoon));
        SetProperty(ref _result, result, nameof(Result));

        if (severityBefore != severity)
        {
            OnPropertyChanged(nameof(IsOk));
            OnPropertyChanged(nameof(IsInfo));
            OnPropertyChanged(nameof(IsWarning));
            OnPropertyChanged(nameof(IsError));
        }

        if (HasChainProblem != chainProblemBefore)
        {
            OnPropertyChanged(nameof(HasChainProblem));
        }

        if (stateChanged && CanOpen != canOpenBefore)
        {
            OnPropertyChanged(nameof(CanOpen));
        }

        if (SortKey != sortKeyBefore)
        {
            OnPropertyChanged(nameof(SortKey));
        }
    }
}
