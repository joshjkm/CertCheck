using System.Net;
using System.Text;
using CertCheck.Core.Dns;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="PublicSuffixListUpdater"/>: keeping a local copy of the Public Suffix List up to date, with the
/// built-in copy as the fallback.
/// </summary>
public sealed class PublicSuffixListUpdaterTests : IDisposable
{
    /// <summary>The sample list, published 2026-12-01.</summary>
    private static readonly byte[] List = Encoding.UTF8.GetBytes(PublicSuffixListTests.Sample);

    /// <summary>The sample list published a day later, with one more rule.</summary>
    private static readonly byte[] NewerList = Encoding.UTF8.GetBytes(
        PublicSuffixListTests.Sample.Replace("2026-12-01_08-30-00", "2026-12-02_08-30-00", StringComparison.Ordinal) + "\nexample.net\n");

    /// <summary>A built-in list older than the samples, so that a local copy is preferred over it.</summary>
    private static readonly PublicSuffixList OldBuiltIn = PublicSuffixList.Parse(Encoding.UTF8.GetBytes(
        PublicSuffixListTests.Sample.Replace("2026-12-01_08-30-00", "2025-01-01_00-00-00", StringComparison.Ordinal)), minimumRules: 1);

    /// <summary>A temporary folder for local copies, deleted after each test.</summary>
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "certcheck-tests", Guid.NewGuid().ToString("N"));

    /// <summary>The clock the updater uses; the local copies are dated relative to it.</summary>
    private readonly ManualTime _time = new();

    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Deletes the temporary folder.</summary>
    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that without a local copy the built-in list is used, then the list is downloaded and saved, dated now,
    /// to the first folder that can be written.
    /// </summary>
    [Fact]
    public async Task Update_WithoutLocalCopy_DownloadsToFirstWritableFolder()
    {
        // A folder below a file can't be created: stands in for a read-only program folder.
        Directory.CreateDirectory(_folder);
        var blocker = Path.Combine(_folder, "blocker");
        await File.WriteAllTextAsync(blocker, "x", Ct);
        var fallback = Path.Combine(_folder, "fallback");
        var http = new FakeHttp(_ => Ok(List));
        var updater = Updater([Path.Combine(blocker, "program"), fallback], http);

        var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, Ct);

        Assert.Same(OldBuiltIn, local);
        Assert.True(update.Downloaded);
        Assert.Equal(Path.Combine(fallback, PublicSuffixListUpdater.FileName), update.List!.Location);
        Assert.Equal(12, update.List!.RuleCount);
        Assert.Equal(new Uri("https://psl.test.invalid/list.dat"), Assert.Single(http.Requests));
        Assert.Equal(_time.GetUtcNow().UtcDateTime, File.GetLastWriteTimeUtc(update.List!.Location!));
        Assert.StartsWith("Downloaded Public Suffix List of 2026-12-01", update.Message);
    }

    /// <summary>Verifies that a copy checked less than a week ago is kept without a request.</summary>
    [Fact]
    public async Task Update_RecentlyCheckedCopy_IsNotCheckedAgain()
    {
        var path = WriteLocal(List, _time.GetUtcNow().AddDays(-6));
        var http = new FakeHttp(_ => throw new InvalidOperationException("No request expected."));
        var updater = Updater([_folder], http);

        var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, Ct);

        Assert.Equal(path, local.Location);
        Assert.Same(local, update.List);
        Assert.False(update.Downloaded);
        Assert.Empty(http.Requests);
        Assert.Contains("up to date", update.Message);
    }

    /// <summary>
    /// Verifies that a built-in list newer than the local copy is used instead, and that the local copy's recent check
    /// still avoids a request.
    /// </summary>
    [Fact]
    public async Task LoadLocal_NewerBuiltInList_IsPreferredOverAnOlderLocalCopy()
    {
        WriteLocal(List, _time.GetUtcNow().AddDays(-1));
        var builtIn = PublicSuffixList.Parse(NewerList, minimumRules: 1);
        var http = new FakeHttp(_ => throw new InvalidOperationException("No request expected."));
        var updater = new PublicSuffixListUpdater([_folder], new HttpClient(http), _time) { MinimumRules = 1, BuiltIn = builtIn };

        var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, Ct);

        Assert.Same(builtIn, local);
        Assert.Same(builtIn, update.List);
        Assert.Empty(http.Requests);
    }

    /// <summary>
    /// Verifies that a damaged local copy is replaced at once, however recent: only a valid copy records a check.
    /// </summary>
    [Fact]
    public async Task Update_RecentButDamagedCopy_IsReplaced()
    {
        var path = WriteLocal("<html>damaged</html>"u8.ToArray(), _time.GetUtcNow().AddDays(-1));
        var updater = Updater([_folder], new FakeHttp(_ => Ok(List)));

        var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, Ct);

        Assert.Same(OldBuiltIn, local);
        Assert.True(update.Downloaded);
        Assert.Equal(path, update.List!.Location);
        Assert.Equal(List, await File.ReadAllBytesAsync(path, Ct));
    }

    /// <summary>
    /// Verifies that a copy older than a week is replaced in place by the download, dated now, leaving no temporary
    /// file.
    /// </summary>
    [Fact]
    public async Task Update_StaleCopy_IsReplaced()
    {
        var path = WriteLocal(List, _time.GetUtcNow().AddDays(-8));
        var updater = Updater([_folder], new FakeHttp(_ => Ok(NewerList)));

        var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, Ct);

        Assert.True(update.Downloaded);
        Assert.Equal(path, update.List!.Location);
        Assert.Null(update.List!.OrganizationalDomain("example.net"));
        Assert.Equal(NewerList, await File.ReadAllBytesAsync(path, Ct));
        Assert.Equal(_time.GetUtcNow().UtcDateTime, File.GetLastWriteTimeUtc(path));
        Assert.Empty(Directory.GetFiles(_folder, "*.tmp"));
    }

    /// <summary>
    /// Verifies that a web page, a list with too few rules, an HTTP error or a network error keeps the list in use and
    /// the local copy unchanged, and says why.
    /// </summary>
    [Fact]
    public async Task Update_InvalidDownloadOrNetworkError_KeepsTheListInUse()
    {
        var path = WriteLocal(List, _time.GetUtcNow().AddDays(-8));
        var local = Updater([_folder], new FakeHttp(_ => Ok([]))).LoadLocal();

        var responses = new Func<HttpRequestMessage, HttpResponseMessage>[]
        {
            _ => Ok("<html>Sign in</html>"u8.ToArray()),
            _ => Ok(Encoding.UTF8.GetBytes("// ===BEGIN ICANN DOMAINS===\ncom\n")),
            _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
            _ => throw new HttpRequestException("No such host is known."),
            _ => throw new TaskCanceledException("The request timed out."),
        };
        foreach (var respond in responses)
        {
            var update = await Updater([_folder], new FakeHttp(respond), minimumRules: 5).UpdateAsync(local, Ct);
            Assert.Same(local, update.List);
            Assert.False(update.Downloaded);
            Assert.StartsWith("Could not update the Public Suffix List", update.Message);
            Assert.EndsWith($"Keeping {local.Description}.", update.Message);
        }

        Assert.Equal(List, await File.ReadAllBytesAsync(path, Ct));
    }

    /// <summary>Verifies that the update throws <see cref="OperationCanceledException"/> when cancelled.</summary>
    [Fact]
    public async Task Update_Cancelled_Throws()
    {
        using var cancel = new CancellationTokenSource();
        await cancel.CancelAsync();
        var updater = Updater([_folder], new FakeHttp(_ => throw new TaskCanceledException()));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => updater.UpdateAsync(OldBuiltIn, cancel.Token));
    }

    /// <summary>
    /// Verifies that the most recently checked copy that parses is loaded, skipping a newer damaged one.
    /// </summary>
    [Fact]
    public void LoadLocal_PrefersMostRecentlyCheckedValidCopy()
    {
        var first = Path.Combine(_folder, "a");
        var second = Path.Combine(_folder, "b");
        var third = Path.Combine(_folder, "c");
        WriteLocal(List, _time.GetUtcNow().AddDays(-5), first);
        WriteLocal(NewerList, _time.GetUtcNow().AddDays(-2), second);
        WriteLocal("<html>damaged</html>"u8.ToArray(), _time.GetUtcNow().AddDays(-1), third);

        var list = Updater([first, second, third], new FakeHttp(_ => Ok([]))).LoadLocal();

        Assert.Equal(Path.Combine(second, PublicSuffixListUpdater.FileName), list.Location);
    }

    /// <summary>
    /// Creates an updater over <paramref name="folders"/> that downloads through <paramref name="http"/> on the test
    /// clock, with <see cref="OldBuiltIn"/> as its built-in list.
    /// </summary>
    private PublicSuffixListUpdater Updater(IReadOnlyList<string> folders, FakeHttp http, int minimumRules = 1) =>
        new(folders, new HttpClient(http), _time)
        {
            MinimumRules = minimumRules,
            Source = new Uri("https://psl.test.invalid/list.dat"),
            BuiltIn = OldBuiltIn,
        };

    /// <summary>Writes a local copy of the list, dated as last checked at <paramref name="lastChecked"/>.</summary>
    /// <param name="content">The file content.</param>
    /// <param name="lastChecked">The time of the last check, saved as the file's modification time.</param>
    /// <param name="folder">The folder, or null for the temporary folder.</param>
    /// <returns>The path of the file.</returns>
    private string WriteLocal(byte[] content, DateTimeOffset lastChecked, string? folder = null)
    {
        folder ??= _folder;
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, PublicSuffixListUpdater.FileName);
        File.WriteAllBytes(path, content);
        File.SetLastWriteTimeUtc(path, lastChecked.UtcDateTime);
        return path;
    }

    /// <summary>Returns a 200 response with <paramref name="content"/> as its body.</summary>
    private static HttpResponseMessage Ok(byte[] content) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(content) };

    /// <summary>An HTTP handler that records each request and answers it with a function.</summary>
    /// <param name="respond">Answers each request, or throws to simulate a failure.</param>
    private sealed class FakeHttp(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        /// <summary>Gets the URIs requested, in order.</summary>
        public List<Uri?> Requests { get; } = [];

        /// <inheritdoc />
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Requests.Add(request.RequestUri);
            return Task.FromResult(respond(request));
        }
    }

    /// <summary>A clock fixed at 2026-12-05 12:00 UTC.</summary>
    private sealed class ManualTime : TimeProvider
    {
        /// <inheritdoc />
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 5, 12, 0, 0, TimeSpan.Zero);
    }
}
