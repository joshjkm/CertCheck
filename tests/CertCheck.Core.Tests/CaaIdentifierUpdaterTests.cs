using System.Net;
using System.Text;
using CertCheck.Core.Analysis;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="CaaIdentifierUpdater"/>: keeping a local copy of CCADB's CAA identifiers report up to date.
/// </summary>
public sealed class CaaIdentifierUpdaterTests : IDisposable
{
    /// <summary>The sample report, with five rows.</summary>
    private static readonly byte[] Report = Encoding.UTF8.GetBytes(CaaIdentifierListTests.Sample);
    /// <summary>The sample report with one more CA, key identifier AABBCCDD.</summary>
    private static readonly byte[] NewerReport = Encoding.UTF8.GetBytes(CaaIdentifierListTests.Sample +
        "\"CN=Example New CA\",\"AABBCCDD\",\"Example New CA\",\"new.example\"\r\n");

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
    /// Verifies that without a local copy the report is downloaded and saved, dated now, to the first folder that can
    /// be written.
    /// </summary>
    [Fact]
    public async Task Update_WithoutLocalCopy_DownloadsToFirstWritableFolder()
    {
        // A folder below a file can't be created: stands in for a read-only program folder.
        Directory.CreateDirectory(_folder);
        var blocker = Path.Combine(_folder, "blocker");
        await File.WriteAllTextAsync(blocker, "x", Ct);
        var fallback = Path.Combine(_folder, "fallback");
        var http = new FakeHttp(_ => Ok(Report));
        var updater = Updater([Path.Combine(blocker, "program"), fallback], http);

        Assert.Null(updater.LoadLocal());
        var update = await updater.UpdateAsync(null, Ct);

        Assert.True(update.Downloaded);
        Assert.Equal(Path.Combine(fallback, CaaIdentifierUpdater.FileName), update.List?.Location);
        Assert.Equal(5, update.List!.RowCount);
        Assert.Equal(new Uri("https://ccadb.test.invalid/caa.csv"), Assert.Single(http.Requests));
        Assert.Equal(_time.GetUtcNow().UtcDateTime, File.GetLastWriteTimeUtc(update.List.Location!));
        Assert.StartsWith("Downloaded CCADB CAA identifiers", update.Message);
    }

    /// <summary>Verifies that a copy checked less than a week ago is kept without a request.</summary>
    [Fact]
    public async Task Update_RecentlyCheckedCopy_IsNotCheckedAgain()
    {
        var path = WriteLocal(Report, _time.GetUtcNow().AddDays(-6));
        var http = new FakeHttp(_ => throw new InvalidOperationException("No request expected."));
        var updater = Updater([_folder], http);

        var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, Ct);

        Assert.Equal(path, local?.Location);
        Assert.Same(local, update.List);
        Assert.False(update.Downloaded);
        Assert.Empty(http.Requests);
        Assert.Contains("up to date", update.Message);
    }

    /// <summary>
    /// Verifies that a copy older than a week is replaced in place by the download, dated now, leaving no temporary
    /// file.
    /// </summary>
    [Fact]
    public async Task Update_StaleCopy_IsReplaced()
    {
        var path = WriteLocal(Report, _time.GetUtcNow().AddDays(-8));
        var updater = Updater([_folder], new FakeHttp(_ => Ok(NewerReport)));

        var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, Ct);

        Assert.True(update.Downloaded);
        Assert.Equal(path, update.List!.Location);
        Assert.NotNull(update.List.FindByKeyId("AABBCCDD"));
        Assert.Equal(NewerReport, await File.ReadAllBytesAsync(path, Ct));
        Assert.Equal(_time.GetUtcNow().UtcDateTime, File.GetLastWriteTimeUtc(path));
        Assert.Empty(Directory.GetFiles(_folder, "*.tmp"));
    }

    /// <summary>Verifies that a copy dated in the future is downloaded again.</summary>
    [Fact]
    public async Task Update_CopyCheckedInTheFuture_IsCheckedNow()
    {
        WriteLocal(Report, _time.GetUtcNow().AddYears(3));
        var http = new FakeHttp(_ => Ok(Report));
        var updater = Updater([_folder], http);

        await updater.UpdateAsync(updater.LoadLocal(), Ct);

        Assert.Single(http.Requests);
    }

    /// <summary>
    /// Verifies that a web page, a report with too few rows, an HTTP error or a network error keeps the local copy
    /// unchanged and says why.
    /// </summary>
    [Fact]
    public async Task Update_InvalidDownloadOrNetworkError_KeepsLocalCopy()
    {
        var path = WriteLocal(Report, _time.GetUtcNow().AddDays(-8));
        var local = Updater([_folder], new FakeHttp(_ => Ok([]))).LoadLocal();

        var responses = new Func<HttpRequestMessage, HttpResponseMessage>[]
        {
            _ => Ok("<html>Sign in</html>"u8.ToArray()),
            _ => Ok(Encoding.UTF8.GetBytes("Subject Key Identifier (Hex),Recognized CAA Domains\nAABB,a.example\n")),
            _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
            _ => throw new HttpRequestException("No such host is known."),
        };
        foreach (var respond in responses)
        {
            var update = await Updater([_folder], new FakeHttp(respond)).UpdateAsync(local, Ct);
            Assert.Same(local, update.List);
            Assert.False(update.Downloaded);
            Assert.StartsWith("Could not update the CCADB CAA identifiers", update.Message);
            Assert.EndsWith($"Keeping {local!.Description}.", update.Message);
        }

        Assert.Equal(Report, await File.ReadAllBytesAsync(path, Ct));
    }

    /// <summary>
    /// Verifies that a failed download without a local copy returns no list and says there is no local copy.
    /// </summary>
    [Fact]
    public async Task Update_FailureWithoutLocalCopy_ReturnsNoList()
    {
        var update = await Updater([_folder], new FakeHttp(_ => throw new HttpRequestException("offline"))).UpdateAsync(null, Ct);

        Assert.Null(update.List);
        Assert.EndsWith("No local copy.", update.Message);
    }

    /// <summary>Verifies that when no folder can be written the update returns no list and says why.</summary>
    [Fact]
    public async Task Update_NoWritableFolder_SaysSoAndKeepsTheOldList()
    {
        Directory.CreateDirectory(_folder);
        var blocker = Path.Combine(_folder, "blocker");
        await File.WriteAllTextAsync(blocker, "x", Ct);

        var update = await Updater([Path.Combine(blocker, "program")], new FakeHttp(_ => Ok(Report))).UpdateAsync(null, Ct);

        Assert.Null(update.List);
        Assert.Contains("can be written", update.Message);
    }

    /// <summary>Verifies that the update throws <see cref="OperationCanceledException"/> when cancelled.</summary>
    [Fact]
    public async Task Update_Cancelled_Throws()
    {
        using var cancel = new CancellationTokenSource();
        await cancel.CancelAsync();
        var updater = Updater([_folder], new FakeHttp(_ => throw new TaskCanceledException()));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => updater.UpdateAsync(null, cancel.Token));
    }

    /// <summary>
    /// Verifies that an <see cref="HttpClient"/> timeout, which is not a cancellation, keeps the local copy and says
    /// the request timed out.
    /// </summary>
    [Fact]
    public async Task Update_HttpClientTimeout_KeepsLocalCopy()
    {
        WriteLocal(Report, _time.GetUtcNow().AddDays(-8));
        var updater = Updater([_folder], new FakeHttp(_ => throw new TaskCanceledException("The request timed out.")));
        var local = updater.LoadLocal();

        var update = await updater.UpdateAsync(local, Ct);

        Assert.Same(local, update.List);
        Assert.Contains("timed out", update.Message);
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
        WriteLocal(Report, _time.GetUtcNow().AddDays(-5), first);
        WriteLocal(NewerReport, _time.GetUtcNow().AddDays(-2), second);
        WriteLocal("<html>damaged</html>"u8.ToArray(), _time.GetUtcNow().AddDays(-1), third);

        var list = Updater([first, second, third], new FakeHttp(_ => Ok([]))).LoadLocal();

        Assert.Equal(Path.Combine(second, CaaIdentifierUpdater.FileName), list?.Location);
    }

    /// <summary>
    /// Creates an updater over <paramref name="folders"/> that downloads through <paramref name="http"/> on the test
    /// clock, requiring three rows.
    /// </summary>
    private CaaIdentifierUpdater Updater(IReadOnlyList<string> folders, FakeHttp http) =>
        new(folders, new HttpClient(http), _time) { MinimumRows = 3, Source = new Uri("https://ccadb.test.invalid/caa.csv") };

    /// <summary>Writes a local copy of the report, dated as last checked at <paramref name="lastChecked"/>.</summary>
    /// <param name="content">The file content.</param>
    /// <param name="lastChecked">The time of the last check, saved as the file's modification time.</param>
    /// <param name="folder">The folder, or null for the temporary folder.</param>
    /// <returns>The path of the file.</returns>
    private string WriteLocal(byte[] content, DateTimeOffset lastChecked, string? folder = null)
    {
        folder ??= _folder;
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, CaaIdentifierUpdater.FileName);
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

    /// <summary>A clock fixed at 2026-11-25 12:00 UTC.</summary>
    private sealed class ManualTime : TimeProvider
    {
        /// <inheritdoc />
        public override DateTimeOffset GetUtcNow() => new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);
    }
}
