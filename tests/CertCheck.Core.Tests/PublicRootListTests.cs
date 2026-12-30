using System.Globalization;
using System.Net;
using System.Text;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="PublicRootList"/> (Mozilla's root list from curl's CA bundle), <see cref="CaBundleUpdater"/>,
/// and the cross-checks against the list in operating system root lookups and chain analysis.
/// </summary>
public sealed class PublicRootListTests : IDisposable
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    /// <summary>
    /// A second root, unrelated to the standard hierarchy: the root in Mozilla's list or a cross-signer in most tests.
    /// </summary>
    private static readonly TestCert OtherRoot = TestPki.Root("CertCheck Public Root CA");
    /// <summary>A third root: a root only this computer trusts, or the extra root in a newer bundle.</summary>
    private static readonly TestCert ThirdRoot = TestPki.Root("CertCheck Third Root CA");

    /// <summary>Unique temporary folder for this test instance, deleted by <see cref="Dispose"/>.</summary>
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "certcheck-tests", Guid.NewGuid().ToString("N"));
    /// <summary>The fixed clock used by the updater and for the expected file times.</summary>
    private readonly ManualTime _time = new();

    /// <summary>Deletes the temporary folder.</summary>
    public void Dispose()
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }
    }

    // ---- Parsing ----

    /// <summary>
    /// Verifies that parsing keeps only roots, skipping intermediates and damaged blocks, and reads the Mozilla date.
    /// </summary>
    [Fact]
    public void Parse_KeepsRootsSkipsOthersAndReadsMozillaDate()
    {
        const string broken = "Broken\n======\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        var content = Encoding.UTF8.GetBytes(TestBundles.Text(Pki.Root, Pki.Intermediate, OtherRoot) + broken);

        using var list = PublicRootList.Parse(content, minimumRoots: 2);

        Assert.Equal([Pki.Root.Sha256, OtherRoot.Sha256], list.Roots.Select(r => r.Sha256Fingerprint));
        Assert.Equal(new DateTimeOffset(2026, 11, 5, 4, 12, 1, TimeSpan.Zero), list.MozillaDate);
        Assert.Contains("2026-11-05", list.Description);
    }

    /// <summary>Verifies that a self-issued certificate signed by another key is not accepted as a root.</summary>
    [Fact]
    public void Parse_SkipsSelfIssuedCertificateThatIsNotSelfSigned()
    {
        // Subject equals issuer, but it is signed by another key: the chain analysis would not treat it as a root.
        var selfIssued = TestPki.Intermediate(OtherRoot, "CertCheck Public Root CA");
        using (var ossl = selfIssued.ToOssl())
        {
            Assert.True(ossl.Info.IsSelfIssued);
            Assert.False(ossl.Info.IsSelfSigned);
        }

        using var list = PublicRootList.Parse(TestBundles.Bytes(Pki.Root, selfIssued), minimumRoots: 1);

        Assert.Equal([Pki.Root.Sha256], list.Roots.Select(r => r.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that a damaged <c>TRUSTED CERTIFICATE</c> block is skipped without failing the parse.
    /// </summary>
    [Fact]
    public void Parse_SkipsMalformedTrustedCertificateBlock()
    {
        const string malformed = "Damaged\n=======\n-----BEGIN TRUSTED CERTIFICATE-----\nMIIB$$$$not*base64\n-----END TRUSTED CERTIFICATE-----\n";
        var content = Encoding.UTF8.GetBytes(TestBundles.Text(Pki.Root, OtherRoot) + malformed);

        using var list = PublicRootList.Parse(content, minimumRoots: 2);

        Assert.Equal(2, list.Roots.Count);
    }

    /// <summary>
    /// Verifies that the description shows the Mozilla date in the same form under a culture with another calendar.
    /// </summary>
    [Fact]
    public void Description_UsesTheSameDateInEveryCulture()
    {
        CultureInfo thai;
        try
        {
            thai = new CultureInfo("th-TH");
        }
        catch (CultureNotFoundException)
        {
            // Globalization-invariant mode (e.g. some containers) has no culture data to test with.
            Assert.Skip("Culture data is not available (globalization-invariant mode).");
            return;
        }

        var culture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = thai;
            using var list = TestBundles.List(Pki.Root);

            Assert.Contains("2026-11-05", list.Description);
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
        }
    }

    /// <summary>
    /// Verifies that content that is not a CA bundle (e.g. a sign-in page) or has too few roots is rejected.
    /// </summary>
    [Fact]
    public void Parse_RejectsContentThatIsNotABundleOrTooSmall()
    {
        Assert.Throws<InvalidDataException>(() => PublicRootList.Parse("<html><body>Sign in to continue</body></html>"u8));
        Assert.Throws<InvalidDataException>(() => PublicRootList.Parse(TestBundles.Bytes(Pki.Root, OtherRoot), minimumRoots: 3));
    }

    /// <summary>
    /// Verifies that a root re-issued with the same name and key counts as the listed root, and that issuers are found.
    /// </summary>
    [Fact]
    public void ContainsEquivalent_MatchesSameCaReissuedWithSameKey()
    {
        var reissued = TestPki.Root("CertCheck Test Root CA", notBefore: TestPki.LongAgo.AddYears(1), reuseKey: Pki.Root.Key);
        using var list = TestBundles.List(Pki.Root);
        using var reissuedRoot = reissued.ToOssl();
        using var other = OtherRoot.ToOssl();
        using var intermediate = Pki.Intermediate.ToOssl();

        Assert.NotEqual(Pki.Root.Sha256, reissued.Sha256);
        Assert.True(list.ContainsEquivalent(reissuedRoot));
        Assert.False(list.ContainsEquivalent(other));
        Assert.Equal(Pki.Root.Sha256, list.FindIssuer(intermediate)?.Sha256Fingerprint);
    }

    // ---- Updating the local copy ----

    /// <summary>
    /// Verifies that with no local copy, the bundle is downloaded unconditionally into the first writable folder.
    /// </summary>
    [Fact]
    public async Task Update_WithoutLocalCopy_DownloadsToFirstWritableFolder()
    {
        // A folder cannot be created below a file, so this stands in for a read-only program folder.
        Directory.CreateDirectory(_folder);
        var blocker = Path.Combine(_folder, "blocker");
        await File.WriteAllTextAsync(blocker, "x", TestContext.Current.CancellationToken);
        var fallback = Path.Combine(_folder, "fallback");
        var http = new FakeHttp(_ => Ok(TestBundles.Bytes(Pki.Root, OtherRoot)));
        var updater = Updater([Path.Combine(blocker, "program"), fallback], http);

        Assert.Null(updater.LoadLocal());
        var update = await updater.UpdateAsync(null, TestContext.Current.CancellationToken);

        Assert.True(update.Downloaded);
        Assert.Equal(Path.Combine(fallback, CaBundleUpdater.FileName), update.List?.Location);
        Assert.Equal(2, update.List!.Roots.Count);
        Assert.Null(Assert.Single(http.IfModifiedSince));
        Assert.Equal(_time.GetUtcNow().UtcDateTime, File.GetLastWriteTimeUtc(update.List.Location!));
    }

    /// <summary>Verifies that a copy checked within the maximum age is used without contacting the server.</summary>
    [Fact]
    public async Task Update_RecentlyCheckedCopy_IsNotCheckedAgain()
    {
        var path = WriteLocal(TestBundles.Bytes(Pki.Root, OtherRoot), _time.GetUtcNow().AddDays(-29));
        var http = new FakeHttp(_ => throw new InvalidOperationException("No request expected."));
        var updater = Updater([_folder], http);

        using var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, TestContext.Current.CancellationToken);

        Assert.Equal(path, local?.Location);
        Assert.Same(local, update.List);
        Assert.False(update.Downloaded);
        Assert.Empty(http.IfModifiedSince);
    }

    /// <summary>
    /// Verifies that a stale copy the server reports as not modified is kept and its file time marks it as checked.
    /// </summary>
    [Fact]
    public async Task Update_StaleCopyUnchangedOnServer_IsMarkedChecked()
    {
        var lastChecked = _time.GetUtcNow().AddDays(-31);
        var path = WriteLocal(TestBundles.Bytes(Pki.Root, OtherRoot), lastChecked);
        var http = new FakeHttp(_ => new HttpResponseMessage(HttpStatusCode.NotModified));
        var updater = Updater([_folder], http);

        using var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, TestContext.Current.CancellationToken);

        Assert.Same(local, update.List);
        Assert.False(update.Downloaded);
        Assert.Equal(_time.GetUtcNow().UtcDateTime, File.GetLastWriteTimeUtc(path));

        // The conditional request uses the bundle's own date (its Mozilla date), not the file's.
        Assert.NotEqual(lastChecked, local!.MozillaDate);
        Assert.Equal(local.MozillaDate, Assert.Single(http.IfModifiedSince));
    }

    /// <summary>
    /// Verifies that a bundle without a Mozilla date is checked with the time of its last check as If-Modified-Since.
    /// </summary>
    [Fact]
    public async Task Update_BundleWithoutMozillaDate_AsksWithLastCheckTime()
    {
        var lastChecked = _time.GetUtcNow().AddDays(-31);
        var undated = TestBundles.Text(Pki.Root, OtherRoot).Replace(TestBundles.MozillaDateLine, "## Certificate data from Mozilla", StringComparison.Ordinal);
        WriteLocal(Encoding.UTF8.GetBytes(undated), lastChecked);
        var http = new FakeHttp(_ => new HttpResponseMessage(HttpStatusCode.NotModified));
        var updater = Updater([_folder], http);

        using var local = updater.LoadLocal();
        await updater.UpdateAsync(local, TestContext.Current.CancellationToken);

        Assert.Null(local!.MozillaDate);
        Assert.Equal(lastChecked, Assert.Single(http.IfModifiedSince));
    }

    /// <summary>
    /// Verifies that a stale copy is replaced in place when the server has a newer bundle, leaving no temporary files.
    /// </summary>
    [Fact]
    public async Task Update_StaleCopyChangedOnServer_IsReplaced()
    {
        var path = WriteLocal(TestBundles.Bytes(Pki.Root, OtherRoot), _time.GetUtcNow().AddDays(-31));
        var newer = TestBundles.Bytes(Pki.Root, OtherRoot, ThirdRoot);
        var http = new FakeHttp(_ => Ok(newer));
        var updater = Updater([_folder], http);

        using var local = updater.LoadLocal();
        var update = await updater.UpdateAsync(local, TestContext.Current.CancellationToken);

        Assert.True(update.Downloaded);
        Assert.Equal(3, update.List!.Roots.Count);
        Assert.Equal(path, update.List.Location);
        Assert.Equal(newer, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.Empty(Directory.GetFiles(_folder, "*.tmp"));
    }

    /// <summary>Verifies that a copy whose last check time is in the future is checked again now.</summary>
    [Fact]
    public async Task Update_CopyCheckedInTheFuture_IsCheckedNow()
    {
        // The clock was wrong (ahead) when the copy was saved: it must not count as checked for years.
        WriteLocal(TestBundles.Bytes(Pki.Root, OtherRoot), _time.GetUtcNow().AddYears(3));
        var http = new FakeHttp(_ => new HttpResponseMessage(HttpStatusCode.NotModified));
        var updater = Updater([_folder], http);

        using var local = updater.LoadLocal();
        await updater.UpdateAsync(local, TestContext.Current.CancellationToken);

        Assert.Single(http.IfModifiedSince);
    }

    /// <summary>Verifies that a not-modified answer for a list without a file keeps that list.</summary>
    [Fact]
    public async Task Update_NotModifiedForListWithoutFile_KeepsList()
    {
        using var list = TestBundles.List(Pki.Root, OtherRoot);
        var updater = Updater([_folder], new FakeHttp(_ => new HttpResponseMessage(HttpStatusCode.NotModified)));

        var update = await updater.UpdateAsync(list, TestContext.Current.CancellationToken);

        Assert.Same(list, update.List);
        Assert.False(update.Downloaded);
    }

    /// <summary>
    /// Verifies that a response without a Content-Length stops being read once it exceeds the size limit.
    /// </summary>
    [Fact]
    public async Task Update_OversizedResponseWithoutLength_StopsReading()
    {
        // E.g. a proxy's endless chunked response: there is no Content-Length, so the limit applies while reading.
        var body = new EndlessStream();
        var http = new FakeHttp(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body) });
        var updater = Updater([_folder], http);

        var update = await updater.UpdateAsync(null, TestContext.Current.CancellationToken);

        Assert.Null(update.List);
        Assert.Contains("too large", update.Message);
        Assert.InRange(body.BytesRead, 1, 5 * 1024 * 1024);
    }

    /// <summary>
    /// Verifies that a sign-in page or a network error keeps the local copy and its file unchanged and says why.
    /// </summary>
    [Fact]
    public async Task Update_InvalidDownloadOrNetworkError_KeepsLocalCopy()
    {
        var original = TestBundles.Bytes(Pki.Root, OtherRoot);
        var path = WriteLocal(original, _time.GetUtcNow().AddDays(-31));
        using var local = Updater([_folder], new FakeHttp(_ => Ok([]))).LoadLocal();

        var portal = await Updater([_folder], new FakeHttp(_ => Ok("<html>Sign in</html>"u8.ToArray())))
            .UpdateAsync(local, TestContext.Current.CancellationToken);
        var offline = await Updater([_folder], new FakeHttp(_ => throw new HttpRequestException("No such host is known.")))
            .UpdateAsync(local, TestContext.Current.CancellationToken);

        foreach (var update in new[] { portal, offline })
        {
            Assert.Same(local, update.List);
            Assert.False(update.Downloaded);
            Assert.StartsWith("Could not update the CA bundle", update.Message);
        }

        Assert.Equal(original, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
    }

    /// <summary>Verifies that the most recently checked valid copy is loaded, skipping a newer damaged one.</summary>
    [Fact]
    public void LoadLocal_PrefersMostRecentlyCheckedValidCopy()
    {
        var first = Path.Combine(_folder, "a");
        var second = Path.Combine(_folder, "b");
        var third = Path.Combine(_folder, "c");
        WriteLocal(TestBundles.Bytes(Pki.Root, OtherRoot), _time.GetUtcNow().AddDays(-20), first);
        WriteLocal(TestBundles.Bytes(Pki.Root, OtherRoot, ThirdRoot), _time.GetUtcNow().AddDays(-2), second);
        WriteLocal("damaged"u8.ToArray(), _time.GetUtcNow().AddDays(-1), third);

        using var list = Updater([first, second, third], new FakeHttp(_ => Ok([]))).LoadLocal();

        Assert.Equal(Path.Combine(second, CaBundleUpdater.FileName), list?.Location);
    }

    // ---- Windows root lookup with Mozilla candidates ----

    /// <summary>
    /// Verifies that the operating system is asked about the matching Mozilla root first, and its answer is used.
    /// </summary>
    [Fact]
    public void SystemTrustStore_AsksOperatingSystemAboutMozillaCandidateFirst()
    {
        // Like Windows: it trusts the self-signed root when shown it, but anchors the intermediate elsewhere (through a
        // cross-signed copy from AIA).
        var source = new MapRootSource { [Pki.Root.Sha256] = Pki.Root, [Pki.Intermediate.Sha256] = OtherRoot };
        using var store = new SystemTrustStore([], [], "Test system store", source);
        store.UsePublicRoots(TestBundles.List(Pki.Root));
        using var intermediate = Pki.Intermediate.ToOssl();

        Assert.True(store.TryAddSystemRoot(intermediate, TestContext.Current.CancellationToken));
        Assert.Equal(Pki.Root.Sha256, store.FindIssuer(intermediate)?.Sha256Fingerprint);
        Assert.Equal([Pki.Root.Sha256], source.Queried);
    }

    /// <summary>
    /// Verifies that the certificate itself is looked up when the operating system declines the Mozilla candidate.
    /// </summary>
    [Fact]
    public void SystemTrustStore_FallsBackToCertificateWhenOperatingSystemDeclinesCandidate()
    {
        var source = new MapRootSource();
        using var store = new SystemTrustStore([], [], "Test system store", source);
        store.UsePublicRoots(TestBundles.List(Pki.Root));
        using var intermediate = Pki.Intermediate.ToOssl();

        Assert.False(store.TryAddSystemRoot(intermediate, TestContext.Current.CancellationToken));
        Assert.Equal([Pki.Root.Sha256, Pki.Intermediate.Sha256], source.Queried);
        Assert.Empty(store.Roots);
    }

    // ---- Cross-checks in the analysis ----

    /// <summary>Verifies that a trusted root in Mozilla's list is reported as such and marked in the chain.</summary>
    [Fact]
    public void Analysis_TrustedRootInMozillaList_SaysSo()
    {
        using var store = Pki.TrustStore();
        store.UsePublicRoots(TestBundles.List(Pki.Root));

        var analysis = Analyze(store, null, Pki.Leaf, Pki.Intermediate);

        Assert.True(analysis.IsTrusted);
        Assert.Contains("Mozilla's root list", Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootTrusted).Detail);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.RootNotInPublicList);
        Assert.Equal([null, null, true], analysis.Chain.Select(e => e.InPublicRootList));
    }

    /// <summary>Verifies that a trusted root missing from Mozilla's list is reported as information.</summary>
    [Fact]
    public void Analysis_TrustedRootNotInMozillaList_IsReportedAsInfo()
    {
        using var store = Pki.TrustStore();
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var analysis = Analyze(store, null, Pki.Leaf, Pki.Intermediate);

        Assert.True(analysis.IsTrusted);
        Assert.Equal(Severity.Info, Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootNotInPublicList).Severity);
        Assert.False(analysis.Chain[^1].InPublicRootList);
    }

    /// <summary>
    /// Verifies that a trusted root outside Mozilla's list but cross-signed by a listed root is reported as trusted by
    /// Mozilla-based clients too.
    /// </summary>
    [Fact]
    public void Analysis_TrustedRootNotInMozillaListButCrossSignedByOneThatIs_SaysMozillaClientsTrustIt()
    {
        // Like a GoDaddy-issued site on Windows: GoDaddy TLS Root CA - R1 is trusted here but not yet in Mozilla's
        // list; the server also sends R1 cross-signed by Go Daddy Root Certificate Authority - G2, which is.
        var crossSigned = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = new InMemoryTrustStore([Pki.Root.ToOssl(), OtherRoot.ToOssl()], "Test trust store");
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var analysis = Analyze(store, new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent },
            Pki.Leaf, Pki.Intermediate, crossSigned, OtherRoot);

        Assert.Equal(Pki.Root.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        Assert.False(analysis.Chain[^1].InPublicRootList);
        var note = Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootNotInPublicList);
        Assert.Equal(Severity.Info, note.Severity);
        Assert.Contains("but cross-signed", note.Title);
        Assert.Contains("so they trust it too", note.Detail);
        Assert.DoesNotContain("private or internal CA", note.Detail);
        Assert.True(Assert.Single(analysis.CrossSignedPaths).RootInPublicList);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.UnrelatedCertificate);
    }

    /// <summary>
    /// Verifies that of two cross-signed copies, exports include the one whose root is in Mozilla's list.
    /// </summary>
    [Fact]
    public void Analysis_TwoCrossSignedCopies_IncludesTheOneWhoseRootIsInMozillasList()
    {
        // The first copy leads to a root only this computer trusts, the second to one in Mozilla's list.
        var privateCopy = TestPki.Intermediate(ThirdRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var publicCopy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = new InMemoryTrustStore([Pki.Root.ToOssl(), ThirdRoot.ToOssl()], "Test trust store");
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var analysis = Analyze(store, null, Pki.Leaf, Pki.Intermediate, privateCopy, publicCopy);

        Assert.Equal(2, analysis.CrossSignedPaths.Count);
        Assert.Equal(publicCopy.Sha256, Assert.Single(analysis.CrossSignedPaths, p => p.IsIncluded).Certificates[0].Sha256Fingerprint);
        Assert.Contains("but cross-signed", Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootNotInPublicList).Title);
        Assert.Contains("exports use the cross-signed copy at position #4",
            Assert.Single(analysis.Findings, f => f.CertificateFingerprint == privateCopy.Sha256).Detail);
    }

    /// <summary>
    /// Verifies that a cross-signed copy leading to a privately trusted root is not exported when the chain's root is
    /// in Mozilla's list.
    /// </summary>
    [Fact]
    public void Analysis_CopyLeadingToAPrivateRoot_IsNotExportedWhenTheChainsRootIsInMozillasList()
    {
        var privateCopy = TestPki.Intermediate(ThirdRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = new InMemoryTrustStore([Pki.Root.ToOssl(), ThirdRoot.ToOssl()], "Test trust store");
        store.UsePublicRoots(TestBundles.List(Pki.Root));

        var analysis = Analyze(store, null, Pki.Leaf, Pki.Intermediate, privateCopy);

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.True(path.RootTrusted);
        Assert.False(path.RootInPublicList);
        Assert.False(path.IsIncluded);
        Assert.Equal([Pki.Intermediate.Sha256], analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that the root of a cross-signed path is looked up with the operating system, like the chain's root.
    /// </summary>
    [Fact]
    public void Analysis_CrossSignedPathRoot_IsLookedUpWithTheOperatingSystemLikeTheChainsRoot()
    {
        // Like Windows before it has downloaded the cross-signing root: it trusts it when asked.
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var source = new MapRootSource { [OtherRoot.Sha256] = OtherRoot };
        using var store = new SystemTrustStore([Pki.Root.ToOssl()], [], "Test system store", source);

        var analysis = Analyze(store, null, Pki.Leaf, Pki.Intermediate, copy, OtherRoot);

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.True(path.RootTrusted);
        Assert.True(path.IsIncluded);
        Assert.Equal([OtherRoot.Sha256], source.Queried);
        Assert.DoesNotContain("not trusted", Assert.Single(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra).Detail);
    }

    /// <summary>
    /// Verifies that without a Mozilla list nothing is compared with it and the findings do not mention it.
    /// </summary>
    [Fact]
    public void Analysis_WithoutMozillaList_HasNoCrossCheck()
    {
        using var store = Pki.TrustStore();

        var analysis = Analyze(store, null, Pki.Leaf, Pki.Intermediate);

        Assert.All(analysis.Chain, e => Assert.Null(e.InPublicRootList));
        Assert.DoesNotContain("Mozilla", Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootTrusted).Detail);
    }

    /// <summary>
    /// Verifies that a server chain ending at a Mozilla root not trusted here is complete, with warnings only.
    /// </summary>
    [Fact]
    public void Analysis_ServerChainToMozillaRootNotTrustedHere_IsCompleteWithWarning()
    {
        using var store = InMemoryTrustStore.Empty;
        store.UsePublicRoots(TestBundles.List(Pki.Root));

        var analysis = Analyze(store, new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, Pki.Leaf, Pki.Intermediate);

        Assert.True(analysis.IsComplete);
        Assert.False(analysis.IsTrusted);
        Assert.Null(analysis.Missing);
        Assert.Equal(CertificateSource.PublicRootList, analysis.Chain[^1].Source);
        Assert.Equal(ChainRole.Root, analysis.Chain[^1].Role);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.MissingIntermediate);
        var notTrusted = Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootNotTrusted);
        Assert.Equal(Severity.Warning, notTrusted.Severity);
        Assert.Contains("Mozilla's root list", notTrusted.Detail);
        var openSsl = Assert.Single(analysis.Findings, f => f.Code == FindingCode.OpenSslVerifyFailed);
        Assert.Equal(Severity.Warning, openSsl.Severity);
        Assert.Contains("Mozilla", openSsl.Title);
        Assert.Equal(Severity.Warning, analysis.OverallSeverity);
    }

    /// <summary>
    /// Verifies that a supplied root not trusted here is a warning if it is in Mozilla's list and an error otherwise.
    /// </summary>
    [Fact]
    public void Analysis_SuppliedRootNotTrustedHere_IsWarningOnlyWhenInMozillaList()
    {
        var options = new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent };
        using var withList = InMemoryTrustStore.Empty;
        withList.UsePublicRoots(TestBundles.List(Pki.Root));
        using var withoutList = InMemoryTrustStore.Empty;

        var publicRoot = Analyze(withList, options, Pki.Leaf, Pki.Intermediate, Pki.Root);
        var privateRoot = Analyze(withoutList, options, Pki.Leaf, Pki.Intermediate, Pki.Root);

        Assert.Equal(Severity.Warning, Assert.Single(publicRoot.Findings, f => f.Code == FindingCode.RootNotTrusted).Severity);
        Assert.Equal(CertificateSource.Provided, publicRoot.Chain[^1].Source);
        Assert.Equal(Severity.Error, Assert.Single(privateRoot.Findings, f => f.Code == FindingCode.RootNotTrusted).Severity);
    }

    /// <summary>
    /// Verifies that resolving the chain uses the Mozilla list the analysis used, even after that list is replaced.
    /// </summary>
    [Fact]
    public void ResolveChain_FindsRootFromTheMozillaListTheAnalysisUsed()
    {
        using var store = InMemoryTrustStore.Empty;
        using var used = TestBundles.List(Pki.Root);
        using var newer = TestBundles.List(OtherRoot);
        store.UsePublicRoots(used);
        var supplied = new[] { Pki.Leaf.ToOssl(), Pki.Intermediate.ToOssl() };
        try
        {
            var analysis = new ChainAnalyzer(store).Analyze(supplied, null, cancellationToken: TestContext.Current.CancellationToken);

            // An update replaces the list, and the new one no longer has the root.
            store.UsePublicRoots(newer);
            var chain = analysis.ResolveChain(supplied);

            Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, Pki.Root.Sha256], chain.Select(c => c.Sha256Fingerprint));
        }
        finally
        {
            Array.ForEach(supplied, c => c.Dispose());
        }
    }

    /// <summary>Verifies that a trust anchor that is not self-signed is not compared with Mozilla's list.</summary>
    [Fact]
    public void Analysis_AnchorThatIsNotSelfSigned_IsNotComparedWithMozillaList()
    {
        // E.g. a public intermediate or cross-certificate installed in the Windows Root store.
        using var store = new InMemoryTrustStore([Pki.Intermediate.ToOssl()], "Test trust store");
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var analysis = Analyze(store, null, Pki.Leaf);

        Assert.True(analysis.IsTrusted);
        Assert.Equal(ChainRole.Intermediate, analysis.Chain[^1].Role);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.RootNotInPublicList);
        Assert.DoesNotContain("Mozilla", Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootTrusted).Detail);
    }

    /// <summary>
    /// Verifies that a supplied root matching an expired Mozilla copy only by name and key is not credited to the list.
    /// </summary>
    [Fact]
    public void Analysis_SuppliedRootThatOnlyMatchesMozillasRoot_IsNotCreditedToMozillasList()
    {
        // Mozilla's copy of the CA (same name and key) has expired; the server sends a valid re-issue. OpenSSL
        // passes only with the supplied copy, so the result must not say that Mozilla's root made it pass.
        var expiredCopy = TestPki.Root("CertCheck Test Root CA", notAfter: TestPki.LongAgo.AddYears(1), reuseKey: Pki.Root.Key);
        using var store = InMemoryTrustStore.Empty;
        store.UsePublicRoots(TestBundles.List(expiredCopy));

        var analysis = Analyze(store, new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, Pki.Leaf, Pki.Intermediate, Pki.Root);

        Assert.True(analysis.Chain[^1].InPublicRootList);
        var openSsl = Assert.Single(analysis.Findings, f => f.Code == FindingCode.OpenSslVerifyFailed);
        Assert.Equal(Severity.Error, openSsl.Severity);
        Assert.Contains("supplied root", openSsl.Title);
    }

    // ---- Mozilla's root and a supplied cross-signed copy of it ----

    /// <summary>The server-sent options of these tests.</summary>
    private static readonly ChainAnalysisOptions ServerSent = new() { SourceKind = ChainSourceKind.ServerSent };

    /// <summary>
    /// Verifies that sending a cross-signed copy of a Mozilla root, whose own root is unknown, doesn't make the chain
    /// incomplete.
    /// </summary>
    [Fact]
    public void Analysis_CopyOfAMozillaRootLeadingNowhere_StillEndsAtMozillasRoot()
    {
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = InMemoryTrustStore.Empty;
        store.UsePublicRoots(TestBundles.List(Pki.Root));

        var analysis = Analyze(store, ServerSent, Pki.Leaf, Pki.Intermediate, copy);

        Assert.True(analysis.IsComplete);
        Assert.Null(analysis.Missing);
        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, Pki.Root.Sha256], analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
        Assert.Equal(CertificateSource.PublicRootList, analysis.Chain[^1].Source);
        Assert.Equal(copy.Sha256, Assert.Single(analysis.CrossSignedPaths).Certificates[0].Sha256Fingerprint);
        Assert.Equal(Severity.Warning, analysis.OverallSeverity);
    }

    /// <summary>
    /// Verifies that a supplied copy of the Mozilla root is used rather than a cross-signed copy, whatever the order and
    /// however long the copy's path is valid.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Analysis_SuppliedMozillaRootAndItsCopy_EndsAtTheSuppliedRoot(bool copyFirst)
    {
        var root = TestPki.Root("CertCheck Test Root CA", reuseKey: Pki.Root.Key, notAfter: DateTimeOffset.UtcNow.AddYears(5));
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = InMemoryTrustStore.Empty;
        store.UsePublicRoots(TestBundles.List(root, OtherRoot));
        TestCert[] input = copyFirst ? [Pki.Leaf, Pki.Intermediate, copy, root] : [Pki.Leaf, Pki.Intermediate, root, copy];

        var analysis = Analyze(store, ServerSent, input);

        Assert.Equal(root.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        Assert.Equal(CertificateSource.Provided, analysis.Chain[^1].Source);
    }

    /// <summary>
    /// Verifies that choosing between two versions of an intermediate also ends at Mozilla's root rather than following a
    /// copy of that root that leads nowhere.
    /// </summary>
    [Fact]
    public void Analysis_ChoosingAnIntermediate_CountsMozillasRootDespiteACopyLeadingNowhere()
    {
        var unlisted = TestPki.Root("CertCheck Unlisted Root CA");
        var unlistedVersion = TestPki.Intermediate(unlisted, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = InMemoryTrustStore.Empty;
        store.UsePublicRoots(TestBundles.List(Pki.Root));

        var analysis = Analyze(store, ServerSent, Pki.Leaf, unlistedVersion, unlisted, Pki.Intermediate, copy);

        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, Pki.Root.Sha256], analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that a cross-signed path ends at Mozilla's root rather than following a copy of that root that leads
    /// nowhere, and that the copy isn't called unrelated.
    /// </summary>
    [Fact]
    public void Analysis_CrossSignedPath_EndsAtMozillasRootDespiteACopyLeadingNowhere()
    {
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var otherCopy = TestPki.Intermediate(ThirdRoot, "CertCheck Public Root CA", reuseKey: OtherRoot.Key);
        using var store = Pki.TrustStore();
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var analysis = Analyze(store, ServerSent, Pki.Leaf, Pki.Intermediate, copy, otherCopy);

        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.Equal([copy.Sha256], path.Certificates.Select(c => c.Sha256Fingerprint));
        Assert.Equal(OtherRoot.Sha256, path.Root?.Sha256Fingerprint);
        Assert.True(path.RootInPublicList);
        Assert.True(path.IsIncluded);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.UnrelatedCertificate);
    }

    /// <summary>
    /// Verifies that the chain still goes through the copy when that leads to a root this computer trusts, also one the
    /// operating system only trusts when asked.
    /// </summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void Analysis_CopyLeadingToATrustedRoot_IsFollowedInsteadOfMozillasRoot(bool onDemand, bool sendOldRoot)
    {
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var source = new MapRootSource { [OtherRoot.Sha256] = OtherRoot, [copy.Sha256] = OtherRoot };
        using InMemoryTrustStore store = onDemand
            ? new SystemTrustStore([], [], "Test system store", source)
            : new InMemoryTrustStore([OtherRoot.ToOssl()], "Test trust store");
        store.UsePublicRoots(TestBundles.List(Pki.Root));

        var analysis = Analyze(store, ServerSent, [Pki.Leaf, Pki.Intermediate, copy, .. sendOldRoot ? new[] { OtherRoot } : []]);

        Assert.True(analysis.IsTrusted);
        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, copy.Sha256, OtherRoot.Sha256],
            analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that the chain goes through a copy leading to another Mozilla root when the direct root can't be used.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Analysis_UnusableMozillaRoot_IsPassedOverForACopyLeadingToAnother(bool overLimit)
    {
        var direct = overLimit
            ? TestPki.Root("CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0)
            : TestPki.Root("CertCheck Test Root CA", reuseKey: Pki.Root.Key, notAfter: TestPki.LongAgo.AddYears(1));
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var store = InMemoryTrustStore.Empty;
        store.UsePublicRoots(TestBundles.List(direct, OtherRoot));

        var analysis = Analyze(store, ServerSent, Pki.Leaf, Pki.Intermediate, copy);

        Assert.Equal([Pki.Leaf.Sha256, Pki.Intermediate.Sha256, copy.Sha256, OtherRoot.Sha256],
            analysis.Chain.Select(e => e.Certificate.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that when only a cross-signed intermediate leads to a Mozilla root, it isn't called unneeded and the
    /// chain isn't said to be rejected by clients that use Mozilla's list.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Analysis_OnlyACrossSignedIntermediateLeadsToAMozillaRoot_SaysWhoNeedsIt(bool serverSent)
    {
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);
        using var store = Pki.TrustStore();
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var analysis = Analyze(store, serverSent ? ServerSent : null, Pki.Leaf, Pki.Intermediate, copy);

        var finding = Assert.Single(analysis.Findings, f => f.CertificateFingerprint == copy.Sha256);
        Assert.Equal(Severity.Info, finding.Severity);
        Assert.DoesNotContain("not needed", finding.Detail);
        Assert.Contains("only through this copy", finding.Detail);
        Assert.Equal(!serverSent, finding.Detail.Contains("not included in exports", StringComparison.Ordinal));
        var note = Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootNotInPublicList);
        Assert.Contains("cross-signed", note.Detail);
        Assert.DoesNotContain("so they reject this chain", note.Detail);
        var path = Assert.Single(analysis.CrossSignedPaths);
        Assert.False(path.IsIncluded); // Exported only when asked for.
        Assert.Same(path, analysis.OptionalCrossSignedPath);
        Assert.Equal([Pki.Intermediate.Sha256], analysis.IssuerCertificates(includeRoot: false).Select(c => c.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies where the optional cross-signed path goes in exports, and what OpenSSL-based clients then make of them.
    /// </summary>
    [Fact]
    public void Analysis_OptionalCrossSignedIntermediate_GoesBeforeTheChainsOwnVersion()
    {
        // Private: leaf, issuing, policy, private root. Public: the policy CA cross-signed by a CA below the public root.
        var privateRoot = TestPki.Root("CertCheck Private Root CA");
        var policy = TestPki.Intermediate(privateRoot, "CertCheck Policy CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck Optional Issuing CA");
        var leaf = TestPki.Leaf(issuing, "optional.example.test");
        var bridge = TestPki.Intermediate(OtherRoot, "CertCheck Bridge CA");
        var copy = TestPki.Intermediate(bridge, "CertCheck Policy CA", reuseKey: policy.Key);
        using var store = new InMemoryTrustStore([privateRoot.ToOssl()], "Test trust store");
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var supplied = Analyze(store, null, leaf, issuing, policy, copy, bridge, OtherRoot);
        var served = Analyze(store, ServerSent, leaf, issuing, policy, copy, bridge);

        TestCert[] export = [issuing, copy, bridge, policy];
        Assert.Equal(export.Select(c => c.Sha256), supplied.IssuerCertificates(false, includeOptional: true).Select(c => c.Sha256Fingerprint));
        Assert.Equal([issuing.Sha256, policy.Sha256], supplied.IssuerCertificates(false).Select(c => c.Sha256Fingerprint));
        Assert.Equal([issuing.Sha256, policy.Sha256, copy.Sha256, bridge.Sha256], // The server's order.
            served.IssuerCertificates(false, includeOptional: true).Select(c => c.Sha256Fingerprint));

        using var publicOnly = new InMemoryTrustStore([OtherRoot.ToOssl()], "Public client");
        using var privateOnly = new InMemoryTrustStore([privateRoot.ToOssl()], "Private client");
        using var both = new InMemoryTrustStore([privateRoot.ToOssl(), OtherRoot.ToOssl()], "Client with both");
        Assert.True(Analyze(publicOnly, ServerSent, [leaf, .. export]).OpenSslVerified);
        Assert.True(Analyze(both, ServerSent, [leaf, .. export]).OpenSslVerified);
        Assert.False(Analyze(privateOnly, ServerSent, [leaf, .. export]).OpenSslVerified);
        Assert.False(Analyze(publicOnly, ServerSent, leaf, issuing, policy).OpenSslVerified);
        Assert.False(Analyze(publicOnly, ServerSent, leaf, issuing, policy, copy, bridge).OpenSslVerified); // Why it goes first.
    }

    /// <summary>Verifies that a copy this computer explicitly distrusts isn't offered for exports.</summary>
    [Fact]
    public void Analysis_DistrustedCrossSignedIntermediate_IsNotOffered()
    {
        var copy = TestPki.Intermediate(OtherRoot, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);
        using var store = new SystemTrustStore([Pki.Root.ToOssl()], [copy.Sha256], "Test system store", null);
        store.UsePublicRoots(TestBundles.List(OtherRoot));

        var analysis = Analyze(store, null, Pki.Leaf, Pki.Intermediate, copy);

        Assert.Single(analysis.CrossSignedPaths);
        Assert.Null(analysis.OptionalCrossSignedPath);
    }

    // ---- Helpers ----

    /// <summary>
    /// Analyzes the given certificates, leaf first, as a chain against <paramref name="store"/> with
    /// <paramref name="options"/>.
    /// </summary>
    private static ChainAnalysis Analyze(ITrustStore store, ChainAnalysisOptions? options, params TestCert[] certificates)
    {
        var ossl = certificates.Select(c => c.ToOssl()).ToList();
        try
        {
            return new ChainAnalyzer(store).Analyze(ossl, null, options, TestContext.Current.CancellationToken);
        }
        finally
        {
            ossl.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// Creates an updater for <paramref name="folders"/> that downloads through <paramref name="http"/>, uses the fixed
    /// clock and accepts bundles of two roots.
    /// </summary>
    private CaBundleUpdater Updater(IReadOnlyList<string> folders, FakeHttp http) =>
        new(folders, new HttpClient(http), _time) { MinimumRoots = 2, Source = new Uri("https://ca.test.invalid/cacert.pem") };

    /// <summary>
    /// Writes a local bundle copy whose file time records <paramref name="lastChecked"/> as its last check, in
    /// <paramref name="folder"/> (default: the test folder), and returns its path.
    /// </summary>
    private string WriteLocal(byte[] content, DateTimeOffset lastChecked, string? folder = null)
    {
        folder ??= _folder;
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, CaBundleUpdater.FileName);
        File.WriteAllBytes(path, content);
        File.SetLastWriteTimeUtc(path, lastChecked.UtcDateTime);
        return path;
    }

    /// <summary>Returns a 200 OK response with <paramref name="content"/> as the body.</summary>
    private static HttpResponseMessage Ok(byte[] content) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(content) };

    /// <summary>
    /// An HTTP handler that answers each request with a callback and records its If-Modified-Since header.
    /// </summary>
    /// <param name="respond">Produces the response for each request.</param>
    private sealed class FakeHttp(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        /// <summary>Gets the If-Modified-Since header of each request, in order.</summary>
        public List<DateTimeOffset?> IfModifiedSince { get; } = [];

        /// <inheritdoc />
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            IfModifiedSince.Add(request.Headers.IfModifiedSince);
            return Task.FromResult(respond(request));
        }
    }

    /// <summary>A response body that never ends and counts the bytes read from it.</summary>
    private sealed class EndlessStream : Stream
    {
        /// <summary>Gets the number of bytes read so far.</summary>
        public long BytesRead { get; private set; }

        /// <inheritdoc />
        public override bool CanRead => true;
        /// <inheritdoc />
        public override bool CanSeek => false;
        /// <inheritdoc />
        public override bool CanWrite => false;
        /// <inheritdoc />
        public override long Length => throw new NotSupportedException();
        /// <inheritdoc />
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        /// <inheritdoc />
        public override int Read(byte[] buffer, int offset, int count)
        {
            Array.Fill(buffer, (byte)'A', offset, count);
            BytesRead += count;
            return count;
        }

        /// <inheritdoc />
        public override void Flush()
        {
        }

        /// <inheritdoc />
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        /// <inheritdoc />
        public override void SetLength(long value) => throw new NotSupportedException();
        /// <inheritdoc />
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// An <see cref="IOnDemandRootSource"/> that answers with the root mapped to the queried certificate's fingerprint.
    /// </summary>
    private sealed class MapRootSource : Dictionary<string, TestCert>, IOnDemandRootSource
    {
        /// <summary>Gets the fingerprints of the certificates asked about, in order.</summary>
        public List<string> Queried { get; } = [];

        /// <inheritdoc />
        public byte[]? FindTrustedRoot(OsslCertificate certificate)
        {
            Queried.Add(certificate.Sha256Fingerprint);
            return TryGetValue(certificate.Sha256Fingerprint, out var root) ? root.Certificate.RawData : null;
        }
    }

    /// <summary>A <see cref="TimeProvider"/> whose clock is fixed at 2026-11-18 12:00 UTC.</summary>
    private sealed class ManualTime : TimeProvider
    {
        /// <inheritdoc />
        public override DateTimeOffset GetUtcNow() => new(2026, 11, 18, 12, 0, 0, TimeSpan.Zero);
    }
}
