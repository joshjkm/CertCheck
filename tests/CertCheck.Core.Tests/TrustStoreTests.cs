using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.Core.Tests;

/// <summary>
/// Tests for <see cref="InMemoryTrustStore"/> and <see cref="SystemTrustStore"/>, including the on-demand lookup of
/// operating system roots as used by <see cref="ChainAnalyzer"/> and <see cref="IntermediateFetcher"/>.
/// </summary>
public class TrustStoreTests
{
    private static readonly StandardPki Pki = StandardPki.Instance;

    /// <summary>Gets the cancellation token of the current test.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// Verifies that an in-memory store keeps the first of several copies of a root and disposes the other copies,
    /// while the same instance passed twice stays usable.
    /// </summary>
    [Fact]
    public void InMemoryTrustStore_KeepsTheFirstCopyOfARootAndDisposesTheOthers()
    {
        var first = Pki.Root.ToOssl();
        var copy = Pki.Root.ToOssl();

        using var store = new InMemoryTrustStore([first, copy, first]);

        Assert.Same(first, Assert.Single(store.Roots));
        Assert.True(copy.Handle.IsClosed);
        Assert.False(first.Handle.IsClosed);
    }

    /// <summary>
    /// Verifies that the shared system store loads the operating system's CA roots and describes their source.
    /// </summary>
    [Fact]
    public void SystemTrustStore_LoadsOperatingSystemRoots()
    {
        var store = SystemTrustStore.Shared;

        Assert.NotEmpty(store.Roots);
        Assert.All(store.Roots.Take(20), root => Assert.True(root.Info.IsSelfIssued || root.Info.IsCertificateAuthority));
        Assert.False(string.IsNullOrEmpty(store.Description));
    }

    /// <summary>
    /// Verifies that an in-memory store finds the root that issued a certificate and knows which certificates it holds.
    /// </summary>
    [Fact]
    public void InMemoryTrustStore_FindsIssuerAndContains()
    {
        using var store = Pki.TrustStore();
        using var intermediate = Pki.Intermediate.ToOssl();
        using var leaf = Pki.Leaf.ToOssl();
        using var root = Pki.Root.ToOssl();

        Assert.Equal(Pki.Root.Sha256, store.FindIssuer(intermediate)?.Sha256Fingerprint);
        Assert.Null(store.FindIssuer(leaf));
        Assert.True(store.Contains(root));
        Assert.False(store.Contains(intermediate));
    }

    /// <summary>
    /// Verifies that lookups see only the loaded roots until <see cref="SystemTrustStore.TryAddSystemRoot"/> adds the
    /// root the operating system confirms.
    /// </summary>
    [Fact]
    public void SystemTrustStore_LookupsAreLocalUntilTryAddSystemRoot()
    {
        var source = new FakeRootSource(Pki.Root);
        using var store = new SystemTrustStore([], [], "Test system store", source);
        using var intermediate = Pki.Intermediate.ToOssl();
        using var root = Pki.Root.ToOssl();

        Assert.Null(store.FindIssuer(intermediate));
        Assert.False(store.Contains(root));
        Assert.Empty(source.Queried);

        Assert.True(store.TryAddSystemRoot(intermediate, Ct));
        Assert.Equal(Pki.Root.Sha256, store.FindIssuer(intermediate)?.Sha256Fingerprint);
        Assert.True(store.Contains(root));
        Assert.Equal([Pki.Root.Sha256], store.Roots.Select(r => r.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that a confirmed root is kept even when it did not directly issue the certificate asked about.
    /// </summary>
    [Fact]
    public void SystemTrustStore_KeepsRootThatDidNotDirectlyIssueTheCertificate()
    {
        // The Windows chain engine can anchor a leaf through an intermediate it downloads; the root is still trusted.
        var source = new FakeRootSource(Pki.Root);
        using var store = new SystemTrustStore([], [], "Test system store", source);
        using var leaf = Pki.Leaf.ToOssl();

        Assert.True(store.TryAddSystemRoot(leaf, Ct));
        Assert.Null(store.FindIssuer(leaf));
        Assert.Equal([Pki.Root.Sha256], store.Roots.Select(r => r.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that each certificate is looked up with the operating system at most once per
    /// <see cref="SystemTrustStore.LookupInterval"/>.
    /// </summary>
    [Fact]
    public void SystemTrustStore_LooksUpEachCertificateOncePerInterval()
    {
        var source = new FakeRootSource(null);
        var time = new ManualTime();
        using var store = new SystemTrustStore([], [], "Test system store", source, time);
        using var intermediate = Pki.Intermediate.ToOssl();

        Assert.False(store.TryAddSystemRoot(intermediate, Ct));
        Assert.False(store.TryAddSystemRoot(intermediate, Ct));
        Assert.Single(source.Queried);

        // A lookup that found nothing (e.g. because it ran offline) is tried again after the interval.
        source.Root = Pki.Root;
        time.Advance(SystemTrustStore.LookupInterval);
        Assert.True(store.TryAddSystemRoot(intermediate, Ct));
        Assert.Equal(2, source.Queried.Count);
    }

    /// <summary>
    /// Verifies that distrusted roots are left out of the store and are not added from the operating system either.
    /// </summary>
    [Fact]
    public void SystemTrustStore_LeavesOutDistrustedRoots()
    {
        var source = new FakeRootSource(Pki.Root);
        var other = TestPki.Root("CertCheck Other Root CA");
        using var store = new SystemTrustStore([Pki.Root.ToOssl(), other.ToOssl()], [Pki.Root.Sha256], "Test system store", source);
        using var intermediate = Pki.Intermediate.ToOssl();

        Assert.Equal([other.Sha256], store.Roots.Select(r => r.Sha256Fingerprint));

        // Not taken from the operating system either.
        Assert.False(store.TryAddSystemRoot(intermediate, Ct));
        Assert.Null(store.FindIssuer(intermediate));
        Assert.Equal([other.Sha256], store.Roots.Select(r => r.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that a non-root answer is ignored and that a root already loaded is not added a second time.
    /// </summary>
    [Fact]
    public void SystemTrustStore_IgnoresNonRootAndDoesNotAddLoadedRootAgain()
    {
        using var leaf = Pki.Leaf.ToOssl();
        using var intermediate = Pki.Intermediate.ToOssl();

        using var nonRoot = new SystemTrustStore([], [], "Test system store", new FakeRootSource(Pki.Intermediate));
        Assert.False(nonRoot.TryAddSystemRoot(leaf, Ct));
        Assert.Empty(nonRoot.Roots);

        // The root is there, so the answer is yes, but the store keeps a single copy.
        using var loaded = new SystemTrustStore([Pki.Root.ToOssl()], [], "Test system store", new FakeRootSource(Pki.Root));
        Assert.True(loaded.TryAddSystemRoot(intermediate, Ct));
        Assert.Single(loaded.Roots);
    }

    /// <summary>
    /// Verifies that a lookup returns true when an earlier lookup for another certificate already added the same root.
    /// </summary>
    [Fact]
    public void SystemTrustStore_AnswersYesWhenAnotherLookupAlreadyAddedTheRoot()
    {
        // E.g. two analyses on other threads, each with a certificate that Windows anchors at the same root.
        var source = new FakeRootSource(Pki.Root);
        using var store = new SystemTrustStore([], [], "Test system store", source);
        using var intermediate = Pki.Intermediate.ToOssl();
        using var leaf = Pki.Leaf.ToOssl();

        Assert.True(store.TryAddSystemRoot(intermediate, Ct));
        Assert.True(store.TryAddSystemRoot(leaf, Ct));
        Assert.Equal([Pki.Root.Sha256], store.Roots.Select(r => r.Sha256Fingerprint));
    }

    /// <summary>
    /// Verifies that a second caller waits for the lookup already in progress instead of starting another one.
    /// </summary>
    [Fact]
    public async Task SystemTrustStore_ConcurrentCallersShareTheLookupInProgress()
    {
        var source = new GatedRootSource(Pki.Root);
        using var store = new SystemTrustStore([], [], "Test system store", source);
        try
        {
            var first = Task.Run(() => AskAbout(store, Pki.Intermediate), Ct);
            await source.Started.Task.WaitAsync(Ct);
            var second = Task.Run(() => AskAbout(store, Pki.Intermediate), Ct);

            // The second caller waits for the answer instead of taking "in progress" as "no".
            await Task.Delay(200, Ct);
            Assert.False(second.IsCompleted);

            source.Release();
            Assert.True(await first);
            Assert.True(await second);
            Assert.Single(source.Queried);
        }
        finally
        {
            source.Release();
        }
    }

    /// <summary>
    /// Verifies that callers stop waiting when cancelled or after <see cref="SystemTrustStore.MaxWait"/>, and that a
    /// later call uses the finished lookup's answer.
    /// </summary>
    [Fact]
    public void SystemTrustStore_StopsWaitingWhenCancelledOrAfterMaxWait_AndKeepsTheLookupsAnswer()
    {
        var source = new GatedRootSource(Pki.Root);
        using var store = new SystemTrustStore([], [], "Test system store", source) { MaxWait = TimeSpan.FromMilliseconds(100) };
        using var intermediate = Pki.Intermediate.ToOssl();
        try
        {
            Assert.False(store.TryAddSystemRoot(intermediate, Ct));

            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            Assert.ThrowsAny<OperationCanceledException>(() => store.TryAddSystemRoot(intermediate, cancelled.Token));

            // The lookup kept running; once it has finished, the next call uses its answer without asking again.
            source.Release();
            store.MaxWait = TimeSpan.FromSeconds(30);
            Assert.True(store.TryAddSystemRoot(intermediate, Ct));
            Assert.Single(source.Queried);
        }
        finally
        {
            source.Release();
        }
    }

    /// <summary>
    /// Verifies that the analyzer asks the operating system about a root in Mozilla's list even when a cross-signed
    /// copy is supplied, and anchors the chain there.
    /// </summary>
    [Fact]
    public void ChainAnalyzer_AsksOperatingSystemForMozillaRootEvenWhenACrossSignedCopyIsSupplied()
    {
        // Like ISRG Root X1 cross-signed by DST Root CA X3: the server sends the cross-signed copy, but Windows trusts
        // the self-signed root once asked about it. The chain must anchor there, whatever was analyzed before.
        var oldRoot = TestPki.Root("CertCheck Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var source = new FakeRootSource(null) { Answers = { [Pki.Root.Sha256] = Pki.Root } };
        using var store = new SystemTrustStore([], [], "Test system store", source);
        store.UsePublicRoots(TestBundles.List(Pki.Root));

        var analysis = Analyze(store, Pki.Leaf, Pki.Intermediate, crossSigned);

        Assert.True(analysis.IsTrusted);
        Assert.Null(analysis.Missing);
        Assert.Equal(Pki.Root.Sha256, analysis.Chain[^1].Certificate.Sha256Fingerprint);
        Assert.Equal(CertificateSource.TrustStore, analysis.Chain[^1].Source);
        Assert.Contains(analysis.Findings, f => f.Code == FindingCode.CrossSignedExtra);
        Assert.Equal([Pki.Root.Sha256], source.Queried);
    }

    /// <summary>
    /// Verifies that a server or intermediate certificate this computer explicitly distrusts is an error, although the
    /// chain ends at a trusted root.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ChainAnalyzer_DistrustedCertificateBelowATrustedRoot_IsAnError(bool intermediate)
    {
        var distrusted = intermediate ? Pki.Intermediate : Pki.Leaf;
        using var store = new SystemTrustStore([Pki.Root.ToOssl()], [distrusted.Sha256], "Test system store", null);
        using var leaf = Pki.Leaf.ToOssl();
        using var issuer = Pki.Intermediate.ToOssl();

        var analysis = new ChainAnalyzer(store).Analyze([leaf, issuer], null, new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, Ct);

        Assert.True(analysis.IsComplete);
        Assert.False(analysis.IsTrusted);
        var finding = Assert.Single(analysis.Findings, f => f.Code == FindingCode.CertificateDistrusted);
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.Contains(finding, analysis.Chain[intermediate ? 1 : 0].Findings);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.RootTrusted);
    }

    /// <summary>
    /// Verifies that a version of an intermediate this computer explicitly distrusts is passed over for one it doesn't,
    /// even one that expires earlier.
    /// </summary>
    [Fact]
    public void ChainAnalyzer_PrefersAVersionOfTheIssuerThatIsNotDistrusted()
    {
        var other = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key, notAfter: DateTimeOffset.UtcNow.AddDays(900));
        using var store = new SystemTrustStore([Pki.Root.ToOssl()], [Pki.Intermediate.Sha256], "Test system store", null);
        using var leaf = Pki.Leaf.ToOssl();
        using var distrusted = Pki.Intermediate.ToOssl();
        using var issuer = other.ToOssl();

        var analysis = new ChainAnalyzer(store).Analyze([leaf, distrusted, issuer], null, cancellationToken: Ct);

        Assert.True(analysis.IsTrusted);
        Assert.Equal(other.Sha256, analysis.Chain[1].Certificate.Sha256Fingerprint);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.CertificateDistrusted);
    }

    /// <summary>Verifies that a distrusted certificate is reported when the chain is incomplete too.</summary>
    [Fact]
    public void ChainAnalyzer_DistrustedLeafWithMissingIntermediate_IsReported()
    {
        using var store = new SystemTrustStore([Pki.Root.ToOssl()], [Pki.Leaf.Sha256], "Test system store", null);
        using var leaf = Pki.Leaf.ToOssl();

        var analysis = new ChainAnalyzer(store).Analyze([leaf], null, new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent }, Ct);

        Assert.False(analysis.IsComplete);
        Assert.Single(analysis.Findings, f => f.Code == FindingCode.CertificateDistrusted);
    }

    /// <summary>
    /// Verifies that a root distrusted here but in Mozilla's list is an error, without asking the operating system.
    /// </summary>
    [Fact]
    public void ChainAnalyzer_RootDistrustedHereButInMozillaList_IsAnError()
    {
        // Windows answers "explicitly distrusted" (no root) for the candidate and the certificate.
        var source = new FakeRootSource(null);
        using var store = new SystemTrustStore([], [Pki.Root.Sha256], "Test system store", source);
        store.UsePublicRoots(TestBundles.List(Pki.Root));
        using var root = Pki.Root.ToOssl();

        var options = new ChainAnalysisOptions { SourceKind = ChainSourceKind.ServerSent };
        var ossl = new[] { Pki.Leaf.ToOssl(), Pki.Intermediate.ToOssl() };
        ChainAnalysis analysis;
        try
        {
            analysis = new ChainAnalyzer(store).Analyze(ossl, null, options, Ct);
        }
        finally
        {
            Array.ForEach(ossl, c => c.Dispose());
        }

        Assert.True(store.IsDistrusted(root));
        Assert.True(analysis.IsComplete);
        Assert.False(analysis.IsTrusted);
        var distrusted = Assert.Single(analysis.Findings, f => f.Code == FindingCode.RootDistrusted);
        Assert.Equal(Severity.Error, distrusted.Severity);
        Assert.Contains("Mozilla's root list", distrusted.Detail);
        Assert.DoesNotContain(analysis.Findings, f => f.Code == FindingCode.RootNotTrusted);
        Assert.Equal(Severity.Error, Assert.Single(analysis.Findings, f => f.Code == FindingCode.OpenSslVerifyFailed).Severity);

        // The distrusted Mozilla candidate is not looked up with the operating system.
        Assert.DoesNotContain(Pki.Root.Sha256, source.Queried);
    }

    /// <summary>
    /// Verifies that the analyzer asks the operating system only about the certificate whose issuer is missing, and
    /// trusts the root it returns.
    /// </summary>
    [Fact]
    public void ChainAnalyzer_AsksOperatingSystemOnlyAboutTheCertificateWithAMissingIssuer()
    {
        var source = new FakeRootSource(Pki.Root);
        using var store = new SystemTrustStore([], [], "Test system store", source);

        var analysis = Analyze(store, Pki.Leaf, Pki.Intermediate);

        Assert.True(analysis.IsTrusted);
        Assert.True(analysis.OpenSslVerified);
        Assert.Null(analysis.Missing);
        Assert.Equal(CertificateSource.TrustStore, analysis.Chain[^1].Source);
        Assert.Contains(analysis.Findings, f => f.Code == FindingCode.RootTrusted && f.Severity == Severity.Ok);
        Assert.Equal([Pki.Intermediate.Sha256], source.Queried);
    }

    /// <summary>
    /// Verifies that the analyzer asks the operating system about a supplied root that is not among the loaded roots.
    /// </summary>
    [Fact]
    public void ChainAnalyzer_AsksOperatingSystemAboutSuppliedRootThatIsNotLoaded()
    {
        var source = new FakeRootSource(Pki.Root);
        using var store = new SystemTrustStore([], [], "Test system store", source);

        var analysis = Analyze(store, Pki.Leaf, Pki.Intermediate, Pki.Root);

        Assert.True(analysis.IsTrusted);
        Assert.Equal([Pki.Root.Sha256], source.Queried);
    }

    /// <summary>
    /// Verifies that the analyzer does not ask the operating system when the loaded roots already anchor the chain.
    /// </summary>
    [Fact]
    public void ChainAnalyzer_DoesNotAskOperatingSystemWhenChainIsAnchored()
    {
        var source = new FakeRootSource(Pki.Root);
        using var anchored = new SystemTrustStore([Pki.Root.ToOssl()], [], "Test system store", source);
        Assert.True(Analyze(anchored, Pki.Leaf, Pki.Intermediate).IsTrusted);
        Assert.Empty(source.Queried);
    }

    /// <summary>
    /// Verifies that the issuer is reported missing when the operating system has no root for the chain either.
    /// </summary>
    [Fact]
    public void ChainAnalyzer_ReportsMissingIssuerWhenOperatingSystemHasNoRoot()
    {
        var source = new FakeRootSource(null);
        using var store = new SystemTrustStore([], [], "Test system store", source);

        var analysis = Analyze(store, Pki.Leaf, Pki.Intermediate);

        Assert.False(analysis.IsTrusted);
        Assert.NotNull(analysis.Missing);
        Assert.Equal([Pki.Intermediate.Sha256], source.Queried);
    }

    /// <summary>
    /// Verifies that AIA fetching stops at a downloaded root the operating system trusts and does not return that root.
    /// </summary>
    [Fact]
    public async Task IntermediateFetcher_StopsAtDownloadedRootTheOperatingSystemTrusts()
    {
        var downloader = new MapDownloader(new() { ["http://aia.test.invalid/root.crt"] = Pki.Root.Certificate.RawData });
        using var store = new SystemTrustStore([], [], "Test system store", new FakeRootSource(Pki.Root));
        using var intermediate = Pki.Intermediate.ToOssl();

        var result = await new IntermediateFetcher(downloader, store).FetchAsync(intermediate, TestContext.Current.CancellationToken);

        Assert.True(result.ReachedTrustedRoot);
        Assert.Empty(result.Certificates);
        Assert.Contains(result.Log, l => l.Contains("is a trusted root on this computer"));
    }

    /// <summary>Returns the result of <see cref="SystemTrustStore.TryAddSystemRoot"/> for a test certificate.</summary>
    private static bool AskAbout(SystemTrustStore store, TestCert certificate)
    {
        using var ossl = certificate.ToOssl();
        return store.TryAddSystemRoot(ossl, Ct);
    }

    /// <summary>Analyzes the given certificates, leaf first, as a chain against <paramref name="store"/>.</summary>
    private static ChainAnalysis Analyze(ITrustStore store, params TestCert[] certificates)
    {
        var ossl = certificates.Select(c => c.ToOssl()).ToList();
        try
        {
            return new ChainAnalyzer(store).Analyze(ossl, null, cancellationToken: Ct);
        }
        finally
        {
            ossl.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// Verifies that the Windows chain engine confirms a built-in Microsoft root but no root for a private hierarchy.
    /// </summary>
    [Fact]
    public void WindowsRootUpdate_ReturnsTrustedRootAndRejectsPrivateRoot()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("The Windows chain engine is only available on Windows.");
            return;
        }

        var update = new WindowsRootUpdate();

        // This root ships with every Windows installation.
        var microsoftRoot = SystemTrustStore.Shared.Roots.FirstOrDefault(r => r.Info.CommonName == "Microsoft Root Certificate Authority 2011");
        Assert.NotNull(microsoftRoot);
        Assert.Equal(microsoftRoot.ToDer(), update.FindTrustedRoot(microsoftRoot));

        using var privateRoot = Pki.Root.ToOssl();
        using var privateIntermediate = Pki.Intermediate.ToOssl();
        Assert.Null(update.FindTrustedRoot(privateRoot));
        Assert.Null(update.FindTrustedRoot(privateIntermediate));
    }

    /// <summary>
    /// Verifies that Windows' answer on TLS servers agrees with the purposes listed for each root in the store: roots for
    /// code signing or time stamping only aren't trusted for them, and no other root is refused.
    /// </summary>
    [Fact]
    public void WindowsRootUpdate_TellsRootsForOtherPurposesFromServerRoots()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("The Windows chain engine is only available on Windows.");
            return;
        }

        var update = new WindowsRootUpdate();
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        var refused = 0;
        foreach (var root in store.Certificates)
        {
            using var ossl = OsslCertificate.FromDer(root.RawData);
            var purposes = ServerPurpose(root);
            Assert.True(purposes == update.AllowsServerAuthentication(ossl), $"{root.Subject}: {purposes}");
            refused += purposes ? 0 : 1;
        }

        // Every Windows installation has roots for time stamping only.
        Assert.NotEqual(0, refused);

        // Both the root's own EKU and the store's list of purposes for it (CERT_ENHKEY_USAGE_PROP_ID) allow TLS servers,
        // where there is one, and Microsoft hasn't withdrawn that purpose (CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID). Few
        // computers have a root with a withdrawn purpose, but GitHub's Windows runners have all of Microsoft's roots.
        static bool ServerPurpose(X509Certificate2 root)
        {
            if (root.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(e => e.EnhancedKeyUsages["1.3.6.1.5.5.7.3.1"] is null))
            {
                return false;
            }

            return ListsServers(root, 9) != false && ListsServers(root, 122) != true;
        }

        // Whether a property that holds a list of purposes includes TLS servers; null when the root doesn't have it.
        static bool? ListsServers(X509Certificate2 root, uint property)
        {
            uint size = 0;
            if (!CertGetCertificateContextProperty(root.Handle, property, null, ref size))
            {
                return null;
            }

            var usage = new byte[size];
            return CertGetCertificateContextProperty(root.Handle, property, usage, ref size) &&
                   usage.AsSpan().IndexOf((ReadOnlySpan<byte>)[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]) >= 0;
        }
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertGetCertificateContextProperty(nint context, uint property, byte[]? data, ref uint size);

    /// <summary>
    /// Verifies that a root this computer trusts for other purposes only doesn't make a server certificate trusted, but
    /// still anchors a certificate that isn't for a TLS server.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ChainAnalyzer_RootNotTrustedForServers_IsAnErrorForAServerCertificate(bool serverAuth)
    {
        using var store = new SystemTrustStore([Pki.Root.ToOssl()], [], "Test system store", new FakeRootSource(null) { AllowsServers = false });
        using var leaf = TestPki.Leaf(Pki.Intermediate, "purpose.example.test", rsa: false, serverAuth: serverAuth).ToOssl();
        using var issuer = Pki.Intermediate.ToOssl();

        var analysis = new ChainAnalyzer(store).Analyze([leaf, issuer], null, cancellationToken: Ct);

        Assert.True(analysis.IsComplete);
        Assert.Equal(!serverAuth, analysis.IsTrusted);
        Assert.Equal(serverAuth, analysis.Findings.Any(f => f is { Code: FindingCode.RootNotTrusted, Severity: Severity.Error }));
        Assert.Equal(!serverAuth, analysis.Findings.Any(f => f.Code == FindingCode.RootTrusted));
    }

    /// <summary>
    /// An <see cref="IOnDemandRootSource"/> that answers from fixed roots and records each certificate asked about.
    /// </summary>
    /// <param name="root">The root returned for any certificate without a specific answer, or null for none.</param>
    private sealed class FakeRootSource(TestCert? root) : IOnDemandRootSource
    {
        /// <summary>Gets or sets the root returned for any certificate not in <see cref="Answers"/>.</summary>
        public TestCert? Root { get; set; } = root;

        /// <summary>Gets the roots returned for specific certificates, keyed by SHA-256 fingerprint.</summary>
        public Dictionary<string, TestCert> Answers { get; } = [];

        /// <summary>Gets the fingerprints of the certificates the store asked about, in order.</summary>
        public List<string> Queried { get; } = [];

        /// <summary>Gets a value indicating whether the roots are trusted for TLS servers.</summary>
        public bool AllowsServers { get; init; } = true;

        /// <inheritdoc />
        public bool AllowsServerAuthentication(OsslCertificate root) => AllowsServers;

        /// <inheritdoc />
        public byte[]? FindTrustedRoot(OsslCertificate certificate)
        {
            Queried.Add(certificate.Sha256Fingerprint);
            return (Answers.GetValueOrDefault(certificate.Sha256Fingerprint) ?? Root)?.Certificate.RawData;
        }
    }

    /// <summary>
    /// An <see cref="IOnDemandRootSource"/> that answers only once released, like a lookup waiting on the network.
    /// </summary>
    /// <param name="root">The root returned for every certificate.</param>
    private sealed class GatedRootSource(TestCert root) : IOnDemandRootSource
    {
        private readonly ManualResetEventSlim _gate = new();

        /// <summary>Gets a task that completes when the first lookup starts.</summary>
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Gets the fingerprints of the certificates asked about, in order.</summary>
        public ConcurrentQueue<string> Queried { get; } = new();

        /// <summary>Lets waiting and future lookups answer.</summary>
        public void Release() => _gate.Set();

        /// <inheritdoc />
        public byte[]? FindTrustedRoot(OsslCertificate certificate)
        {
            Queried.Enqueue(certificate.Sha256Fingerprint);
            Started.TrySetResult();
            _gate.Wait(TimeSpan.FromSeconds(30));
            return root.Certificate.RawData;
        }
    }

    /// <summary>
    /// An <see cref="IAiaDownloader"/> that serves canned responses by URL and fails any other request with a 404.
    /// </summary>
    /// <param name="responses">Response bodies keyed by absolute URL.</param>
    private sealed class MapDownloader(Dictionary<string, byte[]> responses) : IAiaDownloader
    {
        /// <inheritdoc />
        public Task<byte[]> DownloadAsync(Uri uri, CancellationToken cancellationToken) =>
            responses.TryGetValue(uri.ToString(), out var data) ? Task.FromResult(data) : throw new HttpRequestException("404 Not Found");
    }

    /// <summary>A <see cref="TimeProvider"/> whose clock moves only when advanced.</summary>
    private sealed class ManualTime : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        /// <summary>Moves the clock forward by <paramref name="by"/>.</summary>
        public void Advance(TimeSpan by) => _now += by;

        /// <inheritdoc />
        public override DateTimeOffset GetUtcNow() => _now;
    }
}
