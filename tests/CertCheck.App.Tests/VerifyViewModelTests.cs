using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.Core.Generation;
using CertCheck.Core.Pfx;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tests.Infrastructure;

namespace CertCheck.App.Tests;

/// <summary>
/// Tests for <see cref="VerifyViewModel"/>, the Verify and export page, with automatic analysis off unless a test turns
/// it on.
/// </summary>
public sealed class VerifyViewModelTests : IDisposable
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    private readonly TempFolder _temp = new();
    private readonly FakePlatformServices _platform = new();
    private readonly InMemorySettingsStore _settings = new();

    /// <summary>
    /// Creates the view model with exports going to the temporary folder and automatic analysis off.
    /// <paramref name="trustSource"/>, when given, replaces <paramref name="trust"/>, which defaults to the standard
    /// test trust store; the downloader has no responses and revocation uses a fake transport unless given.
    /// </summary>
    private VerifyViewModel CreateViewModel(IAiaDownloader? downloader = null, InMemoryTrustStore? trust = null, IRevocationTransport? revocation = null,
        Func<ITrustStore>? trustSource = null)
    {
        _settings.Settings.OutputFolder = _temp.Path;
        trust ??= Pki.TrustStore();
        return new VerifyViewModel(_platform, _settings, trustSource ?? (() => trust), downloader ?? new FakeDownloader(), revocation ?? new FakeRevocationTransport())
        {
            AutoAnalyze = false,
        };
    }

    /// <summary>Verifies that certificates pasted out of order are put in order, with only a warning.</summary>
    [Fact]
    public async Task GoodInput_ProducesOkVerdictAndOrderedChain()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Intermediate.CertPem;
        vm.ChainText = Pki.Leaf.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;

        await vm.AnalyzeAsync();

        Assert.True(vm.HasResult);
        Assert.Equal(Severity.Warning, vm.Verdict!.Severity); // The input is out of order.
        Assert.Equal(3, vm.ChainItems.Count);
        Assert.Equal("SERVER CERTIFICATE", vm.ChainItems[0].RoleLabel);
        Assert.Equal("www.example.test", vm.ChainItems[0].Title);
        Assert.Contains("Input #2", vm.ChainItems[0].Badges);
        Assert.Equal("ROOT CA", vm.ChainItems[2].RoleLabel);
        Assert.True(vm.ChainItems[0].ShowConnector);
        Assert.False(vm.ChainItems[2].ShowConnector);
        Assert.Null(vm.ExportBlockedReason);
        Assert.Equal(Severity.Warning, vm.Findings[0].Severity);
        Assert.True(vm.HasKeyComparison);
        Assert.Contains("2 certificates", vm.InputSummary);
    }

    /// <summary>Verifies that a complete chain with its key and host name is OK and gets a friendly name.</summary>
    [Fact]
    public async Task PerfectInput_IsReadyToDeploy()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        vm.HostNames = "www.example.test";

        await vm.AnalyzeAsync();

        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Equal("Everything checks out", vm.Verdict.Headline);
        Assert.StartsWith("www.example.test (", vm.FriendlyName);
    }

    /// <summary>Verifies that a private key that doesn't match the certificate is an error and blocks export.</summary>
    [Fact]
    public async Task KeyMismatch_BlocksExport()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem + Pki.Intermediate.CertPem;
        vm.KeyText = Pki.OtherLeaf.KeyPem;

        await vm.AnalyzeAsync();

        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.Contains("does not match", vm.ExportBlockedReason);
        Assert.False(vm.BuildPfxCommand.CanExecute(null));
    }

    /// <summary>
    /// Verifies that a chain too long to follow to its root blocks export: the file would lack the certificates above.
    /// </summary>
    [Fact]
    public async Task ChainTooLong_BlocksExport()
    {
        var issuer = Pki.Root;
        var chain = string.Empty;
        for (var i = 0; i < 13; i++)
        {
            issuer = TestPki.Intermediate(issuer, $"Long CA {i}");
            chain = issuer.CertPem + chain;
        }

        var leaf = TestPki.Leaf(issuer, "www.example.test");
        var vm = CreateViewModel();
        vm.CertificateText = leaf.CertPem + chain;
        vm.KeyText = leaf.KeyPem;

        await vm.AnalyzeAsync();

        Assert.Contains("too long", vm.ExportBlockedReason);
    }

    /// <summary>Verifies that a missing intermediate can be downloaded through AIA, completing the chain.</summary>
    [Fact]
    public async Task MissingIntermediate_CanBeFetched()
    {
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;

        await vm.AnalyzeAsync();
        Assert.True(vm.CanFetchMissing);
        Assert.True(vm.ChainItems[^1].IsMissing);
        Assert.Contains("incomplete", vm.ExportBlockedReason);

        await vm.FetchMissingCommand.ExecuteAsync(null);

        Assert.Contains("Downloaded by CertCheck", vm.ChainText);
        Assert.Contains("Downloaded and verified", vm.FetchStatus);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.Contains("Downloaded via AIA", vm.ChainItems[1].Badges);
        Assert.Null(vm.ExportBlockedReason);
    }

    /// <summary>Verifies that a certificate download ending after the inputs were cleared adds nothing.</summary>
    [Fact]
    public async Task FetchMissing_WhenTheInputsAreClearedMeanwhile_AddsNothing()
    {
        var downloader = new BlockingDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        Assert.True(vm.CanFetchMissing);

        var fetch = vm.FetchMissingCommand.ExecuteAsync(null);
        await downloader.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.ClearCommand.Execute(null);
        downloader.Release();
        await fetch.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.False(vm.IsFetching);
        Assert.Equal(string.Empty, vm.CertificateText);
        Assert.Equal(string.Empty, vm.ChainText);
        Assert.False(vm.HasResult);
        Assert.Null(vm.FetchStatus);
    }

    /// <summary>Verifies that a certificate download ending after another chain was loaded leaves it alone.</summary>
    [Fact]
    public async Task FetchMissing_WhenAnotherChainIsLoadedMeanwhile_AddsNothingToIt()
    {
        var downloader = new BlockingDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.CertificateText = Pki.Leaf.CertPem;
        await vm.AnalyzeAsync();
        Assert.True(vm.CanFetchMissing);

        var fetch = vm.FetchMissingCommand.ExecuteAsync(null);
        await downloader.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.LoadChain(Pki.OtherLeaf.CertPem, Pki.Intermediate.CertPem);
        downloader.Release();
        await fetch.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.False(vm.IsFetching);
        Assert.Equal(Pki.OtherLeaf.CertPem, vm.CertificateText);
        Assert.Equal(Pki.Intermediate.CertPem, vm.ChainText);
        Assert.Null(vm.FetchStatus);
    }

    /// <summary>Verifies that with automatic analysis on, downloading missing certificates analyzes once.</summary>
    [Fact]
    public async Task FetchMissing_WithAutoAnalyze_AnalyzesTheResultOnce()
    {
        var trustStores = 0;
        var trust = Pki.TrustStore();
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader, trustSource: () =>
        {
            Interlocked.Increment(ref trustStores);
            return trust;
        });
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        vm.AutoAnalyzeDelay = TimeSpan.FromMilliseconds(50);
        vm.AutoAnalyze = true;
        Interlocked.Exchange(ref trustStores, 0);

        await vm.FetchMissingCommand.ExecuteAsync(null);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        await Task.Delay(500, TestContext.Current.CancellationToken);

        // One trust store for the download and one for the analysis it runs: the added chain doesn't also start one.
        Assert.Equal(2, Volatile.Read(ref trustStores));
    }

    /// <summary>Verifies that cancelling just as the download completes adds nothing to the inputs.</summary>
    [Fact]
    public async Task FetchMissing_CancelledAsTheDownloadCompletes_AddsNothing()
    {
        VerifyViewModel? vm = null;
        vm = CreateViewModel(new CancelledAtTheEndDownloader(Pki.Intermediate.Certificate.RawData, () => vm!.FetchMissingCancelCommand.Execute(null)));
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();

        await vm.FetchMissingCommand.ExecuteAsync(null);

        Assert.Equal("Download cancelled.", vm.FetchStatus);
        Assert.Empty(vm.ChainText);
    }

    /// <summary>
    /// Verifies that Clear also unticks "Include the root CA", so the choice doesn't carry over to the next certificate.
    /// </summary>
    [Fact]
    public async Task Clear_UnticksIncludeRoot()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem + Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        vm.IncludeRoot = true;

        vm.ClearCommand.Execute(null);

        Assert.False(vm.IncludeRoot);
        Assert.False(vm.CanIncludeRoot);

        vm.CertificateText = Pki.Leaf.CertPem + Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        Assert.True(vm.CanIncludeRoot);
        Assert.False(vm.IncludeRoot);
    }

    /// <summary>Verifies that a downloaded root the OS trusts isn't added, and the chain becomes trusted.</summary>
    [Fact]
    public async Task MissingRoot_FetchedRootTrustedByOperatingSystem_IsNotAddedAndChainBecomesTrusted()
    {
        // Windows' root lookup fails during analysis (e.g. offline); the root downloaded later is one Windows trusts.
        var system = new SwitchableRootSource();
        using var trust = new SystemTrustStore([], [], "Test system store", system);
        var downloader = new FakeDownloader(new() { ["http://aia.test.invalid/root.crt"] = Pki.Root.Certificate.RawData });
        var vm = CreateViewModel(downloader, trust);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;

        await vm.AnalyzeAsync();
        Assert.True(vm.CanFetchMissing);

        system.Root = Pki.Root;
        await vm.FetchMissingCommand.ExecuteAsync(null);

        Assert.StartsWith("Nothing to add.", vm.FetchStatus);
        Assert.Contains("is a trusted root on this computer", vm.FetchStatus);
        Assert.DoesNotContain("Downloaded by CertCheck", vm.ChainText);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);
        Assert.False(vm.CanFetchMissing);
        Assert.Null(vm.ExportBlockedReason);
    }

    /// <summary>
    /// <see cref="IOnDemandRootSource"/> fake standing in for the Windows root lookup: it finds <see cref="Root"/>
    /// whatever the certificate, or nothing while that is not set.
    /// </summary>
    private sealed class SwitchableRootSource : IOnDemandRootSource
    {
        /// <summary>Gets or sets the root the lookup finds, or <see langword="null"/> when it finds none.</summary>
        public TestCert? Root { get; set; }

        /// <summary>Returns <see cref="Root"/>, whatever certificate is asked about.</summary>
        /// <param name="certificate">The certificate to find the trusted root of; ignored.</param>
        /// <returns>The DER encoding of <see cref="Root"/>, or <see langword="null"/> when it is not set.</returns>
        public byte[]? FindTrustedRoot(OsslCertificate certificate) => Root?.Certificate.RawData;
    }

    /// <summary>Verifies that the PFX export writes a PFX that reads back, and remembers the settings.</summary>
    [Fact]
    public async Task BuildPfx_WritesVerifiedFileAndRemembersSettings()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        vm.PfxPassword = "pass";
        vm.PfxPasswordConfirm = "different";

        Assert.False(vm.BuildPfxCommand.CanExecute(null));
        Assert.Equal("The passwords do not match.", vm.PasswordProblem);
        Assert.NotNull(vm.PasswordAdvice);

        vm.PfxPassword = vm.PfxPasswordConfirm = "Correct-Horse-9";
        vm.WritePemFiles = true;
        vm.SelectedCompatibility = vm.CompatibilityOptions.Single(o => o.Value == PfxCompatibility.Legacy);
        Assert.True(vm.BuildPfxCommand.CanExecute(null));
        await vm.BuildPfxCommand.ExecuteAsync(null);

        Assert.True(vm.ExportSucceeded, vm.ExportMessage);
        // Saved directly in the output folder, without a subfolder for the site.
        Assert.Empty(Directory.GetDirectories(_temp.Path));
        var pfx = Assert.Single(Directory.GetFiles(_temp.Path, "www.example.test_*.pfx"));
        var contents = PfxBuilder.Read(File.ReadAllBytes(pfx), "Correct-Horse-9");
        Assert.True(contents.KeyMatchesCertificate);
        Assert.Single(contents.CaCertificates);
        Assert.Equal(4, Directory.GetFiles(_temp.Path, "www.example.test_*").Length);
        Assert.Equal(string.Empty, vm.PfxPassword);
        Assert.Equal(PfxCompatibility.Legacy, _settings.Settings.PfxCompatibility);
        Assert.True(_settings.SaveCount > 0);

        vm.OpenExportFolderCommand.Execute(null);
        Assert.Equal(_temp.Path, Assert.Single(_platform.OpenedFolders));
    }

    /// <summary>Verifies that including the root adds the trusted root to the PFX.</summary>
    [Fact]
    public async Task IncludeRoot_AddsTrustedRootToPfx()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem + Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();

        Assert.True(vm.CanIncludeRoot);
        vm.IncludeRoot = true;
        vm.PfxPassword = vm.PfxPasswordConfirm = "Passw0rd!";
        await vm.BuildPfxCommand.ExecuteAsync(null);

        var pfx = Assert.Single(Directory.GetFiles(_temp.Path, "*.pfx", SearchOption.AllDirectories));
        Assert.Equal(2, PfxBuilder.Read(File.ReadAllBytes(pfx), "Passw0rd!").CaCertificates.Count);
    }

    /// <summary>
    /// Verifies the labels of a self-signed root whose cross-signed copy is used, and of a CA with another key.
    /// </summary>
    [Fact]
    public async Task UnusedVersionsOfAChainCa_AreLabelledByWhatTheyAre()
    {
        var oldRoot = TestPki.Root("CertCheck Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        var rekeyed = TestPki.Intermediate(Pki.Root, "CertCheck Test Issuing CA");
        using var trust = new InMemoryTrustStore([oldRoot.ToOssl()], "Test trust store");
        var vm = CreateViewModel(trust: trust);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem + crossSigned.CertPem + Pki.Root.CertPem + rekeyed.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;

        await vm.AnalyzeAsync();

        Assert.Equal(["ROOT CA · DIRECT PATH (NOT USED)", "SAME NAME, DIFFERENT KEY (NOT USED)"], vm.UnusedItems.Select(i => i.RoleLabel));
    }

    /// <summary>Verifies that a cross-signed root is an alternate path, exported after the intermediate.</summary>
    [Fact]
    public async Task CrossSignedRoot_IsShownAsAlternatePathAndExportedAfterTheIntermediate()
    {
        // A GoDaddy-style bundle on a computer that trusts the new root: leaf, intermediate, the new root cross-signed
        // by the old root, and the old root.
        var oldRoot = TestPki.Root("CertCheck Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key);
        using var trust = new InMemoryTrustStore([Pki.Root.ToOssl(), oldRoot.ToOssl()], "Test trust store");
        var vm = CreateViewModel(trust: trust);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem + crossSigned.CertPem + oldRoot.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;

        await vm.AnalyzeAsync();

        Assert.Equal(3, vm.ChainItems.Count);
        Assert.False(vm.HasUnused);
        Assert.True(vm.HasCrossSigned);
        Assert.Equal(["CROSS-SIGNED ROOT", "ROOT CA · CROSS-SIGNED PATH"], vm.CrossSignedItems.Select(i => i.RoleLabel));
        Assert.Contains("Input #3", vm.CrossSignedItems[0].Badges);
        Assert.Contains("Included in export", vm.CrossSignedItems[0].Badges);
        Assert.Contains("Exported when the root is included", vm.CrossSignedItems[1].Badges);
        Assert.True(vm.CrossSignedItems[0].ShowConnector);
        Assert.False(vm.CrossSignedItems[1].ShowConnector);
        Assert.True(vm.Verdict!.Severity <= Severity.Info);
        Assert.True(vm.CanIncludeRoot);
        Assert.Equal("Include the root CA certificate 'CertCheck Old Root CA', which cross-signed 'CertCheck Test Root CA' (optional; clients already trust it)",
            vm.IncludeRootText);

        vm.PfxPassword = vm.PfxPasswordConfirm = "Passw0rd!";
        vm.WritePemFiles = true;
        await vm.BuildPfxCommand.ExecuteAsync(null);

        Assert.True(vm.ExportSucceeded, vm.ExportMessage);
        var pfx = Assert.Single(Directory.GetFiles(_temp.Path, "*.pfx", SearchOption.AllDirectories));
        Assert.Equivalent(new[] { Pki.Intermediate.Sha256, crossSigned.Sha256 },
            PfxBuilder.Read(File.ReadAllBytes(pfx), "Passw0rd!").CaCertificates.Select(c => c.Sha256Fingerprint));
        var fullChain = File.ReadAllText(Assert.Single(Directory.GetFiles(_temp.Path, "*.fullchain.pem", SearchOption.AllDirectories)));
        var positions = new[] { Pki.Leaf, Pki.Intermediate, crossSigned }.Select(c => fullChain.IndexOf(c.CertPem.Trim(), StringComparison.Ordinal)).ToList();
        Assert.All(positions, p => Assert.True(p >= 0));
        Assert.Equal(positions.Order(), positions);
        Assert.DoesNotContain(oldRoot.CertPem.Trim(), fullChain);
    }

    /// <summary>Verifies that an encrypted key blocks export until its passphrase unlocks it.</summary>
    [Fact]
    public async Task EncryptedKey_AsksForPassphrase()
    {
        var encrypted = ((RSA)Pki.Leaf.Key).ExportEncryptedPkcs8PrivateKeyPem("unlock-me",
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 2048));
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem + Pki.Intermediate.CertPem;
        vm.KeyText = encrypted;

        Assert.True(vm.IsKeyEncrypted);
        await vm.AnalyzeAsync();
        Assert.Contains("passphrase", vm.ExportBlockedReason);

        vm.KeyPassphrase = "unlock-me";
        await vm.AnalyzeAsync();
        Assert.Null(vm.ExportBlockedReason);
        Assert.Contains("unlocked", vm.InputSummary);
    }

    /// <summary>Verifies that opened PEM and DER files are sorted into the certificate, chain and key boxes.</summary>
    [Fact]
    public async Task OpenFiles_SortsCertificatesAndKeys()
    {
        var vm = CreateViewModel();
        _platform.FilesToOpen.Add(new PickedFile("site.key", Encoding.ASCII.GetBytes(Pki.Leaf.KeyPem)));
        _platform.FilesToOpen.Add(new PickedFile("site.crt", Encoding.ASCII.GetBytes(Pki.Leaf.CertPem)));
        _platform.FilesToOpen.Add(new PickedFile("ca.cer", Pki.Intermediate.Certificate.RawData));

        await vm.OpenFilesCommand.ExecuteAsync(null);

        Assert.Contains("BEGIN CERTIFICATE", vm.CertificateText);
        Assert.Contains("BEGIN CERTIFICATE", vm.ChainText);
        Assert.Contains("BEGIN PRIVATE KEY", vm.KeyText);
        Assert.Equal("Loaded 2 certificates and 1 private key from 3 files.", vm.InputMessage);
        await vm.AnalyzeAsync();
        Assert.Null(vm.ExportBlockedReason);
    }

    /// <summary>
    /// Verifies that when some picked files can't be read, the others are still loaded and the reasons are shown.
    /// </summary>
    [Fact]
    public async Task OpenFiles_LoadsTheReadableFilesAndSaysWhyOthersWerent()
    {
        var vm = CreateViewModel();
        _platform.FilesToOpen.Add(new PickedFile("site.crt", Encoding.ASCII.GetBytes(Pki.Leaf.CertPem)));
        _platform.ProblemsToReport.Add("big.pem is too large to be a certificate or key file.");

        await vm.OpenFilesCommand.ExecuteAsync(null);

        Assert.Contains("BEGIN CERTIFICATE", vm.CertificateText);
        Assert.Equal($"Loaded 1 certificate and 0 private keys from 1 file.{Environment.NewLine}big.pem is too large to be a certificate or key file.",
            vm.InputMessage);
    }

    /// <summary>Verifies that the reasons files couldn't be read are shown, even when no file was loaded.</summary>
    [Fact]
    public async Task LoadFiles_SaysWhyFilesCouldNotBeRead_AlsoWhenNoFileWasLoaded()
    {
        var vm = CreateViewModel();

        await vm.LoadFilesAsync([], ["big.pem is too large to be a certificate or key file."]);
        Assert.Equal("big.pem is too large to be a certificate or key file.", vm.InputMessage);

        await vm.LoadFilesAsync([new PickedFile("site.crt", Encoding.ASCII.GetBytes(Pki.Leaf.CertPem))], ["Access to the path 'site.key' is denied."]);
        Assert.Equal($"Loaded 1 certificate and 0 private keys from 1 file.{Environment.NewLine}Access to the path 'site.key' is denied.", vm.InputMessage);
        Assert.Contains("BEGIN CERTIFICATE", vm.CertificateText);
    }

    /// <summary>Verifies that Copy chain puts the chain in order, as PEM, on the clipboard.</summary>
    [Fact]
    public async Task CopyChain_PutsOrderedPemOnClipboard()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Intermediate.CertPem + Pki.Leaf.CertPem;
        await vm.AnalyzeAsync();

        await vm.CopyChainCommand.ExecuteAsync(null);

        var blocks = PemParser.Parse(_platform.Clipboard);
        Assert.Equal(2, blocks.Count);
        using var first = OsslCertificate.FromPemBlock(blocks[0]);
        Assert.Equal(Pki.Leaf.Sha256, first.Sha256Fingerprint);
    }

    /// <summary>Verifies that text that isn't a certificate gives an input error finding and no chain.</summary>
    [Fact]
    public async Task GarbageInput_ShowsInputErrors()
    {
        var vm = CreateViewModel();
        vm.CertificateText = "this is not a certificate";

        await vm.AnalyzeAsync();

        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.Contains(vm.Findings, f => f.Title.Contains("no PEM data"));
        Assert.Empty(vm.ChainItems);
    }

    /// <summary>Verifies that clearing during an analysis resets the page, and the analysis doesn't undo it.</summary>
    [Fact]
    public async Task Clear_ResetsEverything()
    {
        var ct = TestContext.Current.CancellationToken;
        using var started = new ManualResetEventSlim();
        using var gate = new ManualResetEventSlim();
        var trust = Pki.TrustStore();
        var vm = CreateViewModel(trustSource: () =>
        {
            started.Set();
            gate.Wait(TimeSpan.FromSeconds(5), ct);
            return trust;
        });
        vm.CertificateText = Pki.Leaf.CertPem;
        var inFlight = vm.AnalyzeAsync();
        Assert.True(started.Wait(TimeSpan.FromSeconds(5), ct));
        Assert.True(vm.IsBusy);

        vm.ClearCommand.Execute(null);
        Assert.False(vm.IsBusy);

        gate.Set();
        await inFlight;

        Assert.False(vm.IsBusy);
        Assert.False(vm.HasResult);
        Assert.Empty(vm.ChainItems);
        Assert.Equal(string.Empty, vm.CertificateText);
    }

    /// <summary>Verifies that with automatic analysis on, an entered certificate is analyzed after a delay.</summary>
    [Fact]
    public async Task AutoAnalyze_RunsAfterTyping()
    {
        var vm = CreateViewModel();
        vm.AutoAnalyzeDelay = TimeSpan.FromMilliseconds(10);
        vm.AutoAnalyze = true;

        vm.CertificateText = Pki.Leaf.CertPem;
        for (var i = 0; i < 200 && !vm.HasResult; i++)
        {
            await Task.Delay(25, TestContext.Current.CancellationToken);
        }

        Assert.True(vm.HasResult);
    }

    /// <summary>
    /// Verifies that an unexpected error in an automatic analysis, which nothing awaits, is shown instead of ending the
    /// app, even when showing it fails the first time.
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task AutoAnalyze_UnexpectedError_IsShownInsteadOfEndingTheApp(int failures)
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem;
        await vm.AnalyzeAsync();
        vm.AutoAnalyzeDelay = TimeSpan.FromMilliseconds(10);
        vm.AutoAnalyze = true;
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(vm.Verdict) && failures-- > 0)
            {
                throw new InvalidOperationException("boom");
            }
        };

        vm.CertificateText = string.Empty; // Clears the results, which raises the error.
        for (var i = 0; i < 200 && vm.ExportBlockedReason != "Analysis failed."; i++)
        {
            await Task.Delay(25, TestContext.Current.CancellationToken);
        }

        Assert.Equal("Analysis failed.", vm.ExportBlockedReason);
        Assert.Equal("Analysis failed", vm.Verdict!.Headline);
        Assert.False(vm.IsBusy);
    }

    /// <summary>
    /// Verifies that the cross-signed copy only some clients need is exported when chosen, before the chain's own version,
    /// and that the choice doesn't carry over to other certificates.
    /// </summary>
    [Fact]
    public async Task IncludeCrossSigned_AddsTheCopyToExportsOnlyWhenChosen()
    {
        var publicRoot = TestPki.Root("CertCheck Public Root CA");
        var copy = TestPki.Intermediate(publicRoot, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);
        using var trust = Pki.TrustStore();
        trust.UsePublicRoots(TestBundles.List(publicRoot));
        var vm = CreateViewModel(trust: trust);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem + copy.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        vm.PfxPassword = vm.PfxPasswordConfirm = "Passw0rd!";
        await vm.AnalyzeAsync();

        Assert.True(vm.CanIncludeCrossSigned);
        Assert.False(vm.IncludeCrossSigned);
        Assert.Contains("CertCheck Public Root CA", vm.IncludeCrossSignedText);
        Assert.Contains("Not exported", vm.CrossSignedItems[0].Badges);

        vm.IncludeCrossSigned = true;
        Assert.Contains("Included in export", vm.CrossSignedItems[0].Badges);
        Assert.DoesNotContain("Included in export", vm.CrossSignedItems[1].Badges); // Its root.
        vm.WritePemFiles = true;
        await vm.BuildPfxCommand.ExecuteAsync(null);

        Assert.True(vm.ExportSucceeded, vm.ExportMessage);
        var pfx = Assert.Single(Directory.GetFiles(_temp.Path, "*.pfx", SearchOption.AllDirectories));
        Assert.Equal(2, PfxBuilder.Read(File.ReadAllBytes(pfx), "Passw0rd!").CaCertificates.Count);
        var chain = File.ReadAllText(Assert.Single(Directory.GetFiles(_temp.Path, "*.chain.pem", SearchOption.AllDirectories)));
        var copyAt = chain.IndexOf(copy.CertPem.Trim(), StringComparison.Ordinal);
        Assert.True(copyAt >= 0 && copyAt < chain.IndexOf(Pki.Intermediate.CertPem.Trim(), StringComparison.Ordinal), chain);

        // Another copy: the choice was about the first one.
        var other = TestPki.Intermediate(publicRoot, "CertCheck Test Issuing CA", reuseKey: Pki.Intermediate.Key);
        vm.ChainText = Pki.Intermediate.CertPem + other.CertPem;
        await vm.AnalyzeAsync();
        Assert.True(vm.CanIncludeCrossSigned);
        Assert.False(vm.IncludeCrossSigned);

        vm.ChainText = Pki.Intermediate.CertPem;
        await vm.AnalyzeAsync();
        Assert.False(vm.CanIncludeCrossSigned);
    }

    /// <summary>
    /// Verifies that a revoked optional copy blocks exports only while it is included.
    /// </summary>
    [Fact]
    public async Task IncludeCrossSigned_RevokedCopy_BlocksExportsOnlyWhileIncluded()
    {
        const string crlUrl = "http://crl.test.invalid/optional.crl";
        var pki = RevocationPki.Instance;
        var publicRoot = TestPki.Root("CertCheck Public Root CA");
        var copy = TestPki.Intermediate(publicRoot, pki.Intermediate.Certificate.GetNameInfo(X509NameType.SimpleName, false),
            reuseKey: pki.Intermediate.Key, crlUrl: crlUrl);
        var transport = pki.HealthyTransport(out _, out _).AddCrl(crlUrl, TestCrl.Build(publicRoot, [(copy, X509RevocationReason.KeyCompromise)]));
        using var trust = pki.TrustStore();
        trust.UsePublicRoots(TestBundles.List(publicRoot));
        var vm = CreateViewModel(trust: trust, revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem + copy.CertPem;
        vm.KeyText = pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();

        await vm.CheckRevocationCommand.ExecuteAsync(null);

        Assert.Null(vm.ExportBlockedReason);
        Assert.Contains("no certificate in the chain has been revoked", vm.FetchStatus);
        Assert.Equal("Revoked", vm.CrossSignedItems[0].StatusText);

        vm.IncludeCrossSigned = true;
        Assert.Contains("Untick the option", vm.ExportBlockedReason);
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);

        vm.IncludeCrossSigned = false;
        Assert.Null(vm.ExportBlockedReason);
    }

    /// <summary>Verifies that revocation is checked on request, shown on the cards and kept on reanalysis.</summary>
    [Fact]
    public async Task CheckRevocation_ShowsStatusOnCards_AndSurvivesReanalysis()
    {
        var pki = RevocationPki.Instance;
        var transport = pki.HealthyTransport(out _, out _);
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem;
        vm.KeyText = pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        Assert.True(vm.CheckRevocationCommand.CanExecute(null));
        // Nothing is sent until the user asks.
        Assert.Empty(transport.Requests);

        await vm.CheckRevocationCommand.ExecuteAsync(null);

        Assert.Equal("Not revoked · OCSP", vm.ChainItems[0].Revocation!.Text);
        Assert.True(vm.ChainItems[1].Revocation!.IsOk);
        Assert.Null(vm.ChainItems[2].Revocation); // The root isn't checked.
        Assert.Contains(vm.Findings, f => f.Finding.Code == FindingCode.NotRevoked);
        Assert.Contains("no certificate in the chain has been revoked", vm.FetchStatus);
        Assert.Equal(Severity.Ok, vm.Verdict!.Severity);

        vm.HostNames = "good.example.test";
        await vm.AnalyzeAsync();
        Assert.NotNull(vm.ChainItems[0].Revocation);

        vm.ClearCommand.Execute(null);
        vm.CertificateText = pki.Leaf.CertPem + pki.Intermediate.CertPem;
        await vm.AnalyzeAsync();
        Assert.Null(vm.ChainItems[0].Revocation);
    }

    /// <summary>Verifies that a revocation check ending after the inputs were cleared keeps nothing.</summary>
    [Fact]
    public async Task CheckRevocation_WhenTheInputsAreClearedMeanwhile_KeepsNothing()
    {
        var pki = RevocationPki.Instance;
        var transport = new BlockingRevocationTransport(pki.HealthyTransport(out _, out _));
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem;
        await vm.AnalyzeAsync();

        var check = vm.CheckRevocationCommand.ExecuteAsync(null);
        await transport.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.ClearCommand.Execute(null);
        transport.Release();
        await check.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        // No "no certificate in the chain has been revoked" on the cleared page, and nothing kept for the next chain.
        Assert.False(vm.IsCheckingRevocation);
        Assert.Null(vm.FetchStatus);
        Assert.False(vm.HasResult);
        vm.CertificateText = pki.Leaf.CertPem + pki.Intermediate.CertPem;
        await vm.AnalyzeAsync();
        Assert.Null(vm.ChainItems[0].Revocation);
        Assert.DoesNotContain(vm.Findings, f => f.Finding.Code == FindingCode.NotRevoked);
    }

    /// <summary>Verifies that the revocation check covers a cross-signed copy, through its CRL.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CheckRevocation_CoversTheCrossSignedCopy(bool revoked)
    {
        const string oldRootCrl = "http://crl.test.invalid/old-root.crl";
        var pki = RevocationPki.Instance;
        var oldRoot = TestPki.Root("CertCheck Revocation Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Revocation Root CA", reuseKey: pki.Root.Key, crlUrl: oldRootCrl);
        var transport = pki.HealthyTransport(out _, out _)
            .AddCrl(oldRootCrl, TestCrl.Build(oldRoot, revoked ? [(crossSigned, X509RevocationReason.Superseded)] : []));
        using var trust = new InMemoryTrustStore([pki.Root.ToOssl(), oldRoot.ToOssl()], "Test trust store");
        var vm = CreateViewModel(trust: trust, revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem + crossSigned.CertPem;
        vm.KeyText = pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        Assert.Null(vm.ExportBlockedReason);

        await vm.CheckRevocationCommand.ExecuteAsync(null);

        // The copy, then the old root it leads to, from this computer's trust store.
        Assert.Equal(["CROSS-SIGNED ROOT", "ROOT CA · CROSS-SIGNED PATH"], vm.CrossSignedItems.Select(i => i.RoleLabel));
        Assert.Equal(["From this computer's trust store", "Trusted root", "Exported when the root is included"], vm.CrossSignedItems[1].Badges);
        Assert.Equal([true, false], vm.CrossSignedItems.Select(i => i.ShowConnector));
        var copy = vm.CrossSignedItems[0];
        if (revoked)
        {
            Assert.StartsWith("Revoked", copy.Revocation!.Text);
            Assert.Contains("(cross-signed copy)", vm.FetchStatus);
            Assert.Contains(vm.Findings, f => f.Finding.Title.StartsWith("Cross-signed certificate", StringComparison.Ordinal));
            Assert.Equal(Severity.Error, vm.Verdict!.Severity);
            Assert.Contains("cross-signed certificate", vm.ExportBlockedReason);
        }
        else
        {
            Assert.Equal("Not revoked · CRL", copy.Revocation!.Text);
            Assert.Contains("no certificate in the chain has been revoked", vm.FetchStatus);
            Assert.Null(vm.ExportBlockedReason);
        }
    }

    /// <summary>Verifies that a revoked cross-signed copy still blocks export once it is part of the chain.</summary>
    [Fact]
    public async Task RevokedCrossSignedCopy_StillBlocksExportAfterItMovesIntoTheChain()
    {
        const string oldRootCrl = "http://crl.test.invalid/old-root.crl";
        var pki = RevocationPki.Instance;
        var oldRoot = TestPki.Root("CertCheck Revocation Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Revocation Root CA", reuseKey: pki.Root.Key, crlUrl: oldRootCrl);
        var transport = pki.HealthyTransport(out _, out _)
            .AddCrl(oldRootCrl, TestCrl.Build(oldRoot, [(crossSigned, X509RevocationReason.Superseded)]));
        using var bothRoots = new InMemoryTrustStore([pki.Root.ToOssl(), oldRoot.ToOssl()], "Test trust store");
        using var oldRootOnly = new InMemoryTrustStore([oldRoot.ToOssl()], "Test trust store");
        ITrustStore trust = bothRoots;
        var vm = CreateViewModel(trustSource: () => trust, revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem + crossSigned.CertPem;
        vm.KeyText = pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();
        await vm.CheckRevocationCommand.ExecuteAsync(null);
        Assert.Contains("cross-signed certificate", vm.ExportBlockedReason);

        // The new root is no longer trusted, so the chain now goes through the copy (checked as a cross-signed copy).
        trust = oldRootOnly;
        await vm.AnalyzeAsync();

        Assert.Equal([pki.Leaf.Sha256, pki.Intermediate.Sha256, crossSigned.Sha256, oldRoot.Sha256], vm.ChainItems.Select(i => i.Fingerprint));
        Assert.Empty(vm.CrossSignedItems);
        Assert.Equal("A certificate in the chain has been revoked by its CA. Request a new certificate instead.", vm.ExportBlockedReason);
        Assert.Contains(vm.Findings, f => f.Finding.Title == "Intermediate 'CertCheck Revocation Root CA' has been revoked");
    }

    /// <summary>Verifies that a cross-signed copy beyond a path length limit says why it isn't exported.</summary>
    [Fact]
    public async Task CrossSignedCopyBeyondAPathLengthLimit_SaysWhyItIsNotExported()
    {
        var oldRoot = TestPki.Root("CertCheck Old Root CA");
        var crossSigned = TestPki.Intermediate(oldRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0);
        using var trust = new InMemoryTrustStore([Pki.Root.ToOssl(), oldRoot.ToOssl()], "Test trust store");
        var vm = CreateViewModel(trust: trust);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem + crossSigned.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;

        await vm.AnalyzeAsync();

        Assert.Contains("Path length limit exceeded", vm.CrossSignedItems[0].Badges);
        Assert.Contains("Not exported (path length limit exceeded)", vm.CrossSignedItems[0].Badges);
        Assert.Equal(Severity.Warning, vm.Verdict!.Severity);
        Assert.Null(vm.ExportBlockedReason);
    }

    /// <summary>Verifies that the root of an unusable path isn't called untrusted when the OS wasn't asked.</summary>
    [Fact]
    public async Task RootOfAPathBeyondALimit_IsNotCalledUntrustedWhenTheOperatingSystemWasNotAsked()
    {
        // Windows could trust the cross-signing root on demand, but isn't asked about a path clients can't use.
        var crossRoot = TestPki.Root("CertCheck Unasked Root CA");
        var crossSigned = TestPki.Intermediate(crossRoot, "CertCheck Test Root CA", reuseKey: Pki.Root.Key, pathLength: 0);
        using var trust = new SystemTrustStore([Pki.Root.ToOssl()], [], "Test system store", new SwitchableRootSource { Root = crossRoot });
        var vm = CreateViewModel(trust: trust);
        vm.CertificateText = Pki.Leaf.CertPem;
        vm.ChainText = Pki.Intermediate.CertPem + crossSigned.CertPem + crossRoot.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;

        await vm.AnalyzeAsync();

        Assert.Equal(["CROSS-SIGNED ROOT", "ROOT CA · CROSS-SIGNED PATH"], vm.CrossSignedItems.Select(i => i.RoleLabel));
        Assert.Contains("Trust not checked (path not usable)", vm.CrossSignedItems[1].Badges);
        Assert.DoesNotContain("Not trusted on this computer", vm.CrossSignedItems[1].Badges);
    }

    /// <summary>Verifies that a CA copy signed by the chain's own trusted root doesn't list that root again.</summary>
    [Fact]
    public async Task CopySignedByTheChainsTrustedRoot_DoesNotShowThatRootAsNotExported()
    {
        // The policy CA's copy is signed directly by the chain's root (from the trust store) and allows no
        // intermediates below it. That root is exported with "include the root", not as a root of the copy's path.
        var root = TestPki.Root("CertCheck Shortcut Root CA");
        var upper = TestPki.Intermediate(root, "CertCheck Shortcut Upper CA");
        var policy = TestPki.Intermediate(upper, "CertCheck Shortcut Policy CA");
        var issuing = TestPki.Intermediate(policy, "CertCheck Shortcut Issuing CA");
        var leaf = TestPki.Leaf(issuing, "shortcut.example.test");
        var copy = TestPki.Intermediate(root, "CertCheck Shortcut Policy CA", reuseKey: policy.Key, pathLength: 0);
        using var trust = new InMemoryTrustStore([root.ToOssl()], "Test trust store");
        var vm = CreateViewModel(trust: trust);
        vm.CertificateText = leaf.CertPem;
        vm.ChainText = issuing.CertPem + policy.CertPem + upper.CertPem + copy.CertPem;
        vm.KeyText = leaf.KeyPem;

        await vm.AnalyzeAsync();

        var item = Assert.Single(vm.CrossSignedItems);
        Assert.Equal("CROSS-SIGNED CA", item.RoleLabel);
        Assert.Contains("Not exported (path length limit exceeded)", item.Badges);
    }

    /// <summary>Verifies that an expired cross-signed copy isn't checked for revocation or exported.</summary>
    [Fact]
    public async Task ExpiredCrossSignedCopy_IsNotCheckedAndSaysWhyItIsNotExported()
    {
        const string oldRootCrl = "http://crl.test.invalid/old-root.crl";
        var pki = RevocationPki.Instance;
        var oldRoot = TestPki.Root("CertCheck Revocation Old Root CA");
        var expired = TestPki.Intermediate(oldRoot, "CertCheck Revocation Root CA", reuseKey: pki.Root.Key, crlUrl: oldRootCrl,
            notBefore: TestPki.LongAgo, notAfter: DateTimeOffset.UtcNow.AddDays(-10));
        var transport = pki.HealthyTransport(out _, out _)
            .AddCrl(oldRootCrl, TestCrl.Build(oldRoot, [(expired, X509RevocationReason.Superseded)]));
        using var trust = new InMemoryTrustStore([pki.Root.ToOssl(), oldRoot.ToOssl()], "Test trust store");
        var vm = CreateViewModel(trust: trust, revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem + expired.CertPem;
        vm.KeyText = pki.Leaf.KeyPem;
        await vm.AnalyzeAsync();

        await vm.CheckRevocationCommand.ExecuteAsync(null);

        Assert.DoesNotContain(transport.Requests, r => r.Contains(oldRootCrl, StringComparison.Ordinal));
        Assert.DoesNotContain(vm.Findings, f => f.Finding.Code == FindingCode.CertificateRevoked);
        Assert.NotEqual(Severity.Error, vm.Verdict!.Severity);
        Assert.Null(vm.ExportBlockedReason);
        Assert.Contains("Path not currently valid", vm.CrossSignedItems[0].Badges);
        Assert.Contains("Not exported (path not currently valid)", vm.CrossSignedItems[0].Badges);
    }

    /// <summary>Verifies that a revoked server certificate is an error, with the reason, and blocks export.</summary>
    [Fact]
    public async Task RevokedCertificate_IsAnErrorAndBlocksExport()
    {
        var pki = RevocationPki.Instance;
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: pki.HealthyTransport(out _, out _));
        vm.CertificateText = pki.RevokedLeaf.CertPem + pki.Intermediate.CertPem;
        vm.KeyText = pki.RevokedLeaf.KeyPem;
        await vm.AnalyzeAsync();
        Assert.Null(vm.ExportBlockedReason);

        await vm.CheckRevocationCommand.ExecuteAsync(null);

        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.Equal("Revoked", vm.ChainItems[0].StatusText);
        Assert.True(vm.ChainItems[0].IsError);
        Assert.Contains("Key compromise", vm.ChainItems[0].Revocation!.Text);
        Assert.Contains("revoked", vm.ExportBlockedReason);
        Assert.False(vm.BuildPfxCommand.CanExecute(null));
        Assert.StartsWith("Revoked by the CA: revoked.example.test", vm.FetchStatus);
    }

    /// <summary>Verifies that revocation can't be checked without the server certificate's issuer.</summary>
    [Fact]
    public async Task CheckRevocation_IsUnavailableWithoutAnIssuer()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem;
        await vm.AnalyzeAsync();

        Assert.False(vm.CanCheckRevocation);
        Assert.False(vm.CheckRevocationCommand.CanExecute(null));
    }

    /// <summary>Deletes the temporary folder.</summary>
    public void Dispose() => _temp.Dispose();

    /// <summary>Verifies that a damaged PKCS#7 file picked with Open files is reported instead of throwing.</summary>
    [Fact]
    public async Task OpenFiles_DamagedPkcs7_IsReported()
    {
        var vm = CreateViewModel();
        _platform.FilesToOpen.Add(new PickedFile("broken.p7b", Encoding.ASCII.GetBytes("-----BEGIN PKCS7-----\nMIIBa\n-----END PKCS7-----\n")));

        await vm.OpenFilesCommand.ExecuteAsync(null);

        Assert.Contains("broken.p7b: PKCS#7 bundle could not be read.", vm.InputMessage);
    }

    /// <summary>
    /// Verifies that a clipboard or picker that fails (e.g. while another program holds the clipboard) is reported: an
    /// exception from a command would end the app.
    /// </summary>
    [Fact]
    public async Task ClipboardAndPickerFailures_AreReported()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem;
        await vm.AnalyzeAsync();
        _platform.Failure = new TimeoutException("CLIPBRD_E_CANT_OPEN");
        var folder = vm.OutputFolder;

        await vm.CopyChainCommand.ExecuteAsync(null);
        await vm.BrowseOutputFolderCommand.ExecuteAsync(null);
        await vm.OpenFilesCommand.ExecuteAsync(null);

        Assert.StartsWith("Could not copy to the clipboard", vm.FetchStatus);
        Assert.StartsWith("Could not choose a folder", vm.ExportMessage);
        Assert.False(vm.ExportSucceeded);
        Assert.Equal(folder, vm.OutputFolder);
        Assert.Equal("CLIPBRD_E_CANT_OPEN", vm.InputMessage);
    }

    /// <summary>
    /// Verifies that the outcome of a revocation check isn't left standing beside another certificate, whether pasted or
    /// loaded from a scan.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RevocationStatusLine_GoesWithTheCertificatesItDescribes(bool load)
    {
        var pki = RevocationPki.Instance;
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: pki.HealthyTransport(out _, out _));
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem;
        await vm.AnalyzeAsync();
        await vm.CheckRevocationCommand.ExecuteAsync(null);
        Assert.Contains("no certificate in the chain has been revoked", vm.FetchStatus);

        if (load)
        {
            vm.LoadChain(pki.RevokedLeaf.CertPem, pki.Intermediate.CertPem);
        }
        else
        {
            vm.CertificateText = pki.RevokedLeaf.CertPem;
        }

        await vm.AnalyzeAsync();
        Assert.Null(vm.FetchStatus);
    }

    /// <summary>Verifies that a check that ends after its certificate was edited doesn't clear the new one.</summary>
    [Fact]
    public async Task CheckRevocation_WhenTheCertificateIsEditedMeanwhile_AsksToCheckAgain()
    {
        var pki = RevocationPki.Instance;
        var transport = new BlockingRevocationTransport(pki.HealthyTransport(out _, out _));
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem;
        await vm.AnalyzeAsync();

        var check = vm.CheckRevocationCommand.ExecuteAsync(null);
        await transport.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.CertificateText = pki.RevokedLeaf.CertPem;
        transport.Release();
        await check.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.Contains("Check again", vm.FetchStatus);
    }

    /// <summary>
    /// Verifies that a certificate known to be revoked stays revoked, and blocks exports, when a later check can't reach
    /// the CA, and that a good answer (e.g. a hold that was removed) lifts it.
    /// </summary>
    [Fact]
    public async Task RevokedCertificate_StaysRevokedUntilTheCaSaysOtherwise()
    {
        var pki = RevocationPki.Instance;
        IRevocationTransport transport = pki.HealthyTransport(out _, out _);
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: new SwitchingRevocationTransport(() => transport));
        vm.CertificateText = pki.RevokedLeaf.CertPem + pki.Intermediate.CertPem;
        vm.KeyText = pki.RevokedLeaf.KeyPem;
        await vm.AnalyzeAsync();
        await vm.CheckRevocationCommand.ExecuteAsync(null);
        Assert.Contains("revoked", vm.ExportBlockedReason);

        transport = new FakeRevocationTransport();
        await vm.CheckRevocationCommand.ExecuteAsync(null);
        Assert.Contains("revoked", vm.ExportBlockedReason);
        Assert.Equal(Severity.Error, vm.Verdict!.Severity);
        Assert.StartsWith("Revoked by the CA", vm.FetchStatus);

        transport = pki.HealthyTransport(out var responder, out _);
        responder.Set(pki.RevokedLeaf, TestCertStatus.Good);
        await vm.CheckRevocationCommand.ExecuteAsync(null);
        Assert.Null(vm.ExportBlockedReason);
    }

    /// <summary>
    /// Verifies that no PFX is built from inputs that differ from the ones analyzed, and that analyzing them, also after an
    /// analysis that failed, makes it possible again.
    /// </summary>
    [Fact]
    public async Task BuildPfx_WaitsForTheAnalysisOfChangedInputs()
    {
        var fail = false;
        var trust = Pki.TrustStore();
        var vm = CreateViewModel(trustSource: () => fail ? throw new InvalidOperationException("no store") : trust);
        vm.CertificateText = Pki.Leaf.CertPem + Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        vm.PfxPassword = vm.PfxPasswordConfirm = "passw0rd";
        await vm.AnalyzeAsync();
        Assert.True(vm.BuildPfxCommand.CanExecute(null));

        var changes = 0;
        vm.BuildPfxCommand.CanExecuteChanged += (_, _) => changes++;
        vm.CertificateText = Pki.OtherLeaf.CertPem + Pki.Intermediate.CertPem;
        Assert.False(vm.BuildPfxCommand.CanExecute(null));
        Assert.True(changes > 0);
        await vm.BuildPfxCommand.ExecuteAsync(null);
        Assert.False(vm.ExportSucceeded);
        Assert.False(Directory.Exists(_temp.Path));

        vm.CertificateText = Pki.Leaf.CertPem + "\n" + Pki.Intermediate.CertPem;
        fail = true;
        await vm.AnalyzeAsync();
        Assert.False(vm.BuildPfxCommand.CanExecute(null));

        fail = false;
        changes = 0;
        await vm.AnalyzeAsync();
        Assert.True(changes > 0);
        Assert.True(vm.BuildPfxCommand.CanExecute(null));

        // The host names don't change what is exported.
        vm.HostNames = "www.example.test";
        Assert.True(vm.BuildPfxCommand.CanExecute(null));
        await vm.BuildPfxCommand.ExecuteAsync(null);
        Assert.True(vm.ExportSucceeded, vm.ExportMessage);
    }

    /// <summary>
    /// Verifies that when a PEM file can't be written after the PFX, the message names the PFX left behind, and not a file
    /// that was already there.
    /// </summary>
    [Fact]
    public async Task BuildPfx_ThatFailsHalfway_NamesTheFilesWritten()
    {
        var vm = CreateViewModel();
        vm.CertificateText = Pki.Leaf.CertPem + Pki.Intermediate.CertPem;
        vm.KeyText = Pki.Leaf.KeyPem;
        vm.PfxPassword = vm.PfxPasswordConfirm = "passw0rd";
        await vm.AnalyzeAsync();
        // Folders in the way of the .crt file, whichever second the export starts in.
        for (var i = 0; i < 60; i++)
        {
            var stem = Path.Combine(_temp.Path, $"www.example.test_{CertFileNaming.Timestamp(DateTime.Now.AddSeconds(i))}");
            Directory.CreateDirectory(stem + ".crt");
            await File.WriteAllTextAsync(stem + ".note", "earlier", TestContext.Current.CancellationToken);
        }

        await vm.BuildPfxCommand.ExecuteAsync(null);

        Assert.False(vm.ExportSucceeded);
        var pfx = Assert.Single(Directory.GetFiles(_temp.Path, "*.pfx"));
        Assert.StartsWith("The export did not finish", vm.ExportMessage);
        Assert.Contains(Path.GetFileName(pfx), vm.ExportMessage);
        Assert.DoesNotContain(".note", vm.ExportMessage);
    }

    /// <summary>
    /// Verifies that a download of the missing issuer can be cancelled, leaves the inputs alone and can be run again.
    /// </summary>
    [Fact]
    public async Task FetchMissing_CanBeCancelled_AndRunAgain()
    {
        var downloader = new BlockingDownloader(new() { ["http://aia.test.invalid/issuing.crt"] = Pki.Intermediate.Certificate.RawData });
        var vm = CreateViewModel(downloader);
        vm.CertificateText = Pki.Leaf.CertPem;
        await vm.AnalyzeAsync();
        Assert.False(vm.FetchMissingCancelCommand.CanExecute(null));

        var fetch = vm.FetchMissingCommand.ExecuteAsync(null);
        await downloader.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        Assert.True(vm.FetchMissingCancelCommand.CanExecute(null));
        vm.FetchMissingCancelCommand.Execute(null);
        await fetch.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.False(vm.IsFetching);
        Assert.Equal("Download cancelled.", vm.FetchStatus);
        Assert.Equal(string.Empty, vm.ChainText);
        Assert.True(vm.HasResult);

        downloader.Release();
        await vm.FetchMissingCommand.ExecuteAsync(null);
        Assert.Contains("BEGIN CERTIFICATE", vm.ChainText);
    }

    /// <summary>Verifies that a revocation check can be cancelled, keeps the analysis shown and can be run again.</summary>
    [Fact]
    public async Task CheckRevocation_CanBeCancelled_AndRunAgain()
    {
        var pki = RevocationPki.Instance;
        var transport = new BlockingRevocationTransport(pki.HealthyTransport(out _, out _));
        var vm = CreateViewModel(trust: pki.TrustStore(), revocation: transport);
        vm.CertificateText = pki.Leaf.CertPem;
        vm.ChainText = pki.Intermediate.CertPem;
        await vm.AnalyzeAsync();

        var check = vm.CheckRevocationCommand.ExecuteAsync(null);
        await transport.Started.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        vm.CheckRevocationCancelCommand.Execute(null);
        await check.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);

        Assert.False(vm.IsCheckingRevocation);
        Assert.Equal("Revocation check cancelled.", vm.FetchStatus);
        Assert.True(vm.HasResult);
        Assert.Null(vm.ChainItems[0].Revocation);

        transport.Release();
        await vm.CheckRevocationCommand.ExecuteAsync(null);
        Assert.NotNull(vm.ChainItems[0].Revocation);
    }
}
