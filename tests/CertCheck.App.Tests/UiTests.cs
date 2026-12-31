using Avalonia;
using Avalonia.Automation.Peers;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Logging;
using Avalonia.LogicalTree;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using CertCheck.App.Services;
using CertCheck.App.ViewModels;
using CertCheck.App.Views;
using CertCheck.Core.Dns;
using CertCheck.Core.Revocation;
using CertCheck.Core.Tests.Infrastructure;
using CertCheck.Core.Updates;

namespace CertCheck.App.Tests;

/// <summary>
/// Tests that render the real views headlessly with Skia and fail on Avalonia binding and property warnings. When the
/// <c>CERTCHECK_SCREENSHOTS</c> environment variable names a folder, the tests save PNG screenshots there.
/// </summary>
public sealed class UiTests : IDisposable
{
    private static readonly StandardPki Pki = StandardPki.Instance;
    private readonly TempFolder _temp = new();
    private readonly BindingErrorSink _sink = new();

    /// <summary>Routes Avalonia's log to the sink that collects binding and property warnings.</summary>
    public UiTests() => Logger.Sink = _sink;

    /// <summary>
    /// Opens the main window at 1440 by 940 with a new view model, the given theme and services, and automatic analysis
    /// off on the Verify page.
    /// </summary>
    /// <returns>The window and its view model.</returns>
    private (MainWindow Window, MainWindowViewModel Vm) Open(string theme = "Light", FakeDownloader? downloader = null,
        InMemoryTrustStore? trust = null, IRevocationTransport? revocation = null)
    {
        var settings = new InMemorySettingsStore();
        settings.Settings.OutputFolder = _temp.Path;
        settings.Settings.Theme = theme;
        trust ??= Pki.TrustStore();
        var vm = new MainWindowViewModel(new FakePlatformServices(), settings, () => trust, downloader ?? new FakeDownloader(),
            revocation ?? new FakeRevocationTransport());
        vm.Verify.AutoAnalyze = false;
        MainWindowViewModel.ApplyTheme(theme);
        var window = new MainWindow { Width = 1440, Height = 940, DataContext = vm };
        window.Show();
        Pump();
        return (window, vm);
    }

    /// <summary>
    /// Runs pending UI jobs and render ticks a few times, so bindings and layout settle before the test looks at the
    /// window.
    /// </summary>
    private static void Pump()
    {
        for (var i = 0; i < 3; i++)
        {
            Dispatcher.UIThread.RunJobs();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
        }
    }

    /// <summary>
    /// Waits up to 10 seconds for <paramref name="condition"/> to become true, running UI jobs meanwhile, and fails the
    /// test otherwise.
    /// </summary>
    private static async Task WaitUntil(Func<bool> condition)
    {
        for (var i = 0; i < 400 && !condition(); i++)
        {
            await Task.Delay(25);
            Dispatcher.UIThread.RunJobs();
        }

        Assert.True(condition(), "Timed out waiting for the UI");
    }

    /// <summary>
    /// Renders a frame of the window and, when <c>CERTCHECK_SCREENSHOTS</c> names a folder, saves it there as
    /// <paramref name="name"/>.png.
    /// </summary>
    private static void Capture(Window window, string name)
    {
        Pump();
        var frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        var folder = Environment.GetEnvironmentVariable("CERTCHECK_SCREENSHOTS");
        if (!string.IsNullOrEmpty(folder))
        {
            Directory.CreateDirectory(folder);
            using var file = File.Create(Path.Combine(folder, name + ".png"));
            frame.Save(file, Avalonia.Media.Imaging.PngBitmapEncoderOptions.Default);
        }
    }

    /// <summary>Verifies that every sidebar page renders empty in the light and dark themes.</summary>
    [AvaloniaFact]
    public void EmptyPages_RenderInLightAndDarkThemes()
    {
        foreach (var theme in new[] { "Light", "Dark" })
        {
            var (window, vm) = Open(theme);
            Assert.Equal(theme == "Dark" ? ThemeVariant.Dark : ThemeVariant.Light, Application.Current!.ActualThemeVariant);
            foreach (var nav in vm.NavItems)
            {
                vm.SelectedNav = nav;
                Pump();
                Assert.True(nav.Page switch
                {
                    VerifyViewModel => vm.IsVerifyPage,
                    ScanViewModel => vm.IsScanPage,
                    ScanListViewModel => vm.IsScanListPage,
                    GenerateViewModel => vm.IsGeneratePage,
                    RedirectCheckViewModel => vm.IsRedirectPage,
                    EmailViewModel => vm.IsEmailPage,
                    DnsLookupViewModel => vm.IsDnsPage,
                    DnssecViewModel => vm.IsDnssecPage,
                    _ => false,
                });
                Capture(window, $"empty-{nav.Title.Replace("& ", string.Empty).Replace(' ', '-').ToLowerInvariant()}-{theme.ToLowerInvariant()}");
            }

            window.Close();
        }

        _sink.AssertClean();
    }

    /// <summary>Verifies that a loaded Mozilla root list shows in the sidebar and labels its roots on Verify.</summary>
    [AvaloniaFact]
    public async Task MozillaRootList_ShowsInSidebarAndVerifyPage()
    {
        // This computer doesn't trust the root, but Mozilla's list has it.
        var trust = InMemoryTrustStore.Empty;
        trust.UsePublicRoots(TestBundles.List(Pki.Root));
        var (window, vm) = Open(trust: trust);

        Assert.DoesNotContain(window.GetVisualDescendants().OfType<TextBlock>(), t => t.Text?.StartsWith("Mozilla roots", StringComparison.Ordinal) == true);
        vm.ShowPublicRoots(trust.PublicRoots, "Downloaded to C:\\CertCheck\\cacert.pem.");
        Pump();
        Assert.Contains(window.GetVisualDescendants().OfType<TextBlock>(), t => t.Text == "Mozilla roots of 2026-11-05" && t.IsEffectivelyVisible);
        Assert.Contains("Downloaded to", vm.OpenSslDetail);

        vm.Verify.CertificateText = Pki.Leaf.CertPem;
        vm.Verify.ChainText = Pki.Intermediate.CertPem;
        await vm.Verify.AnalyzeAsync();
        Pump();
        Capture(window, "verify-mozilla-root-not-trusted");

        var root = vm.Verify.ChainItems[^1];
        Assert.Equal("ROOT CA", root.RoleLabel);
        Assert.Contains("From Mozilla's root list", root.Badges);
        Assert.Contains("Not trusted on this computer", root.Badges);
        Assert.False(vm.Verify.CanFetchMissing);
        window.Close();
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Verify page renders an incomplete chain, a good one and a created PFX.</summary>
    [AvaloniaFact]
    public async Task VerifyPage_RendersAnalysisAndExport()
    {
        var (window, vm) = Open();
        var verify = vm.Verify;
        verify.CertificateText = Pki.Leaf.CertPem;
        verify.KeyText = Pki.Leaf.KeyPem;
        await verify.AnalyzeAsync();
        Pump();
        Capture(window, "verify-missing-intermediate");

        verify.ChainText = Pki.Intermediate.CertPem + Pki.Root.CertPem;
        verify.HostNames = "www.example.test";
        await verify.AnalyzeAsync();
        verify.ChainItems[0].IsExpanded = true;
        Pump();
        Capture(window, "verify-ok");

        verify.PfxPassword = verify.PfxPasswordConfirm = "Correct-Horse-9";
        await verify.BuildPfxCommand.ExecuteAsync(null);
        Assert.True(verify.ExportSucceeded, verify.ExportMessage);

        var scroller = window.GetVisualDescendants().OfType<VerifyView>().Single()
            .GetVisualDescendants().OfType<ScrollViewer>().First(s => Grid.GetColumn(s) == 2);
        scroller.Offset = new Vector(0, scroller.Extent.Height);
        Pump();
        Capture(window, "verify-pfx-created");

        MainWindowViewModel.ApplyTheme("Dark");
        scroller.Offset = new Vector(0, 0);
        Pump();
        Capture(window, "verify-ok-dark");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Scan website page renders the result for a misconfigured server.</summary>
    [AvaloniaFact]
    public async Task ScanPage_RendersServerResults()
    {
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Root]);
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems[1];
        vm.Scan.Target = server.Target;
        vm.Scan.ProbeProtocols = true;

        var scan = vm.Scan.ScanCommand.ExecuteAsync(null);
        await WaitUntil(() => scan.IsCompleted);
        await scan;
        Assert.True(vm.Scan.HasResult, vm.Scan.ErrorMessage);
        Pump();
        Capture(window, "scan-misconfigured");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Scan website page renders the CAA section.</summary>
    [AvaloniaFact]
    public async Task ScanPage_RendersTheCaaSection()
    {
        using var dns = new TestDnsServer(new TestZone().Caa("example.test", 0, "issue", "other-ca.test").Caa("example.test", 0, "iodef", "mailto:pki@example.test"));
        using var server = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems[1];
        vm.Scan.CaaCheck = ScanCaaViewModelTests.RealCheck(dns);
        vm.Scan.Target = server.Target;
        vm.Scan.ProbeProtocols = false;

        var scan = vm.Scan.ScanCommand.ExecuteAsync(null);
        await WaitUntil(() => scan.IsCompleted);
        await scan;
        Assert.True(vm.Scan.HasResult, vm.Scan.ErrorMessage);
        Assert.Single(vm.Scan.CaaSets);
        Pump();
        Capture(window, "scan-caa");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the DNSSEC page renders secure and bogus results, with the name servers card.</summary>
    [AvaloniaFact]
    public async Task DnssecPage_RendersSecureAndBogusResults()
    {
        foreach (var (theme, broken) in new[] { ("Light", false), ("Light", true), ("Dark", true) })
        {
            var network = TestDnssecNetwork.Standard(TestDenialKind.Nsec3);
            if (broken)
            {
                var zone = network.Zone("example.test");
                zone.PublishDs = false;
                zone.ExtraDs.Add(TestKey.Ecdsa(true).Ds(zone.Apex));
            }

            using var servers = new TestAuthoritativeServers(network);
            network.SignAll();
            var settings = new InMemorySettingsStore();
            settings.Settings.Theme = theme;
            MainWindowViewModel.ApplyTheme(theme);
            var vm = new MainWindowViewModel(new FakePlatformServices(), settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport(),
                dnssecCheck: DnssecViewModelTests.Check(network, servers: broken ? null : servers));
            var window = new MainWindow { Width = 1440, Height = 940, DataContext = vm };
            window.Show();
            vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Dnssec);
            vm.Dnssec.Name = "www.example.test";

            var check = vm.Dnssec.CheckCommand.ExecuteAsync(null);
            await WaitUntil(() => check.IsCompleted);
            await check;
            Assert.True(vm.Dnssec.HasResult, vm.Dnssec.ErrorMessage);
            Pump();
            Capture(window, broken ? $"dnssec-bogus{(theme == "Dark" ? "-dark" : string.Empty)}" : "dnssec-result");
            if (!broken)
            {
                Assert.True(vm.Dnssec.HasServers);
                var scroller = window.GetVisualDescendants().OfType<ScrollViewer>().Last(s => s.IsEffectivelyVisible && s.DataContext == vm.Dnssec);
                Pump();
                scroller.ScrollToEnd();
                Pump();
                Capture(window, "dnssec-servers");
            }

            window.Close();
        }

        _sink.AssertClean();
    }

    /// <summary>Verifies that the Scan list page renders a row per target and the summary.</summary>
    [AvaloniaFact]
    public async Task ScanListPage_RendersMixedResults()
    {
        using var good = new TestTlsServer(Pki.Leaf, [Pki.Intermediate]);
        using var noIntermediate = new TestTlsServer(Pki.Leaf, []);
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems[2];
        vm.ScanList.ProbeProtocols = false;
        vm.ScanList.CheckRevocation = false;
        vm.ScanList.ListText = $"{good.Target}\n{noIntermediate.Target}\n{ClosedPort.Target()}";

        var run = vm.ScanList.ScanAllCommand.ExecuteAsync(null);
        await WaitUntil(() => run.IsCompleted);
        await run;
        Pump();
        Capture(window, "scanlist-results");

        Assert.Equal(3, vm.ScanList.Rows.Count);
        var texts = window.GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible).Select(t => t.Text).ToList();
        Assert.All(vm.ScanList.Rows, r => Assert.Contains(r.Target, texts));
        Assert.Contains(vm.ScanList.Summary, texts);
        _sink.AssertClean();
    }

    /// <summary>Verifies that revocation results render on the Verify and Scan website pages.</summary>
    [AvaloniaFact]
    public async Task RevocationResults_Render()
    {
        var pki = RevocationPki.Instance;
        var (window, vm) = Open(trust: pki.TrustStore(), revocation: pki.HealthyTransport(out _, out _));
        var verify = vm.Verify;
        verify.CertificateText = pki.RevokedLeaf.CertPem;
        verify.ChainText = pki.Intermediate.CertPem;
        verify.KeyText = pki.RevokedLeaf.KeyPem;
        verify.HostNames = "revoked.example.test";
        await verify.AnalyzeAsync();
        var check = verify.CheckRevocationCommand.ExecuteAsync(null);
        await WaitUntil(() => check.IsCompleted);
        await check;
        Assert.Equal("Revoked", verify.ChainItems[0].StatusText);
        Pump();
        Capture(window, "verify-revoked");

        using var server = new TestTlsServer(pki.Leaf, [pki.Intermediate]);
        vm.SelectedNav = vm.NavItems[1];
        vm.Scan.Target = server.Target;
        vm.Scan.ServerNameOverride = "good.example.test";
        vm.Scan.ProbeProtocols = true;
        var scan = vm.Scan.ScanCommand.ExecuteAsync(null);
        await WaitUntil(() => scan.IsCompleted);
        await scan;
        Assert.True(vm.Scan.HasResult, vm.Scan.ErrorMessage);
        Pump();
        Capture(window, "scan-ok-revocation");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Generate CSR page renders the filled-in form and the result.</summary>
    [AvaloniaFact]
    public async Task GeneratePage_RendersResult()
    {
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems[3];
        var generate = vm.Generate;
        generate.CommonName = "www.example.com";
        generate.SubjectAlternativeNames = "example.com\nportal.example.com\n*.apps.example.com";
        generate.Organization = "My Organization Example";
        generate.OrganizationalUnit = "Information Technology";
        generate.Locality = "San Francisco";
        generate.State = "California";
        generate.Country = "US";
        Pump();
        Capture(window, "generate-form");

        var task = generate.GenerateCommand.ExecuteAsync(null);
        await WaitUntil(() => task.IsCompleted);
        await task;
        Assert.True(generate.HasResult, generate.ErrorMessage);
        Pump();
        Capture(window, "generate-result");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Redirect check page renders empty and with a redirect to HTTPS.</summary>
    [AvaloniaFact]
    public async Task RedirectPage_RendersChain()
    {
        using var dns = new TestDnsServer(new TestZone().A("www.example.test", "127.0.0.1"));
        using var https = new TestHttpServer(Pki.Leaf, [Pki.Intermediate]).Map("/new", TestHttpResponse.Ok());
        using var http = new TestHttpServer().Map("/old", TestHttpResponse.Redirect(301, https.Url("www.example.test", "/new")));
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Redirect);
        Pump();
        Capture(window, "redirect-empty");

        vm.Redirect.Url = http.Url("example.test", "/old");
        vm.Redirect.ConnectTo = "127.0.0.1";
        vm.Redirect.ExpectedUrl = https.Url("www.example.test", "/new");
        vm.Redirect.DnsServer.Text = dns.Address;
        var check = vm.Redirect.CheckCommand.ExecuteAsync(null);
        await WaitUntil(() => check.IsCompleted);
        await check;
        Assert.True(vm.Redirect.HasResult, vm.Redirect.ErrorMessage);
        Assert.Equal(2, vm.Redirect.Hops.Count);
        vm.Redirect.Hops[1].IsExpanded = true;
        Pump();
        Capture(window, "redirect-result");

        MainWindowViewModel.ApplyTheme("Dark");
        Pump();
        Capture(window, "redirect-result-dark");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Email page renders empty and with all its DNS sections, wide and narrow.</summary>
    [AvaloniaFact]
    public async Task EmailPage_RendersAllSections()
    {
        using var dns = new TestDnsServer(new TestZone()
            .Mx("example.test", 10, "mail.example.test")
            .A("mail.example.test", "192.0.2.25")
            .Txt("example.test", "v=spf1 mx include:_spf.provider.test ~all")
            .Txt("_spf.provider.test", "v=spf1 ip4:198.51.100.0/24 -all")
            .Txt("_dmarc.example.test", "v=DMARC1; p=none; rua=mailto:dmarc@reports.vendor.test")
            .Txt("selector1._domainkey.example.test", "v=DKIM1; k=rsa; p=")
            .Txt("_smtp._tls.example.test", "v=TLSRPTv1; rua=mailto:tls@example.test"));
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Email);
        Pump();
        Capture(window, "email-empty");

        vm.Email.Domain = "example.test";
        vm.Email.Selectors = "selector1";
        // The MX address is in TEST-NET: don't wait out real connect timeouts.
        vm.Email.CheckMailServerTls = false;
        vm.Email.CheckSubmissionPorts = false;
        vm.Email.DnsServer.Text = dns.Address;
        var check = vm.Email.CheckCommand.ExecuteAsync(null);
        await WaitUntil(() => check.IsCompleted);
        await check;
        Assert.True(vm.Email.HasResult, vm.Email.ErrorMessage);
        Assert.Equal(3, vm.Email.LeftSections.Count);
        Assert.Equal(3, vm.Email.RightSections.Count);
        Pump();
        Capture(window, "email-result");

        window.Width = 1080;
        Pump();
        Capture(window, "email-result-narrow");
        window.Width = 1440;

        MainWindowViewModel.ApplyTheme("Dark");
        Pump();
        Capture(window, "email-result-dark");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Email page renders the DNSSEC and DANE cards for a signed domain.</summary>
    [AvaloniaFact]
    public async Task EmailPage_RendersDnssecAndDane()
    {
        var cert = TestPki.Leaf(Pki.Intermediate, "mail1.example.test", rsa: false);
        var keyHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(cert.Certificate.PublicKey.ExportSubjectPublicKeyInfo()));
        using var smtp = new TestTlsServer(cert, [Pki.Intermediate], smtp: new SmtpScript(), address: System.Net.IPAddress.Loopback);
        using var dns = new TestDnsServer(new TestZone()
            .Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1")
            .Txt("example.test", "v=spf1 mx -all")
            .Txt("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:dmarc@example.test"));
        // The signed zone's MX is the test mail server, with a DANE-EE TLSA record (3 1 1) for its key.
        var network = TestDnssecNetwork.Standard();
        var zone = network.Zone("example.test");
        zone.Data.RemoveAll(r => r.Type == Core.Dns.Dnssec.RrType.MX);
        zone.Add("@ 300 IN MX 10 mail1.example.test.").Add("mail1 300 IN A 127.0.0.1").Add($"_25._tcp.mail1 300 IN TLSA 3 1 1 {keyHash}");
        network.SignAll();
        var settings = new InMemorySettingsStore();
        MainWindowViewModel.ApplyTheme("Light");
        var vm = new MainWindowViewModel(new FakePlatformServices(), settings, () => Pki.TrustStore(), new FakeDownloader(), new FakeRevocationTransport(),
            dnssecValidators: (_, _) => Task.FromResult(new Core.Dns.Dnssec.DnssecValidator(network, network.Anchors)));
        var window = new MainWindow { Width = 1440, Height = 940, DataContext = vm };
        window.Show();
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Email);
        vm.Email.Domain = "example.test";
        vm.Email.MailPort = smtp.Port;
        vm.Email.MailTlsTimeout = TimeSpan.FromSeconds(3);
        vm.Email.CheckSubmissionPorts = false;
        vm.Email.DnsServer.Text = dns.Address;

        var check = vm.Email.CheckCommand.ExecuteAsync(null);
        await WaitUntil(() => check.IsCompleted);
        await check;

        Assert.True(vm.Email.HasResult, vm.Email.ErrorMessage);
        Assert.Equal("DNSSEC", vm.Email.LeftSections[3].Title);
        Assert.Equal("In use on 1 of 1 mail server", vm.Email.RightSections.Single(s => s.Title == "DANE").Summary);
        Assert.Equal("DANE: 3 1 1 · matches on 1 of 1 address", Assert.Single(vm.Email.MailHosts).DaneText);
        Pump();
        Capture(window, "email-dnssec-dane");
        var view = window.GetVisualDescendants().OfType<EmailView>().Single();
        ScrollToMailSection(view);
        Capture(window, "email-dane-mail-tls");
        window.Close();
        _sink.AssertClean();
    }

    /// <summary>Verifies that the Email page renders the submission ports' rows when port 25 looks blocked.</summary>
    [AvaloniaFact]
    public async Task EmailPage_RendersSubmissionPorts_WhenPort25IsBlocked()
    {
        var cert = TestPki.Leaf(Pki.Intermediate, "mail1.example.test", ["mail1.example.test", "mail2.example.test"], rsa: false);
        using var starttls = new TestTlsServer(cert, [Pki.Intermediate], smtp: new SmtpScript(), address: System.Net.IPAddress.Loopback);
        using var tls = new TestTlsServer(cert, [Pki.Intermediate], address: System.Net.IPAddress.Loopback);
        using var dns = new TestDnsServer(new TestZone()
            .Mx("example.test", 10, "mail1.example.test").A("mail1.example.test", "127.0.0.1")
            .Mx("example.test", 20, "mail2.example.test").A("mail2.example.test", "127.0.0.2")
            .Txt("example.test", "v=spf1 mx -all")
            .Txt("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:dmarc@example.test"));
        var closed = ClosedPort.Next();
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Email);
        vm.Email.Domain = "example.test";
        vm.Email.MailPort = closed;
        vm.Email.SubmissionPort = starttls.Port;
        vm.Email.SubmissionsPort = tls.Port;
        vm.Email.MailTlsTimeout = TimeSpan.FromSeconds(3);
        vm.Email.DnsServer.Text = dns.Address;

        var check = vm.Email.CheckCommand.ExecuteAsync(null);
        await WaitUntil(() => check.IsCompleted);
        await check;

        Assert.True(vm.Email.HasResult, vm.Email.ErrorMessage);
        Assert.NotNull(vm.Email.MailTlsNote);
        Assert.Equal(2, vm.Email.MailHosts.Count);
        Assert.IsType<MailPortClosedRowViewModel>(vm.Email.MailHosts[1].Rows[0]);
        Pump();
        var view = window.GetVisualDescendants().OfType<EmailView>().Single();
        ScrollToMailSection(view);
        Capture(window, "email-submission-ports");
        _sink.AssertClean();
    }

    /// <summary>Scrolls the results to the "Mail server TLS" heading, so a screenshot shows that section.</summary>
    private static void ScrollToMailSection(EmailView view)
    {
        Pump();
        var scroller = view.GetVisualDescendants().OfType<ScrollViewer>().MaxBy(sv => sv.Extent.Height)!;
        var heading = view.GetVisualDescendants().OfType<TextBlock>().First(t => t.Text == "Mail server TLS");
        var top = heading.TranslatePoint(new Point(0, 0), (Visual)scroller.Content!)!.Value.Y;
        scroller.Offset = new Vector(0, Math.Max(0, top - 10));
        Pump();
    }

    /// <summary>Verifies that the Email page renders mail server TLS rows, tooltips and the blocked note.</summary>
    [AvaloniaFact]
    public async Task EmailPage_RendersMailServerTls()
    {
        // mail1 has a good address and one nothing listens on; mail2 has an expired certificate; no MTA-STS policy.
        var good = TestPki.Leaf(Pki.Intermediate, "mail1.example.test", ["mail1.example.test", "mail3.example.test"], rsa: false);
        var expired = TestPki.Leaf(Pki.Intermediate, "mail2.example.test", rsa: false,
            notBefore: DateTimeOffset.UtcNow.AddDays(-100), notAfter: DateTimeOffset.UtcNow.AddDays(-2));
        using var first = new TestTlsServer(good, [Pki.Intermediate], smtp: new SmtpScript(), address: System.Net.IPAddress.Parse("127.0.0.1"));
        using var second = new TestTlsServer(expired, [Pki.Intermediate], smtp: new SmtpScript(), address: System.Net.IPAddress.Parse("127.0.0.2"), port: first.Port);
        using var dns = new TestDnsServer(new TestZone()
            .Mx("example.test", 10, "mail1.example.test").Mx("example.test", 20, "mail2.example.test")
            .A("mail1.example.test", "127.0.0.1").A("mail1.example.test", "127.0.0.3")
            .A("mail2.example.test", "127.0.0.2")
            .Txt("example.test", "v=spf1 mx -all")
            .Txt("_dmarc.example.test", "v=DMARC1; p=reject; rua=mailto:dmarc@example.test"));
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Email);

        vm.Email.Domain = "example.test";
        vm.Email.MailPort = first.Port;
        vm.Email.MailTlsTimeout = TimeSpan.FromSeconds(3);
        vm.Email.CheckSubmissionPorts = false;
        vm.Email.DnsServer.Text = dns.Address;
        var check = vm.Email.CheckCommand.ExecuteAsync(null);
        await WaitUntil(() => check.IsCompleted);
        await check;
        Assert.True(vm.Email.HasResult, vm.Email.ErrorMessage);
        Assert.Equal(2, vm.Email.MailHosts.Count);
        Assert.True(vm.Email.MailHosts[0].Rows.Count == 2 && vm.Email.MailHosts[0].Rows[1].IsWarning);
        Assert.True(vm.Email.MailHosts[1].IsError);
        Pump();

        var view = window.GetVisualDescendants().OfType<EmailView>().Single();
        var texts = view.GetVisualDescendants().OfType<TextBlock>().Select(t => t.Text ?? string.Empty).ToList();
        Assert.Contains("Mail server TLS", texts);
        Assert.Contains("mail1.example.test", texts);
        Assert.Contains("mail2.example.test", texts);
        Assert.Contains(texts, t => t.StartsWith("127.0.0.1 · STARTTLS yes", StringComparison.Ordinal));
        Assert.Contains(texts, t => t.StartsWith("127.0.0.3 · ", StringComparison.Ordinal));
        Assert.Contains(texts, t => t.StartsWith("127.0.0.2 · STARTTLS yes", StringComparison.Ordinal) && t.Contains("· expired ", StringComparison.Ordinal));

        // The server's greeting is the row's tooltip.
        var goodRow = view.GetVisualDescendants().OfType<TextBlock>().First(t => (t.Text ?? string.Empty).StartsWith("127.0.0.1 · ", StringComparison.Ordinal));
        Assert.Equal("SMTP greeting: 220 mail.test ESMTP", goodRow.GetVisualAncestors().OfType<Grid>().Select(ToolTip.GetTip).First(tip => tip is not null));
        ScrollToMailSection(view);
        Capture(window, "email-mail-tls");

        MainWindowViewModel.ApplyTheme("Dark");
        Pump();
        Capture(window, "email-mail-tls-dark");

        // Port 25 looks blocked: only the note, no host cards.
        MainWindowViewModel.ApplyTheme("Light");
        vm.Email.MailPort = 1;
        vm.Email.MailTlsTimeout = TimeSpan.FromMilliseconds(500);
        check = vm.Email.CheckCommand.ExecuteAsync(null);
        await WaitUntil(() => check.IsCompleted);
        await check;
        Assert.Empty(vm.Email.MailHosts);
        Assert.NotNull(vm.Email.MailTlsNote);
        Pump();
        Assert.Contains(view.GetVisualDescendants().OfType<TextBlock>(), t => (t.Text ?? string.Empty).Contains("looks blocked", StringComparison.Ordinal));
        ScrollToMailSection(view);
        Capture(window, "email-mail-tls-blocked");
        _sink.AssertClean();
    }

    /// <summary>Verifies that the DNS lookup page renders the common record types, wide, narrow and dark.</summary>
    [AvaloniaFact]
    public async Task DnsPage_RendersResponses()
    {
        using var dns = new TestDnsServer(new TestZone()
            .A("www.example.test", "192.0.2.10")
            .Aaaa("www.example.test", "2001:db8::10")
            .Mx("www.example.test", 10, "mail.example.test")
            .Txt("www.example.test", "v=spf1 -all")
            .Caa("www.example.test", 0, "issue", "letsencrypt.org"));
        var (window, vm) = Open();
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Dns);
        Pump();
        Capture(window, "dns-empty");

        vm.Dns.Name = "www.example.test";
        vm.Dns.DnsServer.Text = dns.Address;
        var lookup = vm.Dns.LookupCommand.ExecuteAsync(null);
        await WaitUntil(() => lookup.IsCompleted);
        await lookup;
        Assert.True(vm.Dns.HasResult, vm.Dns.ErrorMessage);
        Assert.Equal(DnsLookup.CommonTypes.Count, vm.Dns.Responses.Count);

        // The server is now in the shared recent list, and the combo box still shows what was typed.
        Assert.Equal(dns.Address, vm.DnsHistory.Servers[0]);
        Pump();
        var combo = window.GetVisualDescendants().OfType<DnsLookupView>().Single().GetVisualDescendants().OfType<ComboBox>().Single(c => c.IsEditable);
        Assert.Equal(dns.Address, combo.Text);
        Capture(window, "dns-result");

        window.Width = 1080;
        Pump();
        Capture(window, "dns-result-narrow");
        window.Width = 1440;

        MainWindowViewModel.ApplyTheme("Dark");
        Pump();
        Capture(window, "dns-result-dark");
        _sink.AssertClean();
    }

    /// <summary>
    /// Verifies that the DNS server boxes keep their text when a lookup moves that server to the top of the shared list,
    /// or drops it from the list: an emptied box would send the next query to the system resolver.
    /// </summary>
    [AvaloniaFact]
    public async Task DnsServerBoxes_KeepTheirTextWhenTheListChanges()
    {
        using var dns = new TestDnsServer(new TestZone().A("www.example.test", "192.0.2.10"));
        var (window, vm) = Open();
        vm.DnsHistory.Remember(dns.Address);
        vm.DnsHistory.Remember("192.0.2.1");
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Email);
        Pump();
        vm.SelectedNav = vm.NavItems.Single(n => n.Page == vm.Dns);
        Pump();
        ComboBox Box<T>() where T : Control =>
            window.GetVisualDescendants().OfType<T>().Single().GetVisualDescendants().OfType<ComboBox>().Single(c => c.IsEditable);
        var box = Box<DnsLookupView>();
        var emailBox = Box<EmailView>();

        box.SelectedIndex = 1;
        emailBox.GetVisualDescendants().OfType<TextBox>().First().Text = dns.Address;
        Pump();
        Assert.Equal(dns.Address, vm.Dns.DnsServer.Text);
        Assert.Equal(dns.Address, vm.Email.DnsServer.Text);

        vm.Dns.Name = "www.example.test";
        var lookup = vm.Dns.LookupCommand.ExecuteAsync(null);
        await WaitUntil(() => lookup.IsCompleted);
        Pump();
        Assert.Equal([dns.Address, "192.0.2.1"], vm.DnsHistory.Servers);
        Assert.Equal(dns.Address, box.Text);
        Assert.Equal(dns.Address, vm.Dns.DnsServer.Server);
        Assert.Equal(dns.Address, emailBox.Text);
        Assert.Equal(dns.Address, vm.Email.DnsServer.Server);

        for (var i = 1; i <= DnsServerHistory.MaxEntries; i++)
        {
            vm.DnsHistory.Remember($"192.0.2.{i}");
        }

        Pump();
        Assert.DoesNotContain(dns.Address, vm.DnsHistory.Servers);
        Assert.Equal(dns.Address, box.Text);
        Assert.Equal(dns.Address, vm.Dns.DnsServer.Server);
        _sink.AssertClean();
    }

    /// <summary>
    /// Verifies that screen readers get a name for every navigation entry, text box and drop-down, also the ones shown only
    /// in some states (e.g. passphrases).
    /// </summary>
    [AvaloniaFact]
    public void NavigationAndInputs_HaveAccessibleNames()
    {
        var (window, vm) = Open();
        foreach (var nav in vm.NavItems)
        {
            vm.SelectedNav = nav;
            Pump();
        }

        static string Name(Control control) => ControlAutomationPeer.CreatePeerForElement(control).GetName();
        var navigation = window.GetVisualDescendants().OfType<ListBox>().Single(l => l.Classes.Contains("nav"));
        Assert.Equal(vm.NavItems.Select(n => n.Title), navigation.GetVisualDescendants().OfType<ListBoxItem>().Select(Name));

        // The logical tree has the inputs that aren't shown, the visual tree those inside templates.
        var inputs = window.GetLogicalDescendants().OfType<Control>().Concat(window.GetVisualDescendants().OfType<Control>())
            .Where(c => c is TextBox or ComboBox or ListBox).Distinct().ToList();
        Assert.Contains(inputs, c => c is TextBox { PasswordChar: not '\0' });
        Assert.Contains(inputs, c => c.Name == "PART_EditableTextBox");
        var unnamed = inputs.Where(c => string.IsNullOrWhiteSpace(Name(c)))
            .Select(c => $"{c.GetType().Name} {c.Name} on {c.FindLogicalAncestorOfType<UserControl>()?.GetType().Name}: {(c as TextBox)?.PlaceholderText}");
        Assert.Empty(unnamed);
        _sink.AssertClean();
    }

    /// <summary>
    /// Verifies that a newer release shows a banner above the page, which goes away with Later, in both themes.
    /// </summary>
    [AvaloniaFact]
    public void NewerRelease_ShowsABannerAboveThePage()
    {
        foreach (var theme in new[] { "Light", "Dark" })
        {
            var (window, vm) = Open(theme);
            window.Width = window.MinWidth;
            Pump();
            var page = window.GetVisualDescendants().OfType<VerifyView>().Single();
            var top = page.TranslatePoint(default, window)!.Value.Y;

            const string releases = "https://github.com/joshjkm/CertCheck/releases/";
            vm.ShowUpdate(new AvailableUpdate("99.0.0", new Uri(releases + "tag/v99.0.0"),
                new Uri(releases + "download/v99.0.0/CertCheck-99.0.0-win-x64.zip")), "CertCheck 99.0.0 is available");
            Capture(window, $"update-{theme.ToLowerInvariant()}");
            Assert.True(page.TranslatePoint(default, window)!.Value.Y > top);
            Assert.Contains("CertCheck 99.0.0 is available", vm.OpenSslDetail);

            vm.Update.LaterCommand.Execute(null);
            Pump();
            Assert.Equal(top, page.TranslatePoint(default, window)!.Value.Y);
            window.Close();
        }

        _sink.AssertClean();
    }

    /// <summary>Stops collecting Avalonia's log and deletes the temporary folder.</summary>
    public void Dispose()
    {
        Logger.Sink = null;
        _temp.Dispose();
    }

    /// <summary>Collects Avalonia's binding and property warnings, so tests fail on broken bindings.</summary>
    private sealed class BindingErrorSink : ILogSink
    {
        /// <summary>The warnings collected so far; guarded by a lock on the list.</summary>
        private readonly List<string> _errors = [];

        /// <summary>
        /// Returns whether events of a level and area are collected: warnings and worse about bindings and properties.
        /// </summary>
        /// <param name="level">The level of the event.</param>
        /// <param name="area">The area that logs the event.</param>
        /// <returns><see langword="true"/> when such events are collected.</returns>
        public bool IsEnabled(LogEventLevel level, string area) =>
            level >= LogEventLevel.Warning && area is LogArea.Binding or LogArea.Property;

        /// <summary>Collects a warning that has no property values.</summary>
        /// <param name="level">The level of the event.</param>
        /// <param name="area">The area that logged the event.</param>
        /// <param name="source">The object the event is about.</param>
        /// <param name="messageTemplate">The message, with placeholders for property values.</param>
        public void Log(LogEventLevel level, string area, object? source, string messageTemplate) =>
            Log(level, area, source, messageTemplate, []);

        /// <summary>Collects a warning with its property values.</summary>
        /// <param name="level">The level of the event.</param>
        /// <param name="area">The area that logged the event.</param>
        /// <param name="source">The object the event is about.</param>
        /// <param name="messageTemplate">The message, with placeholders for property values.</param>
        /// <param name="propertyValues">The values for the placeholders.</param>
        public void Log(LogEventLevel level, string area, object? source, string messageTemplate, params object?[] propertyValues)
        {
            lock (_errors)
            {
                _errors.Add($"[{area}] {messageTemplate} {string.Join(", ", propertyValues)} (source: {source})");
            }
        }

        /// <summary>Fails the test, listing up to 20 distinct warnings, when any were collected.</summary>
        public void AssertClean()
        {
            lock (_errors)
            {
                Assert.True(_errors.Count == 0, string.Join(Environment.NewLine, _errors.Distinct().Take(20)));
            }
        }
    }
}
