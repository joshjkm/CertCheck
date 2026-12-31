using Avalonia;
using Avalonia.Styling;
using CertCheck.App.Services;
using CertCheck.Core;
using CertCheck.Core.Analysis;
using CertCheck.Core.Dns;
using CertCheck.Core.Dns.Dnssec;
using CertCheck.Core.Revocation;
using CertCheck.Core.Updates;
using CommunityToolkit.Mvvm.ComponentModel;

namespace CertCheck.App.ViewModels;

/// <summary>An entry of the navigation list and the page it opens.</summary>
/// <param name="Title">The entry's title.</param>
/// <param name="Subtitle">The line under the title.</param>
/// <param name="IconKey">The resource key of the entry's icon.</param>
/// <param name="Page">The page the entry opens.</param>
public sealed record NavItem(string Title, string Subtitle, string IconKey, ViewModelBase Page);

/// <summary>
/// The main window: the navigation list and its pages, the links between the pages, the OpenSSL engine box and the
/// theme.
/// </summary>
public sealed partial class MainWindowViewModel : ViewModelBase
{
    private readonly ISettingsStore _settings;

    /// <summary>
    /// Initializes a new instance of the <see cref="MainWindowViewModel"/> class, creating every page.
    /// </summary>
    /// <param name="platform">The platform services (file and folder pickers, clipboard, opening folders).</param>
    /// <param name="settings">The settings, shared by the pages.</param>
    /// <param name="trustStore">Returns the trust store certificates are checked against.</param>
    /// <param name="downloader">Downloads missing issuer certificates from their AIA addresses.</param>
    /// <param name="revocationTransport">Network access for OCSP and CRL checks.</param>
    /// <param name="resolverFactory">
    /// Creates DNS resolvers for the DNS pages (defaults to CertCheck's own DNS client).
    /// </param>
    /// <param name="dnsHistory">
    /// Recently used DNS servers (defaults to the list in <paramref name="settings"/>).
    /// </param>
    /// <param name="caaIdentifiers">
    /// Returns the current CCADB list of CAA identifiers (null while not loaded). Without it, Scan Website doesn't
    /// check CAA.
    /// </param>
    /// <param name="dnssecCheck">Runs DNSSEC checks (defaults to CertCheck's own validator over the network).</param>
    /// <param name="dnssecValidators">
    /// Creates the DNSSEC validators the Email page and Scan Website use. Without it, they don't check DNSSEC.
    /// </param>
    /// <param name="publicSuffixes">
    /// Returns the Public Suffix List the Email page's DMARC check uses (null for the built-in copy).
    /// </param>
    public MainWindowViewModel(IPlatformServices platform, ISettingsStore settings, Func<ITrustStore> trustStore, IAiaDownloader downloader,
        IRevocationTransport revocationTransport, DnsResolverFactory? resolverFactory = null, DnsServerHistory? dnsHistory = null,
        Func<CaaIdentifierList?>? caaIdentifiers = null, Func<DnssecRequest, CancellationToken, Task<DnssecResult>>? dnssecCheck = null,
        Func<DnsResolverOptions, CancellationToken, Task<DnssecValidator>>? dnssecValidators = null,
        Func<PublicSuffixList?>? publicSuffixes = null)
    {
        _settings = settings;
        Update = new UpdateViewModel(platform, settings);
        Verify = new VerifyViewModel(platform, settings, trustStore, downloader, revocationTransport);
        Scan = new ScanViewModel(platform, settings, trustStore, downloader, revocationTransport);
        if (caaIdentifiers is not null)
        {
            // Scan Website has no DNS server field, so CAA is looked up through this computer's DNS servers (with
            // CertCheck's own queries).
            var factory = resolverFactory ?? DnsClientResolver.CreateAsync;
            Scan.CaaCheck = async (analysis, cancellationToken) =>
            {
                var resolver = await factory(new DnsResolverOptions(), cancellationToken).ConfigureAwait(false);
                return await new CaaChecker(resolver, caaIdentifiers()).CheckAsync(analysis, cancellationToken).ConfigureAwait(false);
            };
        }

        ScanList = new ScanListViewModel(platform, settings, trustStore, revocationTransport);
        Generate = new GenerateViewModel(platform, settings);
        DnsHistory = dnsHistory ?? new DnsServerHistory(settings);
        Redirect = new RedirectCheckViewModel(platform, DnsHistory, trustStore, resolverFactory);
        Email = new EmailViewModel(platform, DnsHistory, trustStore, resolverFactory, revocationTransport);
        Email.DnssecFactory = dnssecValidators;
        Email.PublicSuffixes = publicSuffixes;
        if (dnssecValidators is not null)
        {
            // Scan Website has no DNS server field, so DNSSEC is validated through this computer's DNS servers (with
            // CertCheck's own queries).
            Scan.DnssecCheck = async (name, cancellationToken) =>
                await (await dnssecValidators(new DnsResolverOptions(), cancellationToken).ConfigureAwait(false))
                    .ValidateAsync(name, RrType.A, null, cancellationToken).ConfigureAwait(false);
        }
        var dnssec = dnssecCheck ?? new DnssecChecker().CheckAsync;
        Dns = new DnsLookupViewModel(platform, DnsHistory, resolverFactory, dnssec);
        Dnssec = new DnssecViewModel(platform, DnsHistory, dnssec, settings);

        NavItems =
        [
            new NavItem("Verify & Build PFX", "Check cert, chain & key", "IconShieldCheck", Verify),
            new NavItem("Scan Website", "Inspect a live server", "IconGlobe", Scan),
            new NavItem("Scan List", "Check many sites at once", "IconServer", ScanList),
            new NavItem("Key & CSR", "Create a new request", "IconKey", Generate),
            new NavItem("Redirect Check", "HTTP redirects & HTTPS", "IconRedirect", Redirect),
            new NavItem("Email", "DNS records & mail TLS", "IconEmail", Email),
            new NavItem("DNS Lookup", "Query any record type", "IconDns", Dns),
            new NavItem("DNSSEC", "Chain of trust & signing", "IconLock", Dnssec),
        ];
        _selectedNav = NavItems[0];
        Scan.SendToVerifyHandler = (leaf, chain) =>
        {
            Verify.LoadChain(leaf, chain);
            SelectedNav = NavItems[0];
        };
        Redirect.ScanHandler = (target, serverName) =>
        {
            // The target is scanned on arrival, once a scan already running there has stopped. The task never fails, so
            // it isn't awaited.
            _ = Scan.ScanTargetAsync(target, serverName);
            SelectedNav = NavItems[1];
        };
        Dns.OpenDnssecHandler = (name, type) =>
        {
            Dnssec.DnsServer.Text = Dns.DnsServer.Text;
            SelectedNav = NavItems.Single(n => n.Page == Dnssec);
            _ = Dnssec.OpenAsync(name, type);
        };
        ScanList.OpenHandler = (target, result) =>
        {
            if (result is not null)
            {
                Scan.ShowResult(target, result);
                SelectedNav = NavItems[1];
                return;
            }

            // A row that couldn't be scanned is scanned live, once a scan already running there has stopped. The task
            // never fails, so it isn't awaited.
            _ = Scan.ScanTargetAsync(target);
            SelectedNav = NavItems[1];
        };

        var status = OpenSsl.Status;
        OpenSslAvailable = status.IsAvailable;
        OpenSslVersion = status.IsAvailable ? ShortVersion(status.VersionText) : "OpenSSL not found";
        _openSslDetail = status.IsAvailable ? $"{status.VersionText}\n{status.CryptoLibraryPath}" : status.Error ?? string.Empty;
        OpenSslError = status.Error;
        _theme = settings.Settings.Theme;
    }

    /// <summary>Gets the banner that offers a newer release.</summary>
    public UpdateViewModel Update { get; }
    /// <summary>Gets the Verify &amp; Build PFX page.</summary>
    public VerifyViewModel Verify { get; }
    /// <summary>Gets the Scan Website page.</summary>
    public ScanViewModel Scan { get; }
    /// <summary>Gets the Scan List page.</summary>
    public ScanListViewModel ScanList { get; }
    /// <summary>Gets the Key &amp; CSR page.</summary>
    public GenerateViewModel Generate { get; }
    /// <summary>Gets the Redirect Check page.</summary>
    public RedirectCheckViewModel Redirect { get; }
    /// <summary>Gets the Email page.</summary>
    public EmailViewModel Email { get; }
    /// <summary>Gets the DNS Lookup page.</summary>
    public DnsLookupViewModel Dns { get; }
    /// <summary>Gets the DNSSEC page.</summary>
    public DnssecViewModel Dnssec { get; }
    /// <summary>Gets the recently used DNS servers, shared by the DNS pages.</summary>
    public DnsServerHistory DnsHistory { get; }
    /// <summary>Gets the entries of the navigation list.</summary>
    public IReadOnlyList<NavItem> NavItems { get; }

    /// <summary>Gets or sets the selected navigation entry, which decides the page shown.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CurrentPage), nameof(IsVerifyPage), nameof(IsScanPage), nameof(IsScanListPage), nameof(IsGeneratePage),
        nameof(IsRedirectPage), nameof(IsEmailPage), nameof(IsDnsPage), nameof(IsDnssecPage))]
    private NavItem _selectedNav;

    /// <summary>Gets the page shown.</summary>
    public ViewModelBase CurrentPage => SelectedNav?.Page ?? Verify;

    /// <summary>Gets a value indicating whether the Verify &amp; Build PFX page is shown.</summary>
    public bool IsVerifyPage => CurrentPage == Verify;
    /// <summary>Gets a value indicating whether the Scan Website page is shown.</summary>
    public bool IsScanPage => CurrentPage == Scan;
    /// <summary>Gets a value indicating whether the Scan List page is shown.</summary>
    public bool IsScanListPage => CurrentPage == ScanList;
    /// <summary>Gets a value indicating whether the Key &amp; CSR page is shown.</summary>
    public bool IsGeneratePage => CurrentPage == Generate;
    /// <summary>Gets a value indicating whether the Redirect Check page is shown.</summary>
    public bool IsRedirectPage => CurrentPage == Redirect;
    /// <summary>Gets a value indicating whether the Email page is shown.</summary>
    public bool IsEmailPage => CurrentPage == Email;
    /// <summary>Gets a value indicating whether the DNS Lookup page is shown.</summary>
    public bool IsDnsPage => CurrentPage == Dns;
    /// <summary>Gets a value indicating whether the DNSSEC page is shown.</summary>
    public bool IsDnssecPage => CurrentPage == Dnssec;

    /// <summary>Gets a value indicating whether the OpenSSL libraries were loaded.</summary>
    public bool OpenSslAvailable { get; }
    /// <summary>
    /// Gets the short OpenSSL version shown in the engine box, e.g. "OpenSSL 3.5.5", or "OpenSSL not found".
    /// </summary>
    public string OpenSslVersion { get; }
    /// <summary>Gets why OpenSSL couldn't be loaded, or null.</summary>
    public string? OpenSslError { get; }

    /// <summary>
    /// The OpenSSL part of the engine box tooltip: the full version and the library path, or the error.
    /// </summary>
    private readonly string _openSslDetail;

    /// <summary>
    /// Gets the tooltip of the engine box: the OpenSSL library, then the state of Mozilla's root list, CCADB's CAA
    /// identifiers and the Public Suffix List, and the check for a newer release.
    /// </summary>
    public string OpenSslDetail => string.Join("\n\n",
        new[] { _openSslDetail, PublicRootsDetail, CaaIdentifiersDetail, PublicSuffixesDetail, UpdateDetail }.Where(t => !string.IsNullOrEmpty(t)));

    /// <summary>
    /// Gets or sets the short line under the OpenSSL version, e.g. "Mozilla roots of 2026-11-05"; null while there is
    /// no list.
    /// </summary>
    [ObservableProperty]
    private string? _publicRootsText;

    /// <summary>Gets or sets the state of Mozilla's root list, for the engine box tooltip.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OpenSslDetail))]
    private string? _publicRootsDetail;

    /// <summary>Gets or sets the state of CCADB's CAA identifiers, for the engine box tooltip.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OpenSslDetail))]
    private string? _caaIdentifiersDetail;

    /// <summary>Gets or sets the state of the Public Suffix List, for the engine box tooltip.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OpenSslDetail))]
    private string? _publicSuffixesDetail;

    /// <summary>Gets or sets the outcome of the check for a newer release, for the engine box tooltip.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OpenSslDetail))]
    private string? _updateDetail;

    /// <summary>
    /// Shows the outcome of the check for a newer release in the engine box tooltip, and offers the release if there is one.
    /// </summary>
    /// <param name="update">The newer release, or null when there is none or the check failed.</param>
    /// <param name="message">The outcome of the check.</param>
    public void ShowUpdate(AvailableUpdate? update, string message)
    {
        UpdateDetail = message;
        if (update is not null)
        {
            Update.Show(update);
        }
    }

    /// <summary>Shows the state of the Public Suffix List in the engine box tooltip.</summary>
    /// <param name="message">What loading or updating the list did; it names the list in use.</param>
    public void ShowPublicSuffixes(string message) => PublicSuffixesDetail = message;

    /// <summary>Shows the state of CCADB's CAA identifiers in the engine box tooltip.</summary>
    /// <param name="list">The list in use, or null when none could be loaded.</param>
    /// <param name="message">What loading or updating the list did.</param>
    public void ShowCaaIdentifiers(CaaIdentifierList? list, string message) =>
        CaaIdentifiersDetail = list is null ? message : $"{list.Description}\n{message}";

    /// <summary>
    /// Shows the state of Mozilla's root list (curl CA bundle) in the sidebar and the engine box tooltip.
    /// </summary>
    /// <param name="list">The list in use, or null when none could be loaded.</param>
    /// <param name="message">What loading or updating the list did.</param>
    public void ShowPublicRoots(PublicRootList? list, string message)
    {
        PublicRootsText = list is null ? null
            : list.MozillaDate is { } date ? $"Mozilla roots of {ChainItemViewModel.Date(date)}"
            : "Mozilla roots";
        PublicRootsDetail = list is null ? message : $"{list.Description}, {list.Roots.Count} roots\n{message}";
    }

    /// <summary>Gets or sets the theme: "System", "Light" or "Dark".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSystemTheme), nameof(IsLightTheme), nameof(IsDarkTheme))]
    private string _theme;

    /// <summary>
    /// Gets or sets a value indicating whether the system theme is chosen; setting it to true chooses it.
    /// </summary>
    public bool IsSystemTheme { get => Theme == "System"; set { if (value) { Theme = "System"; } } }
    /// <summary>
    /// Gets or sets a value indicating whether the light theme is chosen; setting it to true chooses it.
    /// </summary>
    public bool IsLightTheme { get => Theme == "Light"; set { if (value) { Theme = "Light"; } } }
    /// <summary>
    /// Gets or sets a value indicating whether the dark theme is chosen; setting it to true chooses it.
    /// </summary>
    public bool IsDarkTheme { get => Theme == "Dark"; set { if (value) { Theme = "Dark"; } } }

    /// <summary>Selects the first page again when the selection is cleared.</summary>
    partial void OnSelectedNavChanged(NavItem value)
    {
        // A ListBox can momentarily clear its selection; keep a page selected.
        if (value is null)
        {
            SelectedNav = NavItems[0];
        }
    }

    /// <summary>Applies the new theme and saves it in the settings.</summary>
    partial void OnThemeChanged(string value)
    {
        ApplyTheme(value);
        _settings.Settings.Theme = value;
        _settings.Save();
    }

    /// <summary>Applies a theme to the application.</summary>
    /// <param name="theme">"Light" or "Dark"; anything else follows the system theme.</param>
    public static void ApplyTheme(string theme)
    {
        if (Application.Current is { } app)
        {
            app.RequestedThemeVariant = theme switch
            {
                "Light" => ThemeVariant.Light,
                "Dark" => ThemeVariant.Dark,
                _ => ThemeVariant.Default,
            };
        }
    }

    /// <summary>
    /// Shortens an OpenSSL version text to its first two words, e.g. "OpenSSL 3.5.5 27 Jan 2026" to "OpenSSL 3.5.5".
    /// </summary>
    private static string ShortVersion(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return "OpenSSL";
        }

        var parts = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 ? $"{parts[0]} {parts[1]}" : text;
    }
}
