using System.Collections.ObjectModel;
using CertCheck.App.Services;
using CertCheck.Core.Certificates;
using CertCheck.Core.Generation;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CertCheck.App.ViewModels;

/// <summary>One file saved by the Key &amp; CSR page, as listed in the result.</summary>
/// <param name="Name">The file name.</param>
/// <param name="Description">What the file is for, e.g. "Certificate request — send this to your CA".</param>
/// <param name="Path">The full path of the file.</param>
/// <param name="IsSecret">Whether the file is the private key, which must be kept secret.</param>
public sealed record GeneratedFileViewModel(string Name, string Description, string Path, bool IsSecret);

/// <summary>"Key &amp; CSR": creates a private key and certificate signing request for a web certificate.</summary>
public sealed partial class GenerateViewModel : ViewModelBase
{
    private readonly IPlatformServices _platform;
    private readonly ISettingsStore _settings;
    /// <summary>
    /// Whether Generate was clicked since the form was last reset: the validation errors are then shown even while the
    /// common name is empty.
    /// </summary>
    private bool _attempted;

    /// <summary>
    /// Initializes a new instance of the <see cref="GenerateViewModel"/> class, filled in with the subject fields, key
    /// type and output folder of the last request.
    /// </summary>
    /// <param name="platform">The platform services, for the folder picker, the clipboard and opening folders.</param>
    /// <param name="settings">The settings, which remember the subject fields, key type and output folder.</param>
    public GenerateViewModel(IPlatformServices platform, ISettingsStore settings)
    {
        _platform = platform;
        _settings = settings;
        KeyTypes =
        [
            new ChoiceOption<KeyAlgorithm>(KeyAlgorithm.Rsa2048, "RSA 2048", "Most compatible. Accepted by every CA, server and client."),
            new ChoiceOption<KeyAlgorithm>(KeyAlgorithm.Rsa3072, "RSA 3072", "Stronger RSA; slightly slower handshakes."),
            new ChoiceOption<KeyAlgorithm>(KeyAlgorithm.Rsa4096, "RSA 4096", "Maximum RSA strength; slowest handshakes."),
            new ChoiceOption<KeyAlgorithm>(KeyAlgorithm.EcdsaP256, "ECDSA P-256", "Modern, small and fast. Supported by all current browsers and CAs."),
            new ChoiceOption<KeyAlgorithm>(KeyAlgorithm.EcdsaP384, "ECDSA P-384", "Modern with a higher security margin."),
        ];

        var s = settings.Settings;
        _organization = s.Organization ?? string.Empty;
        _organizationalUnit = s.OrganizationalUnit ?? string.Empty;
        _locality = s.Locality ?? string.Empty;
        _state = s.State ?? string.Empty;
        _country = s.Country ?? string.Empty;
        _email = s.Email ?? string.Empty;
        _selectedKeyType = KeyTypes.FirstOrDefault(k => k.Value == s.KeyAlgorithm) ?? KeyTypes[0];
        _outputFolder = s.OutputFolder ?? AppSettings.DefaultOutputFolder;
        Revalidate();
    }

    /// <summary>Gets the key algorithms to choose from, with what each is good for.</summary>
    public IReadOnlyList<ChoiceOption<KeyAlgorithm>> KeyTypes { get; }

    /// <summary>Gets or sets the common name (CN) of the subject, e.g. www.example.com.</summary>
    [ObservableProperty] private string _commonName = string.Empty;
    /// <summary>Gets or sets the additional DNS names and IP addresses for the certificate, as typed.</summary>
    [ObservableProperty] private string _subjectAlternativeNames = string.Empty;
    /// <summary>
    /// Gets or sets a value indicating whether the common name is added as the first subject alternative name (browsers
    /// only look at those).
    /// </summary>
    [ObservableProperty] private bool _includeCommonName = true;
    /// <summary>Gets or sets the organization (O) of the subject.</summary>
    [ObservableProperty] private string _organization;
    /// <summary>Gets or sets the organizational unit (OU) of the subject.</summary>
    [ObservableProperty] private string _organizationalUnit;
    /// <summary>Gets or sets the locality (L) of the subject.</summary>
    [ObservableProperty] private string _locality;
    /// <summary>Gets or sets the state or province (ST) of the subject.</summary>
    [ObservableProperty] private string _state;
    /// <summary>Gets or sets the country (C) of the subject.</summary>
    [ObservableProperty] private string _country;
    /// <summary>Gets or sets the e-mail address of the subject.</summary>
    [ObservableProperty] private string _email;
    /// <summary>Gets or sets the chosen key algorithm.</summary>
    [ObservableProperty] private ChoiceOption<KeyAlgorithm> _selectedKeyType;
    /// <summary>
    /// Gets or sets a value indicating whether the private key file is encrypted (AES-256) with a passphrase.
    /// </summary>
    [ObservableProperty] private bool _encryptKey;
    /// <summary>Gets or sets the passphrase that encrypts the private key file.</summary>
    [ObservableProperty] private string _keyPassphrase = string.Empty;
    /// <summary>Gets or sets the passphrase typed again, which must match.</summary>
    [ObservableProperty] private string _keyPassphraseConfirm = string.Empty;
    /// <summary>Gets or sets the folder the files are saved in.</summary>
    [ObservableProperty] private string _outputFolder;

    /// <summary>Gets or sets the preview of the names the files would be saved with.</summary>
    [ObservableProperty] private string _fileNamePreview = string.Empty;
    /// <summary>Gets or sets the preview of the folder the files would be saved in.</summary>
    [ObservableProperty] private string _folderPreview = string.Empty;

    /// <summary>Gets or sets a value indicating whether a key and CSR are being generated.</summary>
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(GenerateCommand))]
    private bool _isGenerating;

    /// <summary>Gets or sets a value indicating whether the form is valid.</summary>
    [ObservableProperty] private bool _isValid;

    /// <summary>Gets or sets a value indicating whether a result is shown.</summary>
    [ObservableProperty] private bool _hasResult;
    /// <summary>Gets or sets the error shown when generation fails, or null.</summary>
    [ObservableProperty] private string? _errorMessage;
    /// <summary>Gets or sets the generated CSR in PEM form.</summary>
    [ObservableProperty] private string _csrPem = string.Empty;
    /// <summary>Gets or sets the folder the files were saved in, or null.</summary>
    [ObservableProperty] private string? _resultFolder;
    /// <summary>Gets or sets the headline of the result, e.g. "Key and CSR created for www.example.com".</summary>
    [ObservableProperty] private string? _resultHeadline;
    /// <summary>Gets or sets the status line, or null.</summary>
    [ObservableProperty] private string? _status;

    /// <summary>Gets the subject alternative names the request would contain.</summary>
    public ObservableCollection<string> SanPreview { get; } = [];
    /// <summary>Gets the problems with the form, listed once a common name is typed or Generate was clicked.</summary>
    public ObservableCollection<string> ValidationErrors { get; } = [];
    /// <summary>Gets the files that were saved.</summary>
    public ObservableCollection<GeneratedFileViewModel> Files { get; } = [];
    /// <summary>Gets the rows describing the generated request.</summary>
    public ObservableCollection<DetailRow> CsrDetails { get; } = [];

    /// <summary>Gets a value indicating whether validation errors are listed.</summary>
    public bool ShowValidation => ValidationErrors.Count > 0;

    /// <summary>Revalidates the form when the common name changes.</summary>
    partial void OnCommonNameChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the subject alternative names change.</summary>
    partial void OnSubjectAlternativeNamesChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the option to include the common name changes.</summary>
    partial void OnIncludeCommonNameChanged(bool value) => Revalidate();
    /// <summary>Revalidates the form when the organization changes.</summary>
    partial void OnOrganizationChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the organizational unit changes.</summary>
    partial void OnOrganizationalUnitChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the locality changes.</summary>
    partial void OnLocalityChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the state changes.</summary>
    partial void OnStateChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the country changes.</summary>
    partial void OnCountryChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the e-mail address changes.</summary>
    partial void OnEmailChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the key encryption option changes.</summary>
    partial void OnEncryptKeyChanged(bool value) => Revalidate();
    /// <summary>Revalidates the form when the key passphrase changes.</summary>
    partial void OnKeyPassphraseChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the repeated key passphrase changes.</summary>
    partial void OnKeyPassphraseConfirmChanged(string value) => Revalidate();
    /// <summary>Revalidates the form when the output folder changes.</summary>
    partial void OnOutputFolderChanged(string value) => Revalidate();

    /// <summary>Builds the request from the form; the passphrase is included only when key encryption is on.</summary>
    /// <returns>The request.</returns>
    public CsrRequest BuildRequest() => new()
    {
        CommonName = CommonName.Trim(),
        SubjectAlternativeNames = [SubjectAlternativeNames],
        IncludeCommonNameInSans = IncludeCommonName,
        Organization = Organization,
        OrganizationalUnit = OrganizationalUnit,
        Locality = Locality,
        State = State,
        Country = Country,
        Email = Email,
        KeyAlgorithm = SelectedKeyType.Value,
        KeyPassphrase = EncryptKey ? KeyPassphrase : null,
    };

    /// <summary>
    /// Validates the form and updates the alternative name preview, the validation errors (listed once a common name is
    /// typed or Generate was clicked) and the file name and folder previews.
    /// </summary>
    private void Revalidate()
    {
        var request = BuildRequest();
        SanPreview.Clear();
        foreach (var san in CsrGenerator.ResolveSans(request))
        {
            SanPreview.Add(san.Value);
        }

        var problems = CsrGenerator.Validate(request).ToList();
        if (EncryptKey)
        {
            if (KeyPassphrase.Length == 0)
            {
                problems.Add("Enter a passphrase for the private key, or turn off encryption.");
            }
            else if (KeyPassphrase != KeyPassphraseConfirm)
            {
                problems.Add("The key passphrases do not match.");
            }
        }

        if (string.IsNullOrWhiteSpace(OutputFolder))
        {
            problems.Add("Choose a folder to save the files in.");
        }

        IsValid = problems.Count == 0;
        ValidationErrors.Clear();
        if (_attempted || !string.IsNullOrWhiteSpace(CommonName))
        {
            foreach (var problem in problems)
            {
                ValidationErrors.Add(problem);
            }
        }

        OnPropertyChanged(nameof(ShowValidation));

        var safe = CertFileNaming.SafeName(string.IsNullOrWhiteSpace(CommonName) ? "www.example.com" : CommonName);
        FolderPreview = string.IsNullOrWhiteSpace(OutputFolder) ? "…" : OutputFolder;
        FileNamePreview = $"{safe}_{CertFileNaming.Timestamp(DateTime.Now)}  .key  .csr  .cnf  .txt";
    }

    /// <summary>
    /// Returns whether no generation is running. The command stays enabled while the form is invalid: clicking shows
    /// what's wrong, even before anything is typed.
    /// </summary>
    private bool CanGenerate() => !IsGenerating;

    /// <summary>
    /// Validates the form and, when it is valid, generates the key and CSR, saves the files, shows the result and
    /// remembers the subject fields, key type and folder for the next request.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanGenerate))]
    private async Task GenerateAsync()
    {
        _attempted = true;
        Revalidate();
        if (!IsValid)
        {
            return;
        }

        var request = BuildRequest();
        var folder = OutputFolder.Trim();
        var time = DateTime.Now;
        var written = new WrittenFiles(folder, time);
        IsGenerating = true;
        ErrorMessage = null;
        try
        {
            var (generated, saved) = await Task.Run(() =>
            {
                var result = CsrGenerator.Generate(request);
                return (result, CsrGenerator.Save(result, folder, time));
            });

            Files.Clear();
            Files.Add(new GeneratedFileViewModel(Path.GetFileName(saved.KeyPath), "Private key — keep secret, never e-mail it", saved.KeyPath, true));
            Files.Add(new GeneratedFileViewModel(Path.GetFileName(saved.CsrPath), "Certificate request — send this to your CA", saved.CsrPath, false));
            Files.Add(new GeneratedFileViewModel(Path.GetFileName(saved.ConfigPath), "OpenSSL configuration (to re-create or audit)", saved.ConfigPath, false));
            Files.Add(new GeneratedFileViewModel(Path.GetFileName(saved.SummaryPath), "Summary of this request", saved.SummaryPath, false));

            var info = generated.Info;
            CsrDetails.Clear();
            CsrDetails.Add(new DetailRow("Subject", info.Subject));
            CsrDetails.Add(new DetailRow("Alternative names", string.Join(", ", info.SubjectAlternativeNames.Select(s => GeneralNames.Display(s)))));
            CsrDetails.Add(new DetailRow("Key", info.PublicKey.Description + (request.KeyPassphrase is null ? " (unencrypted)" : " (encrypted, AES-256)")));
            CsrDetails.Add(new DetailRow("Signature", $"{info.SignatureAlgorithm} — {(info.SignatureValid ? "verified by OpenSSL" : "INVALID")}"));
            if (info.PublicKey.ModulusMd5 is not null)
            {
                CsrDetails.Add(new DetailRow("Modulus MD5", info.PublicKey.ModulusMd5, true));
            }

            CsrDetails.Add(new DetailRow("Public key SHA-256", info.PublicKey.PublicKeySha256, true));

            CsrPem = generated.CsrPem;
            ResultFolder = saved.Folder;
            ResultHeadline = $"Key and CSR created for {request.CommonName}";
            HasResult = true;
            Status = null;
            Remember(request, folder);
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Generation failed: {ex.Message}{written.Describe()}";
        }
        finally
        {
            IsGenerating = false;
        }
    }

    /// <summary>Saves the subject fields, key type and output folder of a request in the settings.</summary>
    private void Remember(CsrRequest request, string folder)
    {
        var s = _settings.Settings;
        s.Organization = request.Organization;
        s.OrganizationalUnit = request.OrganizationalUnit;
        s.Locality = request.Locality;
        s.State = request.State;
        s.Country = request.Country;
        s.Email = request.Email;
        s.KeyAlgorithm = request.KeyAlgorithm;
        s.OutputFolder = folder;
        _settings.Save();
    }

    /// <summary>Lets the user choose the output folder.</summary>
    [RelayCommand]
    private async Task BrowseFolderAsync()
    {
        var (folder, problem) = await _platform.TryPickFolderAsync("Choose where to save keys and CSRs", OutputFolder);
        ErrorMessage = problem;
        if (!string.IsNullOrEmpty(folder))
        {
            OutputFolder = folder;
        }
    }

    /// <summary>Opens the folder the files were saved in.</summary>
    [RelayCommand]
    private void OpenResultFolder()
    {
        if (ResultFolder is not null)
        {
            _platform.OpenFolder(ResultFolder);
        }
    }

    /// <summary>Copies the CSR to the clipboard.</summary>
    [RelayCommand]
    private async Task CopyCsrAsync()
    {
        if (!string.IsNullOrEmpty(CsrPem))
        {
            Status = await _platform.TryCopyTextAsync(CsrPem,
                "CSR copied to the clipboard.");
        }
    }

    /// <summary>
    /// Clears the result, the names and the passphrases for a new request; the subject fields, key type and folder
    /// stay.
    /// </summary>
    [RelayCommand]
    private void NewRequest()
    {
        HasResult = false;
        CommonName = string.Empty;
        SubjectAlternativeNames = string.Empty;
        KeyPassphrase = KeyPassphraseConfirm = string.Empty;
        CsrPem = string.Empty;
        Files.Clear();
        CsrDetails.Clear();
        _attempted = false;
        Status = null;
        ErrorMessage = null;
        Revalidate();
    }
}
