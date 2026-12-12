using Avalonia.Controls;

namespace CertCheck.App.Views;

/// <summary>
/// The Scan Website page, which connects to a server and checks the certificate and chain it sends. Its data context is
/// a <see cref="ViewModels.ScanViewModel"/>.
/// </summary>
public sealed partial class ScanView : UserControl
{
    /// <summary>Initializes a new instance of the <see cref="ScanView"/> class.</summary>
    public ScanView() => InitializeComponent();
}
