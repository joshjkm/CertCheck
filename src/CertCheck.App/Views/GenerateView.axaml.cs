using Avalonia.Controls;

namespace CertCheck.App.Views;

/// <summary>
/// The Key &amp; CSR page, which generates a private key and certificate signing request. Its data context is a
/// <see cref="ViewModels.GenerateViewModel"/>.
/// </summary>
public sealed partial class GenerateView : UserControl
{
    /// <summary>Initializes a new instance of the <see cref="GenerateView"/> class.</summary>
    public GenerateView()
    {
        InitializeComponent();

        // Selecting a key type must not scroll the whole form to bring the list into view.
        KeyTypeList.AddHandler(RequestBringIntoViewEvent, (_, e) => e.Handled = true);
    }
}
