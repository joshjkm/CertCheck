using Avalonia.Controls;

namespace CertCheck.App.Views;

/// <summary>
/// The Redirect Check page, which follows a URL's redirects one step at a time. Its data context is a
/// <see cref="ViewModels.RedirectCheckViewModel"/>.
/// </summary>
public sealed partial class RedirectCheckView : UserControl
{
    /// <summary>Initializes a new instance of the <see cref="RedirectCheckView"/> class.</summary>
    public RedirectCheckView() => InitializeComponent();
}
