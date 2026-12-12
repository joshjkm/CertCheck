using Avalonia.Controls;

namespace CertCheck.App.Views;

/// <summary>
/// The DNSSEC page, which validates a name from the root trust anchors and shows the chain of trust. Its data context
/// is a <see cref="ViewModels.DnssecViewModel"/>.
/// </summary>
public sealed partial class DnssecView : UserControl
{
    /// <summary>Initializes a new instance of the <see cref="DnssecView"/> class.</summary>
    public DnssecView() => InitializeComponent();
}
