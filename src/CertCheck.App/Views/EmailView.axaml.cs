using Avalonia.Controls;

namespace CertCheck.App.Views;

/// <summary>
/// The Email page, which checks a domain's mail DNS records, DNSSEC and DANE, and the TLS of its mail servers. Its data
/// context is a <see cref="ViewModels.EmailViewModel"/>.
/// </summary>
public sealed partial class EmailView : UserControl
{
    /// <summary>Initializes a new instance of the <see cref="EmailView"/> class.</summary>
    public EmailView() => InitializeComponent();
}
