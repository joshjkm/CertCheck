using Avalonia.Controls;
using CertCheck.App.Services;

namespace CertCheck.App.Views;

/// <summary>
/// The main window: the navigation sidebar and the pages. Its data context is a
/// <see cref="ViewModels.MainWindowViewModel"/>.
/// </summary>
public sealed partial class MainWindow : Window
{
    /// <summary>
    /// Initializes a new instance of the <see cref="MainWindow"/> class, with the app's name and version as its title.
    /// </summary>
    public MainWindow()
    {
        InitializeComponent();
        Title = AppInfo.WindowTitle;
    }
}
