using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace CertCheck.App.Converters;

/// <summary>
/// Converts a resource key (e.g. <c>IconKey</c>) to the application's geometry resource of that name, for icons whose
/// key comes from a binding. The conversion is one-way.
/// </summary>
public sealed class ResourceGeometryConverter : IValueConverter
{
    /// <summary>The shared instance, for use with <c>{x:Static}</c> in bindings.</summary>
    public static readonly ResourceGeometryConverter Instance = new();

    /// <summary>Looks up the geometry resource whose key is <paramref name="value"/>.</summary>
    /// <param name="value">The resource key.</param>
    /// <param name="targetType">The type of the target property (not used).</param>
    /// <param name="parameter">Not used.</param>
    /// <param name="culture">Not used.</param>
    /// <returns>
    /// The <see cref="Geometry"/>, or null when <paramref name="value"/> is not a string or names no geometry resource.
    /// </returns>
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is string key && Application.Current?.TryFindResource(key, out var resource) == true && resource is Geometry geometry
            ? geometry
            : null;

    /// <summary>Not supported: the conversion is one-way.</summary>
    /// <param name="value">Not used.</param>
    /// <param name="targetType">Not used.</param>
    /// <param name="parameter">Not used.</param>
    /// <param name="culture">Not used.</param>
    /// <returns>Never returns.</returns>
    /// <exception cref="NotSupportedException">Always thrown.</exception>
    public object? ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}
