using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using NetSentinel.Core;

namespace NetSentinel.App;

/// <summary>Shared accessible UI helpers: system brushes for automatic high-contrast/theme support, status glyph + words.</summary>
public static class Ui
{
    public static readonly Brush Accent = Freeze(Color.FromRgb(0x0B, 0x5C, 0xAD));
    public static readonly Brush AccentSoft = Freeze(Color.FromRgb(0xE7, 0xF0, 0xFA));
    public static readonly Brush WarningBrush = Freeze(Color.FromRgb(0x8A, 0x5A, 0x00));
    public static readonly Brush DangerBrush = Freeze(Color.FromRgb(0xA4, 0x26, 0x1C));
    public static readonly Brush SuccessBrush = Freeze(Color.FromRgb(0x1B, 0x6B, 0x3A));
    public static readonly Brush CardBorder = Freeze(Color.FromRgb(0xC9, 0xD1, 0xD9));
    public static readonly Brush CardBackground = Freeze(Color.FromRgb(0xFB, 0xFC, 0xFD));
    public static readonly Brush SubtleText = Freeze(Color.FromRgb(0x4A, 0x55, 0x60));

    private static Brush Freeze(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    public static string StateGlyph(UsabilityState state) => state switch
    {
        UsabilityState.Healthy => "✓",
        UsabilityState.Degraded or UsabilityState.SignInNeeded => "!",
        UsabilityState.Offline => "×",
        UsabilityState.Suspect or UsabilityState.Recovering or UsabilityState.Assessing => "◷",
        UsabilityState.Unknown => "?",
        UsabilityState.Gap => "Ⅱ",
        _ => "?",
    };

    public static string StateWords(UsabilityState state) => state switch
    {
        UsabilityState.Healthy => "Online",
        UsabilityState.Degraded => "Degraded",
        UsabilityState.SignInNeeded => "Sign-in may be needed",
        UsabilityState.Offline => "Offline",
        UsabilityState.Suspect => "Checking",
        UsabilityState.Recovering => "Recovering",
        UsabilityState.Assessing => "Checking",
        UsabilityState.Unknown => "Unverified",
        UsabilityState.Gap => "Paused",
        _ => state.ToString(),
    };

    public static Brush StateBrush(UsabilityState state) => state switch
    {
        UsabilityState.Healthy => SuccessBrush,
        UsabilityState.Offline => DangerBrush,
        UsabilityState.Degraded or UsabilityState.SignInNeeded or UsabilityState.Suspect => WarningBrush,
        _ => SubtleText,
    };

    public static TextBlock Text(string text, double size = 13, bool bold = false, Brush? foreground = null, bool wrap = true)
    {
        return new TextBlock
        {
            Text = text,
            FontSize = size,
            FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
            Foreground = foreground ?? SystemColors.ControlTextBrush,
            TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap,
            VerticalAlignment = VerticalAlignment.Center,
        };
    }

    public static Button Button(string text, Action onClick, bool primary = false, string? automationName = null)
    {
        var button = new Button
        {
            Content = text,
            Padding = new Thickness(12, 5, 12, 5),
            Margin = new Thickness(0, 0, 8, 6),
            MinHeight = 30,
            FontSize = 13,
            Cursor = System.Windows.Input.Cursors.Hand,
        };
        if (primary)
        {
            button.Background = Accent;
            button.Foreground = Brushes.White;
            button.BorderBrush = Accent;
            button.FontWeight = FontWeights.SemiBold;
        }
        button.Click += (_, _) => onClick();
        AutomationProperties.SetName(button, automationName ?? text);
        return button;
    }

    public static Border Card(UIElement child, Thickness? padding = null, Brush? border = null)
    {
        return new Border
        {
            Background = CardBackground,
            BorderBrush = border ?? CardBorder,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = padding ?? new Thickness(14),
            Margin = new Thickness(0, 0, 0, 12),
            Child = child,
        };
    }

    public static StackPanel Stack(params UIElement[] children)
    {
        var panel = new StackPanel();
        foreach (var child in children) panel.Children.Add(child);
        return panel;
    }

    public static WrapPanel Wrap(params UIElement[] children)
    {
        var panel = new WrapPanel();
        foreach (var child in children) panel.Children.Add(child);
        return panel;
    }

    public static string ConfidenceWords(Confidence confidence) => confidence switch
    {
        Confidence.High => "High confidence",
        Confidence.Medium => "Medium confidence",
        _ => "Low confidence",
    };

    public static string FormatLocal(DateTimeOffset? utc, string fallback = "unknown")
    {
        return utc is { } v ? v.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : fallback;
    }
}

public static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "NetSentinel";

    public static void Apply(bool enabled)
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(RunKey, writable: true) ?? Microsoft.Win32.Registry.CurrentUser.CreateSubKey(RunKey);
            if (key is null) return;
            if (enabled)
            {
                var exe = Environment.ProcessPath;
                if (!string.IsNullOrEmpty(exe)) key.SetValue(ValueName, $"\"{exe}\"");
            }
            else
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
            }
        }
        catch
        {
            // Startup registration is optional; failure never blocks saving other settings.
        }
    }
}
