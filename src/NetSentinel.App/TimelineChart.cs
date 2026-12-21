using System.Globalization;
using System.Windows;
using System.Windows.Media;
using NetSentinel.Core;

namespace NetSentinel.App;

/// <summary>
/// Accessible timeline chart: lines are never connected across gaps or unknown regions; unknown
/// spans are shaded; an equivalent text summary and table are provided by the hosting view.
/// </summary>
public sealed class TimelineChart : FrameworkElement
{
    public sealed record TimelinePoint(DateTimeOffset At, CoverageSampleOutcome? Outcome);
    private IReadOnlyList<TimelinePoint> _points = [];
    private IReadOnlyList<(DateTimeOffset Start, DateTimeOffset End)> _gaps = [];
    private DateTimeOffset _from;
    private DateTimeOffset _to;

    public string SummaryText { get; private set; } = "No timeline data yet.";
    public int GapCount { get; private set; }
    public int GoodSamples { get; private set; }
    public int BadSamples { get; private set; }
    public int DegradedSamples { get; private set; }
    public int UnknownSamples { get; private set; }

    public void SetData(IReadOnlyList<TimelinePoint> points, IReadOnlyList<(DateTimeOffset Start, DateTimeOffset End)> gaps, DateTimeOffset from, DateTimeOffset to)
    {
        _points = points;
        _gaps = gaps;
        _from = from;
        _to = to > from ? to : from.AddMinutes(1);
        GoodSamples = points.Count(p => p.Outcome == CoverageSampleOutcome.Good);
        BadSamples = points.Count(p => p.Outcome == CoverageSampleOutcome.Bad);
        DegradedSamples = points.Count(p => p.Outcome == CoverageSampleOutcome.Degraded);
        UnknownSamples = points.Count(p => p.Outcome is null or CoverageSampleOutcome.Mixed);
        GapCount = gaps.Count;
        SummaryText = points.Count == 0
            ? "No coverage samples recorded in this period yet. Start monitoring and verified checks to build a timeline; gaps are never extrapolated."
            : $"Accessible summary: {GoodSamples} good sample(s), {DegradedSamples} degraded sample(s), {BadSamples} bad sample(s), {UnknownSamples} unknown/mixed sample(s), {GapCount} recorded gap(s) in the selected period. Lines are not connected across unknown regions.";
        InvalidateVisual();
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        var width = double.IsInfinity(availableSize.Width) ? 640 : Math.Max(240, availableSize.Width);
        return new Size(width, 220);
    }

    protected override void OnRender(DrawingContext dc)
    {
        var width = ActualWidth <= 0 ? 640 : ActualWidth;
        const double height = 220, left = 46, right = 14, top = 16, bottom = 34;
        var plotW = Math.Max(10, width - left - right);
        var plotH = height - top - bottom;
        var dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;

        dc.DrawRectangle(Brushes.White, new Pen(Ui.CardBorder, 1), new Rect(0, 0, width, height));
        var axisPen = new Pen(Ui.SubtleText, 1);
        dc.DrawLine(axisPen, new Point(left, top + plotH), new Point(left + plotW, top + plotH));
        dc.DrawLine(axisPen, new Point(left, top), new Point(left, top + plotH));
        dc.DrawLine(new Pen(Ui.CardBorder, 1), new Point(left, top + plotH * 0.5), new Point(left + plotW, top + plotH * 0.5));

        FormattedText Label(string text, double size = 11) => new(text, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, new Typeface("Segoe UI"), size, Ui.SubtleText, dpi);
        dc.DrawText(Label("100 good"), new Point(2, top - 2));
        dc.DrawText(Label("50 degraded"), new Point(2, top + plotH * 0.5 - 8));
        dc.DrawText(Label("0 bad"), new Point(2, top + plotH - 12));

        var spanMs = Math.Max(1, (_to - _from).TotalMilliseconds);
        double X(DateTimeOffset t) => left + Math.Clamp((t - _from).TotalMilliseconds / spanMs, 0, 1) * plotW;
        double Y(double value) => top + plotH - Math.Clamp(value / 100.0, 0, 1) * plotH;
        double? Value(CoverageSampleOutcome? outcome) => outcome switch
        {
            CoverageSampleOutcome.Good => 100,
            CoverageSampleOutcome.Degraded => 50,
            CoverageSampleOutcome.Bad => 0,
            _ => null,
        };

        // Unknown / mixed point spans are shaded so gaps are visibly distinct from outage.
        var unknownBrush = new SolidColorBrush(Color.FromArgb(0x55, 0xD7, 0xDC, 0xE0));
        unknownBrush.Freeze();
        for (var i = 0; i < _points.Count; i++)
        {
            if (_points[i].Outcome is CoverageSampleOutcome.Good or CoverageSampleOutcome.Degraded or CoverageSampleOutcome.Bad) continue;
            var prev = i > 0 ? _points[i - 1].At : _points[i].At;
            var next = i + 1 < _points.Count ? _points[i + 1].At : _points[i].At.AddSeconds(30);
            var x1 = X(prev); var x2 = X(next);
            if (x2 > x1) dc.DrawRectangle(unknownBrush, null, new Rect(x1, top, x2 - x1, plotH));
        }
        foreach (var (start, end) in _gaps)
        {
            var x1 = X(start); var x2 = X(end);
            if (x2 > x1) dc.DrawRectangle(unknownBrush, null, new Rect(x1, top, x2 - x1, plotH));
        }

        var linePen = new Pen(Ui.Accent, 2.2) { LineJoin = PenLineJoin.Round };
        var segment = new List<TimelinePoint>();
        void Flush()
        {
            if (segment.Count == 1)
            {
                var p = segment[0];
                dc.DrawEllipse(Ui.Accent, null, new Point(X(p.At), Y(Value(p.Outcome)!.Value)), 3.2, 3.2);
            }
            else if (segment.Count > 1)
            {
                var geometry = new StreamGeometry();
                using (var ctx = geometry.Open())
                {
                    ctx.BeginFigure(new Point(X(segment[0].At), Y(Value(segment[0].Outcome)!.Value)), false, false);
                    for (var i = 1; i < segment.Count; i++)
                        ctx.LineTo(new Point(X(segment[i].At), Y(Value(segment[i].Outcome)!.Value)), true, true);
                }
                geometry.Freeze();
                dc.DrawGeometry(null, linePen, geometry);
            }
            segment.Clear();
        }
        foreach (var point in _points.OrderBy(p => p.At))
        {
            if (Value(point.Outcome) is null) { Flush(); continue; }
            segment.Add(point);
        }
        Flush();

        // Time axis labels.
        dc.DrawText(Label(_from.ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture)), new Point(left, top + plotH + 6));
        var endLabel = Label(_to.ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture));
        dc.DrawText(endLabel, new Point(Math.Max(left, left + plotW - endLabel.Width), top + plotH + 6));
        if (_points.Count == 0)
            dc.DrawText(Label("No samples yet - gaps are shaded, never connected", 13), new Point(left + 18, top + plotH / 2 - 10));
    }
}
