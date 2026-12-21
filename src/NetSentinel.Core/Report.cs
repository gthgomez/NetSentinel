using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NetSentinel.Core;

public enum ReportFormat
{
    Html = 0,
    Csv = 1,
    Json = 2,
}

public sealed class ExportBlockedException : Exception
{
    public ExportBlockedException(string message) : base(message) { }
}

public sealed record ReportIncidentRow(
    string IncidentAlias,
    string Scope,
    string ConnectionAlias,
    string Finding,
    string Confidence,
    string FirstBadLocal,
    string ConfirmedLocal,
    string? ProvisionalRecoveryLocal,
    string? VerifiedRecoveryLocal,
    string Status,
    string DurationNote,
    IReadOnlyList<string> Evidence);

public sealed record ReportMetricRow(string Observation, string DuringFailure, string AfterReturn, string Notes);

public sealed record ReportGapRow(string StartLocal, string EndLocal, string Reason);

public sealed record ReportActionRow(string TimeLocal, string Action, string ConnectionAlias, string Consent, string Outcome);

public sealed record ReportChartPoint(double XSeconds, double? Y);

public sealed record ReportChartSeries(string Title, string YUnit, string XUnit, IReadOnlyList<ReportChartPoint> Points);

public sealed record AvailabilitySummary(
    string MonitoredCoverage,
    string ObservedGoodRatio,
    string VerifiedFailureSamples,
    string BoundedBadSpans,
    string UncertainTime,
    string Gaps,
    string DenominatorNote);

public sealed record SupportReportInput
{
    public DateTimeOffset GeneratedAtUtc { get; init; }
    public DateTimeOffset FromUtc { get; init; }
    public DateTimeOffset ToUtc { get; init; }
    public TimeSpan LocalOffset { get; init; }
    public string Title { get; init; } = "Network reliability report";
    public string PreparedFor { get; init; } = "Technical support";
    public string PrimaryAlias { get; init; } = "Home Wi-Fi";
    public string BackupAlias { get; init; } = "Phone backup";
    public string Assessment { get; init; } = "Assessment unavailable.";
    public string RequestText { get; init; } = "Please review the observations for this time window.";
    public string TimePrecision { get; init; } = "seconds";
    public string SelectedScope { get; init; } = "Effective path and local gateway";
    public IReadOnlyList<ReportIncidentRow> Incidents { get; init; } = [];
    public IReadOnlyList<ReportMetricRow> Metrics { get; init; } = [];
    public IReadOnlyList<ReportGapRow> Gaps { get; init; } = [];
    public IReadOnlyList<ReportActionRow> Actions { get; init; } = [];
    public AvailabilitySummary? Availability { get; init; }
    public IReadOnlyList<ReportChartSeries> Charts { get; init; } = [];
    public IReadOnlyList<string> OwnerNotes { get; init; } = [];
    public bool IncludeOwnerNotes { get; init; }
    public string? LocationLabel { get; init; }
    public string? AccountLabel { get; init; }
}

/// <summary>
/// Renders the allowlisted support report. Every text field is escaped for its output format;
/// CSV cells are neutralized against spreadsheet formulas; the HTML output is static (no scripts,
/// no links, no external resources, inline SVG charts with accessible tables). After rendering,
/// <see cref="RedactionGuard.ValidateOrThrow"/> inspects the result and blocks the export on any
/// forbidden term or active-content pattern.
/// </summary>
public static class ReportRenderer
{
    public const int SchemaVersion = 1;
    public const string TemplateVersion = "support-report-1";

    public static string Render(SupportReportInput input, ReportFormat format, IEnumerable<string>? forbiddenTerms = null)
    {
        var content = format switch
        {
            ReportFormat.Html => RenderHtml(input),
            ReportFormat.Csv => RenderCsv(input),
            ReportFormat.Json => RenderJson(input),
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };
        RedactionGuard.ValidateOrThrow(content, format, forbiddenTerms);
        return content;
    }

    private static string LocalTime(SupportReportInput input, DateTimeOffset utc)
    {
        var local = utc.ToOffset(input.LocalOffset);
        return input.TimePrecision == "minutes"
            ? local.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
            : local.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    }

    private static string OffsetLabel(TimeSpan offset)
    {
        var sign = offset < TimeSpan.Zero ? "−" : "+";
        var abs = offset.Duration();
        return $"UTC{sign}{abs.Hours:00}:{abs.Minutes:00}";
    }

    // ---------------------------------------------------------------- HTML
    private static string RenderHtml(SupportReportInput input)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine("<meta name=\"referrer\" content=\"no-referrer\">");
        sb.AppendLine($"<title>{H("NetSentinel support report")}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("""
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: #1b1f23; background: #ffffff; margin: 0; padding: 24px; line-height: 1.45; }
main { max-width: 920px; margin: 0 auto; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 28px 0 8px; border-bottom: 1px solid #d7dce0; padding-bottom: 4px; }
p { margin: 6px 0; }
.meta { color: #4a5560; font-size: 13px; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 14px; font-size: 13px; }
caption { text-align: left; font-weight: 600; padding: 4px 0; }
th, td { border: 1px solid #c9d1d9; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f3f5f7; font-weight: 600; }
.note { background: #f6f8fa; border-left: 4px solid #57606a; padding: 10px 12px; margin: 12px 0; }
.uncertain { font-style: italic; color: #4a5560; }
figure { margin: 12px 0 18px; }
figcaption { font-weight: 600; margin-bottom: 4px; }
svg { width: 100%; height: auto; border: 1px solid #d7dce0; background: #ffffff; }
details { margin-top: 6px; }
footer { margin-top: 28px; font-size: 12px; color: #4a5560; border-top: 1px solid #d7dce0; padding-top: 8px; }
@media print { body { padding: 0; } main { max-width: none; } h2 { break-after: avoid; } table, figure { break-inside: avoid; } details { display: block; } }
""");
        sb.AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body><main>");

        sb.AppendLine($"<h1>{H(input.Title)}</h1>");
        sb.AppendLine($"<p class=\"meta\">Prepared for {H(input.PreparedFor)} · Generated locally by NetSentinel · Report template {H(TemplateVersion)}</p>");
        sb.AppendLine($"<p class=\"meta\">Observed window (local, {H(OffsetLabel(input.LocalOffset))}): {H(LocalTime(input, input.FromUtc))} to {H(LocalTime(input, input.ToUtc))} · Time precision: {H(input.TimePrecision)}</p>");
        sb.AppendLine($"<p class=\"meta\">Selected scope: {H(input.SelectedScope)} · Connections use local aliases only ({H(input.PrimaryAlias)}; {H(input.BackupAlias)}).</p>");

        sb.AppendLine("<h2>Assessment</h2>");
        sb.AppendLine($"<div class=\"note\">{H(input.Assessment)}</div>");
        sb.AppendLine($"<p>{H(input.RequestText)}</p>");

        if (input.Availability is { } av)
        {
            sb.AppendLine("<h2>Availability summary</h2>");
            sb.AppendLine("<table>");
            sb.AppendLine("<caption>Availability accounting separates observed good, observed bad, uncertain edges and gaps</caption>");
            sb.AppendLine("<thead><tr><th scope=\"col\">Measure</th><th scope=\"col\">Value</th></tr></thead><tbody>");
            Row(sb, "Monitored coverage", av.MonitoredCoverage);
            Row(sb, "Observed good ratio", av.ObservedGoodRatio);
            Row(sb, "Verified failure samples", av.VerifiedFailureSamples);
            Row(sb, "Bounded observed bad spans", av.BoundedBadSpans);
            Row(sb, "Uncertain intervals", av.UncertainTime);
            Row(sb, "Gaps", av.Gaps);
            Row(sb, "Denominator note", av.DenominatorNote);
            sb.AppendLine("</tbody></table>");
        }

        if (input.Incidents.Count > 0)
        {
            sb.AppendLine("<h2>Incidents</h2>");
            sb.AppendLine("<table>");
            sb.AppendLine("<caption>Incident timeline with detection, provisional recovery and verification stored separately</caption>");
            sb.AppendLine("<thead><tr><th scope=\"col\">Incident</th><th scope=\"col\">Scope</th><th scope=\"col\">Connection</th><th scope=\"col\">Finding</th><th scope=\"col\">Confidence</th><th scope=\"col\">First bad sample</th><th scope=\"col\">Confirmed</th><th scope=\"col\">Provisional recovery</th><th scope=\"col\">Verified recovery</th><th scope=\"col\">Status and duration note</th></tr></thead><tbody>");
            foreach (var inc in input.Incidents)
            {
                sb.AppendLine("<tr>");
                Cell(sb, inc.IncidentAlias);
                Cell(sb, inc.Scope);
                Cell(sb, inc.ConnectionAlias);
                Cell(sb, inc.Finding);
                Cell(sb, inc.Confidence);
                Cell(sb, inc.FirstBadLocal);
                Cell(sb, inc.ConfirmedLocal);
                Cell(sb, inc.ProvisionalRecoveryLocal ?? "unknown");
                Cell(sb, inc.VerifiedRecoveryLocal ?? "unknown");
                Cell(sb, $"{inc.Status}. {inc.DurationNote}");
                sb.AppendLine("</tr>");
            }
            sb.AppendLine("</tbody></table>");
            foreach (var inc in input.Incidents)
            {
                sb.AppendLine($"<p><strong>{H(inc.IncidentAlias)} evidence:</strong> {H(string.Join(" | ", inc.Evidence))}</p>");
            }
        }

        if (input.Metrics.Count > 0)
        {
            sb.AppendLine("<h2>Observations</h2>");
            sb.AppendLine("<table>");
            sb.AppendLine("<caption>Reported spot observations and measured checks are labelled separately</caption>");
            sb.AppendLine("<thead><tr><th scope=\"col\">Observation</th><th scope=\"col\">During failure</th><th scope=\"col\">After return</th><th scope=\"col\">Notes</th></tr></thead><tbody>");
            foreach (var m in input.Metrics)
            {
                sb.AppendLine("<tr>");
                Cell(sb, m.Observation);
                Cell(sb, m.DuringFailure);
                Cell(sb, m.AfterReturn);
                Cell(sb, m.Notes);
                sb.AppendLine("</tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        if (input.Charts.Count > 0)
        {
            sb.AppendLine("<h2>Charts</h2>");
            sb.AppendLine("<p class=\"uncertain\">Lines are never connected across gaps or unknown regions. Each chart has an accessible table equivalent.</p>");
            for (var i = 0; i < input.Charts.Count; i++)
            {
                var chart = input.Charts[i];
                sb.AppendLine("<figure>");
                sb.AppendLine($"<figcaption>{H(chart.Title)}</figcaption>");
                sb.AppendLine(RenderSvgChart(chart, i));
                sb.AppendLine("<details><summary>Chart data table</summary>");
                sb.AppendLine("<table>");
                sb.AppendLine($"<caption>{H(chart.Title)} data</caption>");
                sb.AppendLine($"<thead><tr><th scope=\"col\">Time ({H(chart.XUnit)})</th><th scope=\"col\">Value ({H(chart.YUnit)})</th></tr></thead><tbody>");
                foreach (var p in chart.Points)
                {
                    sb.AppendLine("<tr>");
                    Cell(sb, p.XSeconds.ToString("0.#", CultureInfo.InvariantCulture));
                    Cell(sb, p.Y is { } y ? y.ToString("0.##", CultureInfo.InvariantCulture) : "unknown");
                    sb.AppendLine("</tr>");
                }
                sb.AppendLine("</tbody></table></details>");
                sb.AppendLine("</figure>");
            }
        }

        if (input.Gaps.Count > 0)
        {
            sb.AppendLine("<h2>Gaps</h2>");
            sb.AppendLine("<table><caption>Periods without valid monitoring are gaps, not outages</caption>");
            sb.AppendLine("<thead><tr><th scope=\"col\">Start</th><th scope=\"col\">End</th><th scope=\"col\">Reason</th></tr></thead><tbody>");
            foreach (var g in input.Gaps)
            {
                sb.AppendLine("<tr>");
                Cell(sb, g.StartLocal);
                Cell(sb, g.EndLocal);
                Cell(sb, g.Reason);
                sb.AppendLine("</tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        if (input.Actions.Count > 0)
        {
            sb.AppendLine("<h2>Changes and actions</h2>");
            sb.AppendLine("<table><caption>Recorded actions with consent and outcome; an action followed by improvement is not presented as causal success</caption>");
            sb.AppendLine("<thead><tr><th scope=\"col\">Time</th><th scope=\"col\">Action</th><th scope=\"col\">Connection</th><th scope=\"col\">Consent</th><th scope=\"col\">Outcome</th></tr></thead><tbody>");
            foreach (var act in input.Actions)
            {
                sb.AppendLine("<tr>");
                Cell(sb, act.TimeLocal);
                Cell(sb, act.Action);
                Cell(sb, act.ConnectionAlias);
                Cell(sb, act.Consent);
                Cell(sb, act.Outcome);
                sb.AppendLine("</tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        if (input.IncludeOwnerNotes && input.OwnerNotes.Count > 0)
        {
            sb.AppendLine("<h2>Owner notes (explicitly included for this export)</h2>");
            sb.AppendLine("<ul>");
            foreach (var note in input.OwnerNotes) sb.AppendLine($"<li>{H(note)}</li>");
            sb.AppendLine("</ul>");
        }

        sb.AppendLine("<footer>");
        sb.AppendLine("Exported fields are allowlisted aliases only. Raw logs, IP and MAC addresses, network names, profile identifiers, VPN product names, account details and location/account labels are excluded. No data was uploaded. Generated by NetSentinel locally.");
        sb.AppendLine("</footer>");
        sb.AppendLine("</main></body></html>");
        return sb.ToString();
    }

    private static void Row(StringBuilder sb, string name, string value)
    {
        sb.AppendLine("<tr>");
        Cell(sb, name);
        Cell(sb, value);
        sb.AppendLine("</tr>");
    }

    private static void Cell(StringBuilder sb, string? text) => sb.Append("<td>").Append(H(text ?? "")).Append("</td>");

    private static string H(string? text) => WebUtility.HtmlEncode(text ?? string.Empty);

    private static string RenderSvgChart(ReportChartSeries chart, int index)
    {
        const double width = 720, height = 180, left = 44, right = 12, top = 12, bottom = 26;
        var plotW = width - left - right;
        var plotH = height - top - bottom;

        var knownPoints = chart.Points.Where(p => p.Y is not null).ToList();
        var validX = chart.Points.Count > 0 ? chart.Points.Max(p => p.XSeconds) : 1;
        var validY = knownPoints.Count > 0 ? Math.Max(1e-9, knownPoints.Max(p => p.Y!.Value)) : 1;
        double X(double x) => left + (validX <= 0 ? 0 : x / validX * plotW);
        double Y(double y) => top + plotH - Math.Clamp(y / validY, 0, 1) * plotH;

        var sb = new StringBuilder();
        sb.AppendLine($"<svg viewBox=\"0 0 {width.ToString(CultureInfo.InvariantCulture)} {height.ToString(CultureInfo.InvariantCulture)}\" role=\"img\" aria-label=\"{H(chart.Title)} line chart with gaps; see data table\">");
        sb.AppendLine($"<title>{H(chart.Title)}</title>");
        // Axes
        sb.AppendLine($"<line x1=\"{left}\" y1=\"{top + plotH}\" x2=\"{left + plotW}\" y2=\"{top + plotH}\" stroke=\"#57606a\" stroke-width=\"1\"/>");
        sb.AppendLine($"<line x1=\"{left}\" y1=\"{top}\" x2=\"{left}\" y2=\"{top + plotH}\" stroke=\"#57606a\" stroke-width=\"1\"/>");
        sb.AppendLine($"<text x=\"{left - 6}\" y=\"{top + 10}\" text-anchor=\"end\" font-size=\"10\" fill=\"#4a5560\">{H(validY.ToString("0.##", CultureInfo.InvariantCulture))} {H(chart.YUnit)}</text>");
        sb.AppendLine($"<text x=\"{left - 6}\" y=\"{top + plotH}\" text-anchor=\"end\" font-size=\"10\" fill=\"#4a5560\">0</text>");
        sb.AppendLine($"<text x=\"{left + plotW / 2}\" y=\"{height - 6}\" text-anchor=\"middle\" font-size=\"10\" fill=\"#4a5560\">elapsed {H(chart.XUnit)} (unknown regions are not connected)</text>");

        // Segments separated by null values; never connect across gaps.
        var segment = new List<ReportChartPoint>();
        var segments = new List<List<ReportChartPoint>>();
        foreach (var p in chart.Points)
        {
            if (p.Y is null)
            {
                if (segment.Count > 0) { segments.Add(segment); segment = new List<ReportChartPoint>(); }
                continue;
            }
            segment.Add(p);
        }
        if (segment.Count > 0) segments.Add(segment);

        foreach (var seg in segments)
        {
            if (seg.Count == 1)
            {
                var p = seg[0];
                sb.AppendLine($"<circle cx=\"{X(p.XSeconds).ToString("0.##", CultureInfo.InvariantCulture)}\" cy=\"{Y(p.Y!.Value).ToString("0.##", CultureInfo.InvariantCulture)}\" r=\"2.5\" fill=\"#0b5cad\"/>");
            }
            else
            {
                var points = string.Join(" ", seg.Select(p => $"{X(p.XSeconds).ToString("0.##", CultureInfo.InvariantCulture)},{Y(p.Y!.Value).ToString("0.##", CultureInfo.InvariantCulture)}"));
                sb.AppendLine($"<polyline fill=\"none\" stroke=\"#0b5cad\" stroke-width=\"2\" points=\"{points}\"/>");
            }
        }
        // Mark gap regions on the x axis as shaded rectangles for unknown points between known ones.
        for (var i = 0; i < chart.Points.Count; i++)
        {
            if (chart.Points[i].Y is not null) continue;
            var prev = i > 0 ? chart.Points[i - 1].XSeconds : chart.Points[i].XSeconds;
            var next = i + 1 < chart.Points.Count ? chart.Points[i + 1].XSeconds : chart.Points[i].XSeconds;
            var x1 = X(prev); var x2 = X(next);
            if (x2 <= x1) continue;
            sb.AppendLine($"<rect x=\"{x1.ToString("0.##", CultureInfo.InvariantCulture)}\" y=\"{top}\" width=\"{(x2 - x1).ToString("0.##", CultureInfo.InvariantCulture)}\" height=\"{plotH}\" fill=\"#d7dce0\" fill-opacity=\"0.5\"/>");
        }
        sb.AppendLine("</svg>");
        return sb.ToString();
    }

    // ---------------------------------------------------------------- CSV
    private static string RenderCsv(SupportReportInput input)
    {
        var sb = new StringBuilder();
        sb.AppendLine("recordType,incidentAlias,scope,connection,finding,confidence,firstBad,confirmed,provisionalRecovery,verifiedRecovery,status,durationNote,observation,duringFailure,afterReturn,notes,start,end,reason,time,action,consent,outcome");
        foreach (var inc in input.Incidents)
            sb.AppendLine(string.Join(",", new[]
            {
                "incident", inc.IncidentAlias, inc.Scope, inc.ConnectionAlias, inc.Finding, inc.Confidence, inc.FirstBadLocal, inc.ConfirmedLocal,
                inc.ProvisionalRecoveryLocal ?? "unknown", inc.VerifiedRecoveryLocal ?? "unknown", inc.Status, inc.DurationNote,
                "", "", "", string.Join(" | ", inc.Evidence), "", "", "", "", "", "", "",
            }.Select(Csv)));
        foreach (var m in input.Metrics)
            sb.AppendLine(string.Join(",", new[]
            {
                "metric", "", "", "", "", "", "", "", "", "", "", "", m.Observation, m.DuringFailure, m.AfterReturn, m.Notes,
                "", "", "", "", "", "", "",
            }.Select(Csv)));
        foreach (var g in input.Gaps)
            sb.AppendLine(string.Join(",", new[]
            {
                "gap", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", g.StartLocal, g.EndLocal, g.Reason, "", "", "", "",
            }.Select(Csv)));
        foreach (var a in input.Actions)
            sb.AppendLine(string.Join(",", new[]
            {
                "action", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", a.TimeLocal, a.Action, a.Consent, a.Outcome,
            }.Select(Csv)));
        if (input.Availability is { } av)
        {
            foreach (var (k, v) in new[]
                     {
                         ("monitoredCoverage", av.MonitoredCoverage), ("observedGoodRatio", av.ObservedGoodRatio),
                         ("verifiedFailureSamples", av.VerifiedFailureSamples), ("boundedBadSpans", av.BoundedBadSpans),
                         ("uncertainTime", av.UncertainTime), ("gaps", av.Gaps), ("denominatorNote", av.DenominatorNote),
                     })
            {
                sb.AppendLine(string.Join(",", new[]
                {
                    "availability", "", "", "", "", "", "", "", "", "", "", "", k, v, "", "", "", "", "", "", "", "", "",
                }.Select(Csv)));
            }
        }
        return sb.ToString();
    }

    /// <summary>
    /// Neutralizes spreadsheet formula injection, markup brackets and quotes so CSV output never
    /// carries executable formulas or active tags in any consumer.
    /// </summary>
    public static string Csv(string? value)
    {
        var text = (value ?? string.Empty).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal);
        if (text.Length > 0 && text[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            text = "'" + text;
        if (text.Contains(',') || text.Contains('"') || text.Contains('\n') || text.Contains('\r'))
            return "\"" + text.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        return text;
    }

    // ---------------------------------------------------------------- JSON
    private static string RenderJson(SupportReportInput input)
    {
        var payload = new
        {
            schemaVersion = SchemaVersion,
            templateVersion = TemplateVersion,
            generatedAtUtc = input.GeneratedAtUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            window = new { fromUtc = input.FromUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture), toUtc = input.ToUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture), localOffsetMinutes = (int)input.LocalOffset.TotalMinutes, timePrecision = input.TimePrecision },
            title = input.Title,
            preparedFor = input.PreparedFor,
            connectionAliases = new { primary = input.PrimaryAlias, backup = input.BackupAlias },
            selectedScope = input.SelectedScope,
            assessment = input.Assessment,
            request = input.RequestText,
            availability = input.Availability,
            incidents = input.Incidents,
            metrics = input.Metrics,
            gaps = input.Gaps,
            actions = input.Actions,
            charts = input.Charts,
            ownerNotes = input.IncludeOwnerNotes ? input.OwnerNotes : Array.Empty<string>(),
            redaction = new { allowlistFieldsOnly = true, rawLogsIncluded = false, notesIncluded = input.IncludeOwnerNotes },
        };
        var options = new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Default,
        };
        return JsonSerializer.Serialize(payload, options);
    }
}

/// <summary>Last line of defence: blocks export when rendered output contains private terms or active content.</summary>
public static partial class RedactionGuard
{
    [GeneratedRegex(@"<\s*(script|iframe|object|embed|form|link|img|meta\s+http-equiv)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ActiveTagRegex();

    [GeneratedRegex(@"<\s*[a-z][^>]*\bon[a-z]+\s*=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EventHandlerRegex();

    [GeneratedRegex(@"javascript\s*:|vbscript\s*:|data\s*:\s*text/html", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptUriRegex();

    [GeneratedRegex(@"(?:https?|ftp)://", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ExternalUrlRegex();

    [GeneratedRegex(@"<\s*[a-z][^>]*\b(src|href|action)\s*=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ResourceAttributeRegex();

    [GeneratedRegex(@"(^|[,\r\n])""?[=+@]", RegexOptions.CultureInvariant)]
    private static partial Regex FormulaCellRegex();

    public static void ValidateOrThrow(string content, ReportFormat format, IEnumerable<string>? forbiddenTerms)
    {
        if (string.IsNullOrWhiteSpace(content)) throw new ExportBlockedException("Export blocked: rendered report is empty.");
        if (forbiddenTerms is not null)
        {
            foreach (var term in forbiddenTerms)
            {
                if (string.IsNullOrEmpty(term)) continue;
                if (content.Contains(term, StringComparison.OrdinalIgnoreCase))
                    throw new ExportBlockedException("Export blocked: rendered output contains an excluded private term.");
            }
        }

        if (format == ReportFormat.Html &&
            (ActiveTagRegex().IsMatch(content) || EventHandlerRegex().IsMatch(content) || ResourceAttributeRegex().IsMatch(content)))
            throw new ExportBlockedException($"Export blocked: rendered {format} output contains active content.");

        if (ScriptUriRegex().IsMatch(content) || ExternalUrlRegex().IsMatch(content))
            throw new ExportBlockedException($"Export blocked: rendered {format} output contains an external reference or script URI.");

        if (format == ReportFormat.Csv && FormulaCellRegex().IsMatch(content))
            throw new ExportBlockedException("Export blocked: CSV cell would be interpreted as a spreadsheet formula.");
    }
}

