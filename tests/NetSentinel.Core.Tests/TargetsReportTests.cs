using System.Text.Json;
using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Core.Tests;

public class TargetsReportTests
{
    private static ApprovedTarget Web(string url, string marker = "marker-ok", IpFamily families = IpFamily.Dual) => new()
    {
        Id = "web-alpha-1",
        Group = "alpha",
        Role = TargetRole.WebMarker,
        Url = url,
        ExpectedMarker = marker,
        Families = families,
    };

    [Theory]
    [InlineData("https://alpha.example.com/marker")]
    [InlineData("https://status.example.org/probe/ok")]
    public void ValidPublicHttpsWebTargets_Pass(string url)
    {
        var result = TargetValidator.ValidateTarget(Web(url));
        Assert.True(result.IsValid, string.Join("; ", result.Errors));
    }

    [Theory]
    [InlineData("http://alpha.example.com/marker", "TargetSchemeInvalid")]
    [InlineData("https://user:pass@alpha.example.com/marker", "TargetUserInfoForbidden")]
    [InlineData("https://alpha.example.com/marker?token=abc", "TargetQueryForbidden")]
    [InlineData("https://alpha.example.com/marker#frag", "TargetFragmentForbidden")]
    [InlineData("https://alpha.example.com:8443/marker", "TargetPortForbidden")]
    [InlineData("https://127.0.0.1/marker", "TargetHostInvalid")]
    [InlineData("https://192.168.1.1/marker", "TargetHostInvalid")]
    [InlineData("https://localhost/marker", "TargetHostInvalid")]
    [InlineData("https://router.local/marker", "TargetHostInvalid")]
    [InlineData("https://metadata.google.internal/marker", "TargetHostInvalid")]
    [InlineData("https://service.internal/marker", "TargetHostInvalid")]
    [InlineData("https://[2606:4700:4700::1111]/marker", "TargetHostInvalid")]
    [InlineData("ftp://alpha.example.com/marker", "TargetSchemeInvalid")]
    public void UnsafeWebTargets_AreRejected(string url, string expectedCode)
    {
        var result = TargetValidator.ValidateTarget(Web(url));
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == expectedCode && i.IsError);
    }

    [Fact]
    public void TargetFields_MarkerCadenceStatusAliasFamilies()
    {
        Assert.False(TargetValidator.ValidateTarget(Web("https://alpha.example.com/marker", marker: "")).IsValid);
        Assert.False(TargetValidator.ValidateTarget(Web("https://alpha.example.com/marker") with { ApprovedIntervalSeconds = 2 }).IsValid);
        Assert.False(TargetValidator.ValidateTarget(Web("https://alpha.example.com/marker") with { ExpectedStatus = 302 }).IsValid);
        Assert.False(TargetValidator.ValidateTarget(Web("https://alpha.example.com/marker") with { Id = "Bad Id!" }).IsValid);
        Assert.False(TargetValidator.ValidateTarget(Web("https://alpha.example.com/marker") with { Group = "UP" }).IsValid);
        Assert.False(TargetValidator.ValidateTarget(Web("https://alpha.example.com/marker") with { Families = IpFamily.None }).IsValid);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("172.16.5.4")]
    [InlineData("192.168.1.10")]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("100.64.0.1")]
    [InlineData("192.0.2.10")]
    [InlineData("198.51.100.20")]
    [InlineData("203.0.113.10")]
    [InlineData("224.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("fc00::1")]
    [InlineData("2001:db8::10")]
    [InlineData("not-an-ip")]
    public void TransportKnownAddress_NonPublicOrInvalid_Rejected(string address)
    {
        var target = new ApprovedTarget
        {
            Id = "tr-alpha-v4",
            Group = "alpha",
            Role = TargetRole.TransportKnownAddress,
            Host = "alpha.example.com",
            KnownAddress = address,
            Families = IpFamily.Dual,
        };
        var result = TargetValidator.ValidateTarget(target);
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Code == "TargetAddressInvalid");
    }

    [Theory]
    [InlineData("93.184.216.34")]
    [InlineData("1.1.1.1")]
    [InlineData("2606:4700:4700::1111")]
    public void TransportKnownAddress_PublicAddress_Accepted(string address)
    {
        var target = new ApprovedTarget
        {
            Id = "tr-alpha-v4",
            Group = "alpha",
            Role = TargetRole.TransportKnownAddress,
            Host = "alpha.example.com",
            KnownAddress = address,
            Families = IpFamily.Dual,
        };
        var result = TargetValidator.ValidateTarget(target);
        Assert.True(result.IsValid, string.Join("; ", result.Errors));
    }

    [Fact]
    public void PolicyValidation_DuplicatesSchemaAndLimitedCoverage()
    {
        var policy = SyntheticPolicies.ResilientUnmetered();
        var duplicate = policy with { Targets = [.. policy.Targets, policy.Targets[0]] };
        Assert.Contains(TargetValidator.ValidatePolicy(duplicate), i => i.Code == "TargetIdDuplicate" && i.IsError);

        var badSchema = policy with { SchemaVersion = 2 };
        Assert.Contains(TargetValidator.ValidatePolicy(badSchema), i => i.Code == "SchemaVersionUnsupported" && i.IsError);

        var oneGroup = policy with
        {
            Targets =
            [
                new ApprovedTarget { Id = "web-alpha-1", Group = "alpha", Role = TargetRole.WebMarker, Url = "https://alpha.example.com/marker", ExpectedMarker = "ok" },
            ],
        };
        var issues = TargetValidator.ValidatePolicy(oneGroup);
        Assert.Contains(issues, i => i.Code == "LimitedCoverage" && !i.IsError);
        Assert.Contains(issues, i => i.Code == "TransportMissingForGroup" && !i.IsError);
    }

    // ---------------------------------------------------------------- report export
    private static SupportReportInput SafeInput(bool includeNotes = false) => new()
    {
        GeneratedAtUtc = new DateTimeOffset(2024, 1, 14, 18, 10, 0, TimeSpan.Zero),
        FromUtc = new DateTimeOffset(2024, 1, 14, 12, 30, 0, TimeSpan.Zero),
        ToUtc = new DateTimeOffset(2024, 1, 14, 18, 5, 0, TimeSpan.Zero),
        LocalOffset = TimeSpan.FromHours(-6),
        Title = "Synthetic network interruption - 14 January 2024",
        PreparedFor = "Technical support",
        PrimaryAlias = "Home Wi-Fi",
        BackupAlias = "Phone backup",
        Assessment = "Gateway responded; internet tests failed beyond it. Cause uncertain.",
        RequestText = "Please review the observations for this window.",
        Incidents =
        [
            new ReportIncidentRow("INC-1", "Path", "Home Wi-Fi", "BeyondReachableGateway", "Medium", "2024-01-14 07:22:10",
                "2024-01-14 07:23:20", "2024-01-14 11:42:30", "2024-01-14 11:43:30", "Closed resolved",
                "Duration excludes gaps and uncertain edges.", ["Two independent groups and transports failed in fresh rounds."]),
        ],
        Metrics = [new ReportMetricRow("Gateway loss and latency", "0%, 4 ms", "0%, 3 ms", "Synthetic sample measurement")],
        Gaps = [new ReportGapRow("2024-01-14 08:15:00", "2024-01-14 08:45:00", "Monitoring paused")],
        Actions = [new ReportActionRow("2024-01-14 11:43:00", "A5 Backup handoff", "Phone backup", "Automatic", "Verified by two fresh rounds")],
        Availability = new AvailabilitySummary("92%", "98.5%", "4", "3 spans", "6%", "8%", "Denominator: observed intervals only"),
        Charts = [new ReportChartSeries("Web success ratio", "%", "minutes", [new(0, 100), new(1, 100), new(2, null), new(3, 0), new(4, 50), new(5, 100)])],
        OwnerNotes = ["Owner note with private details"],
        IncludeOwnerNotes = includeNotes,
        LocationLabel = "123 Private Street",
        AccountLabel = "acct-999",
    };

    private static readonly string[] ForbiddenTerms =
        ["ExampleNetworkSSID", "192.0.2.50", "ExampleVPN", "123 Private Street", "acct-999", "Owner note with private details"];

    [Fact]
    public void Report_AllFormats_RenderSafeAndExcludePrivateTermsAndNotes()
    {
        var input = SafeInput();
        var html = ReportRenderer.Render(input, ReportFormat.Html, ForbiddenTerms);
        var csv = ReportRenderer.Render(input, ReportFormat.Csv, ForbiddenTerms);
        var json = ReportRenderer.Render(input, ReportFormat.Json, ForbiddenTerms);

        foreach (var content in new[] { html, csv, json })
        {
            Assert.DoesNotContain("<script", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("javascript:", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("http://", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("https://", content, StringComparison.OrdinalIgnoreCase);
            foreach (var term in ForbiddenTerms)
                Assert.DoesNotContain(term, content, StringComparison.OrdinalIgnoreCase);
        }

        // HTML: static, accessible, self-contained.
        Assert.Contains("<!DOCTYPE html>", html);
        Assert.Contains("scope=\"col\"", html);
        Assert.Contains("<caption>", html);
        Assert.Contains("<svg", html);
        Assert.Contains("role=\"img\"", html);
        Assert.Contains("aria-label=", html);
        Assert.Contains("<details>", html);
        Assert.Contains("<summary>", html);
        Assert.Contains("@media print", html);
        Assert.DoesNotContain("<script", html);
        Assert.DoesNotContain("src=", html);
        Assert.DoesNotContain("href=", html);

        // JSON: versioned schema and template, round-trippable.
        using (var doc = JsonDocument.Parse(json))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("schemaVersion").GetInt32());
            Assert.Equal(ReportRenderer.TemplateVersion, doc.RootElement.GetProperty("templateVersion").GetString());
            Assert.Equal("INC-1", doc.RootElement.GetProperty("incidents")[0].GetProperty("incidentAlias").GetString());
            Assert.Empty(doc.RootElement.GetProperty("ownerNotes").EnumerateArray());
            Assert.False(doc.RootElement.GetProperty("redaction").GetProperty("notesIncluded").GetBoolean());
        }

        // CSV: aggregate sections present.
        Assert.Contains("recordType,incidentAlias", csv);
        Assert.Contains("incident,INC-1", csv);
        Assert.Contains("metric,", csv);
        Assert.Contains("gap,", csv);
        Assert.Contains("action,", csv);
        Assert.Contains("availability,", csv);
    }

    [Fact]
    public void Report_MarkupAndFormulaText_IsEscapedOrNeutralizedInEveryFormat()
    {
        const string markup = "<script>alert(1)</script>";
        const string img = "<img src=x onerror=alert(1)>";
        const string formula1 = "=cmd|' /C calc'!A0";
        const string formula2 = "+SUM(A1)";
        const string formula3 = "@SUM(A1)";
        const string formula4 = "-2+3";
        const string quoteComma = "a,b\"c";

        var input = SafeInput() with
        {
            Incidents =
            [
                new ReportIncidentRow(markup, "Path", img, formula1, "Medium", formula2, formula3, formula4, null, quoteComma, "note", [markup, img]),
            ],
        };

        var html = ReportRenderer.Render(input, ReportFormat.Html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);
        Assert.Contains("=cmd|", html); // text escaped, formula is inert inside HTML table cell

        var csv = ReportRenderer.Render(input, ReportFormat.Csv);
        Assert.DoesNotContain("<script", csv, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", csv, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("'=cmd", csv);
        Assert.Contains("'+SUM(A1)", csv);
        Assert.Contains("'@SUM(A1)", csv);
        Assert.Contains("'-2+3", csv);
        Assert.Contains("\"a,b\"\"c\"", csv);

        var json = ReportRenderer.Render(input, ReportFormat.Json);
        Assert.DoesNotContain("<script", json, StringComparison.OrdinalIgnoreCase);
        using var doc = JsonDocument.Parse(json);
        var row = doc.RootElement.GetProperty("incidents")[0];
        Assert.Equal(markup, row.GetProperty("incidentAlias").GetString());
        Assert.Equal(img, row.GetProperty("connectionAlias").GetString());
        Assert.Equal(formula1, row.GetProperty("finding").GetString());
        Assert.Equal(quoteComma, row.GetProperty("status").GetString());
    }

    [Theory]
    [InlineData(ReportFormat.Html)]
    [InlineData(ReportFormat.Csv)]
    [InlineData(ReportFormat.Json)]
    public void Report_ForbiddenPrivateTermInOutput_BlocksExport(ReportFormat format)
    {
        var input = SafeInput() with { Incidents = [SafeInput().Incidents[0] with { Finding = "Leaked ExampleNetworkSSID in finding." }] };
        var ex = Assert.Throws<ExportBlockedException>(() => ReportRenderer.Render(input, format, ForbiddenTerms));
        Assert.Contains("blocked", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(ReportFormat.Html)]
    [InlineData(ReportFormat.Csv)]
    [InlineData(ReportFormat.Json)]
    public void Report_ExternalUrlInAnyFormat_BlocksExport(ReportFormat format)
    {
        var input = SafeInput() with { Incidents = [SafeInput().Incidents[0] with { Finding = "See https://evil.example/collect for details." }] };
        Assert.Throws<ExportBlockedException>(() => ReportRenderer.Render(input, format, ForbiddenTerms));
    }

    [Fact]
    public void Report_OwnerNotes_IncludedOnlyWhenExplicitlyOptedIn()
    {
        var excluded = ReportRenderer.Render(SafeInput(includeNotes: false), ReportFormat.Html);
        Assert.DoesNotContain("Owner note with private details", excluded, StringComparison.Ordinal);
        var included = ReportRenderer.Render(SafeInput(includeNotes: true), ReportFormat.Html, ["ExampleNetworkSSID"]);
        Assert.Contains("Owner note with private details", included);
        Assert.Contains("explicitly included", included, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Report_ChartGaps_AreNotConnectedByPolyline()
    {
        var input = SafeInput() with
        {
            Charts = [new ReportChartSeries("Availability", "%", "minutes", [new(0, 100), new(1, 100), new(2, null), new(3, 50), new(4, 100)])],
        };
        var html = ReportRenderer.Render(input, ReportFormat.Html);
        var polylines = System.Text.RegularExpressions.Regex.Matches(html, "<polyline[^>]*points=\"([^\"]+)\"").Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(2, polylines.Count);
        Assert.Equal(2, polylines[0].Split(' ').Length);
        Assert.Equal(2, polylines[1].Split(' ').Length);
        Assert.Contains("<rect", html); // unknown region shaded
    }
}

