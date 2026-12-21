using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace NetSentinel.Core;

public sealed record ValidationIssue(string Code, string Message, bool IsError);

public sealed record TargetValidationResult(bool IsValid, IReadOnlyList<ValidationIssue> Issues)
{
    public IEnumerable<string> Errors => Issues.Where(i => i.IsError).Select(i => $"{i.Code}: {i.Message}");
}

/// <summary>
/// Validates approved probe targets and policies before they are saved or used. Default-deny:
/// public HTTPS only, no userinfo/query/fragment/non-443 port, no local, metadata, private or
/// documentation addresses, no IP-literal web URLs (rebinding protection at configuration time).
/// </summary>
public static partial class TargetValidator
{
    [GeneratedRegex("^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$", RegexOptions.CultureInvariant)]
    private static partial Regex TokenRegex();

    [GeneratedRegex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$", RegexOptions.CultureInvariant)]
    private static partial Regex HostRegex();

    private static readonly string[] BlockedSuffixes = [".local", ".localhost", ".internal", ".home.arpa", ".localdomain", ".lan", ".test", ".invalid", ".example"];

    public static TargetValidationResult ValidateTarget(ApprovedTarget target)
    {
        var issues = new List<ValidationIssue>();
        if (string.IsNullOrWhiteSpace(target.Id) || !TokenRegex().IsMatch(target.Id))
            issues.Add(new("TargetIdInvalid", "Target id must be a short lowercase alias (letters, digits, hyphen).", true));
        if (string.IsNullOrWhiteSpace(target.Group) || !TokenRegex().IsMatch(target.Group))
            issues.Add(new("TargetGroupInvalid", "Dependency group must be a short lowercase alias.", true));
        if (target.ApprovedIntervalSeconds < 5 || target.ApprovedIntervalSeconds > 86_400)
            issues.Add(new("TargetCadenceInvalid", "Approved cadence must be between 5 and 86400 seconds.", true));
        if (target.Families == IpFamily.None)
            issues.Add(new("TargetFamiliesMissing", "At least one address family must be selected.", true));
        if (target.ExpectedStatus is < 200 or > 299)
            issues.Add(new("TargetStatusInvalid", "Expected HTTP status must be a 2xx code.", true));

        switch (target.Role)
        {
            case TargetRole.WebMarker:
                ValidateWebUrl(target, issues);
                if (string.IsNullOrEmpty(target.ExpectedMarker) || target.ExpectedMarker.Length > 128 || target.ExpectedMarker.Any(char.IsControl))
                    issues.Add(new("TargetMarkerInvalid", "A stable printable marker (1-128 chars) is required; responses are capped at 1 KiB and discarded.", true));
                if (!string.IsNullOrWhiteSpace(target.Url) && target.Url.Length > 512)
                    issues.Add(new("TargetUrlTooLong", "URL exceeds 512 characters.", true));
                break;

            case TargetRole.DnsControlled:
                if (!IsPublicHostname(target.Host))
                    issues.Add(new("TargetHostInvalid", "Controlled DNS name must be a public-looking hostname (no IP literal, local or metadata name).", true));
                break;

            case TargetRole.TransportKnownAddress:
                if (!IsPublicHostname(target.Host))
                    issues.Add(new("TargetHostInvalid", "Known-address transport requires a valid public SNI hostname for certificate validation.", true));
                if (!IsPublicAddress(target.KnownAddress))
                    issues.Add(new("TargetAddressInvalid", "Known address must be a global unicast IP literal; local, private, metadata, multicast and documentation ranges are rejected.", true));
                break;

            default:
                issues.Add(new("TargetRoleInvalid", "Unknown target role.", true));
                break;
        }

        return new TargetValidationResult(issues.All(i => !i.IsError), issues);
    }

    public static IReadOnlyList<ValidationIssue> ValidatePolicy(PolicyDocument policy)
    {
        var issues = new List<ValidationIssue>();
        if (policy.SchemaVersion != 1)
            issues.Add(new("SchemaVersionUnsupported", $"Unsupported schema version {policy.SchemaVersion}.", true));
        if (policy.Revision < 1)
            issues.Add(new("RevisionInvalid", "Policy revision must be positive.", true));
        if (policy.ReturnNoticeSeconds < 5 || policy.ReturnNoticeSeconds > 300)
            issues.Add(new("ReturnNoticeRange", "Return notice must be between 5 and 300 seconds.", true));
        if (policy.NonUrgentGraceSeconds < 0 || policy.NonUrgentGraceSeconds > 3600)
            issues.Add(new("GraceRange", "Grace period must be between 0 and 3600 seconds.", true));
        if (policy.BackupDwellSeconds < 60)
            issues.Add(new("DwellTooShort", "Backup dwell must be at least 60 seconds.", true));

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var target in policy.Targets)
        {
            if (!seen.Add(target.Id))
                issues.Add(new("TargetIdDuplicate", $"Duplicate target id '{target.Id}'.", true));
            var result = ValidateTarget(target);
            issues.AddRange(result.Issues);
        }

        var coverage = PolicyProjection.BuildCoverage(policy);
        if (policy.ProbesAuthorized && coverage.VotingGroups.Count < 2)
            issues.Add(new("LimitedCoverage", "Fewer than two independent non-custom web groups: the app runs with limited coverage and disables broad-failure voting and switching.", false));
        foreach (var group in coverage.VotingGroups)
        {
            if (!coverage.VotingTransportGroups.Contains(group))
                issues.Add(new("TransportMissingForGroup", $"Group '{group}' has no enabled independent known-address transport target; F confirmation cannot use it.", false));
        }
        foreach (var dns in policy.Targets.Where(t => t.Enabled && t.Role == TargetRole.DnsControlled))
        {
            if (string.IsNullOrEmpty(dns.Host))
                issues.Add(new("DnsHostMissing", $"Controlled DNS target '{dns.Id}' has no hostname.", true));
        }
        foreach (var backup in policy.EnrolledBackups)
        {
            if (string.IsNullOrWhiteSpace(backup.PathToken) || string.IsNullOrWhiteSpace(backup.Alias))
                issues.Add(new("BackupEnrollmentInvalid", "Backup enrollment requires an opaque path token and local alias.", true));
            if (backup.AdvisoryAllowanceMiB <= 0 || backup.MaxMinutes <= 0)
                issues.Add(new("BackupAllowanceInvalid", "Backup advisory allowance and maximum time must be positive.", true));
        }
        if (policy.EnrolledBackups.Any(b => b.Qualified && b.PreauthorizedAutomatic) && policy.Mode != SentinelMode.Resilient)
            issues.Add(new("BackupPreauthInactiveMode", "Backup preauthorization has no effect outside Resilient mode.", false));

        return issues;
    }

    private static void ValidateWebUrl(ApprovedTarget target, List<ValidationIssue> issues)
    {
        if (string.IsNullOrWhiteSpace(target.Url) || !Uri.TryCreate(target.Url, UriKind.Absolute, out var uri))
        {
            issues.Add(new("TargetUrlInvalid", "Web target requires an absolute https URL.", true));
            return;
        }
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            issues.Add(new("TargetSchemeInvalid", "Only https URLs are permitted.", true));
        if (!string.IsNullOrEmpty(uri.UserInfo))
            issues.Add(new("TargetUserInfoForbidden", "URLs must not contain userinfo or embedded credentials.", true));
        if (!string.IsNullOrEmpty(uri.Query))
            issues.Add(new("TargetQueryForbidden", "URLs must not contain a query string.", true));
        if (!string.IsNullOrEmpty(uri.Fragment))
            issues.Add(new("TargetFragmentForbidden", "URLs must not contain a fragment.", true));
        if (!uri.IsDefaultPort || uri.Port != 443)
            issues.Add(new("TargetPortForbidden", "Only the default HTTPS port 443 is permitted.", true));
        if (uri.HostNameType != UriHostNameType.Dns || !IsPublicHostname(uri.Host))
            issues.Add(new("TargetHostInvalid", "Web host must be a public DNS hostname; IP literals, local and metadata names are rejected.", true));
        if (string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/")
            issues.Add(new("TargetPathRecommended", "A stable marker path is recommended (for example /marker).", false));
    }

    public static bool IsPublicHostname(string? host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253) return false;
        var lowered = host.TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(lowered, out _)) return false;
        if (!HostRegex().IsMatch(lowered)) return false;
        if (lowered == "localhost" || lowered.EndsWith(".localhost", StringComparison.Ordinal)) return false;
        if (BlockedSuffixes.Any(s => lowered.EndsWith(s, StringComparison.Ordinal))) return false;
        if (lowered is "metadata.google.internal" or "metadata" or "instance-data") return false;
        if (lowered.Split('.').Any(label => label.Length is < 1 or > 63 || label.StartsWith('-') || label.EndsWith('-'))) return false;
        return true;
    }

    public static bool IsPublicAddress(string? addressText)
    {
        if (string.IsNullOrWhiteSpace(addressText)) return false;
        if (!IPAddress.TryParse(addressText, out var address)) return false;
        return IsPublicAddress(address);
    }

    public static bool IsPublicAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv4MappedToIPv6) return IsPublicAddress(address.MapToIPv4());
            if (address.IsIPv6Multicast || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.Equals(IPAddress.IPv6Loopback) || address.Equals(IPAddress.IPv6Any))
                return false;
            var bytes = address.GetAddressBytes();
            if ((bytes[0] & 0xFE) == 0xFC) return false; // unique local fc00::/7
            if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x0D && bytes[3] == 0xB8) return false; // documentation 2001:db8::/32
            if (bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x00) return false; // Teredo / special
            return (bytes[0] & 0xE0) == 0x20; // global unicast 2000::/3
        }

        var b = address.GetAddressBytes();
        if (b.Length != 4) return false;
        if (b[0] == 0) return false; // "this" network / unspecified
        if (b[0] == 10) return false;
        if (b[0] == 127) return false;
        if (b[0] == 169 && b[1] == 254) return false; // link-local / cloud metadata
        if (b[0] == 172 && b[1] is >= 16 and <= 31) return false;
        if (b[0] == 192 && b[1] == 168) return false;
        if (b[0] == 100 && b[1] is >= 64 and <= 127) return false; // CGNAT
        if (b[0] >= 224) return false; // multicast, reserved, broadcast
        if (b[0] == 192 && b[1] == 0 && b[2] == 0) return false;
        if (b[0] == 192 && b[1] == 0 && b[2] == 2) return false; // TEST-NET-1
        if (b[0] == 198 && b[1] is 18 or 19) return false; // benchmarking
        if (b[0] == 198 && b[1] == 51 && b[2] == 100) return false; // TEST-NET-2
        if (b[0] == 203 && b[1] == 0 && b[2] == 113) return false; // TEST-NET-3
        if (b[0] == 192 && b[1] == 0 && b[2] == 0) return false;
        return true;
    }

    public static string FormatBytes(long bytes)
    {
        return string.Create(CultureInfo.InvariantCulture, $"{bytes}");
    }
}
