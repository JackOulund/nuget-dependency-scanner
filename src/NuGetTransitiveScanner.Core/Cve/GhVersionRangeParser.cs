using NuGet.Versioning;
using System.Text.RegularExpressions;

namespace NuGetTransitiveScanner.Core.Cve;

/// <summary>
/// Converts GitHub Advisory version range syntax to NuGet VersionRange.
/// GitHub uses expressions like "< 13.0.1" or ">= 1.0.0, < 2.0.0";
/// NuGet uses bracket notation like "(, 13.0.1)" or "[1.0.0, 2.0.0)".
/// </summary>
internal static class GhVersionRangeParser
{
    private static readonly Regex PartPattern = new(
        @"(?<op>[<>]=?|=)\s*(?<ver>\S+)",
        RegexOptions.Compiled);

    public static bool TryParse(string? input, out VersionRange? range)
    {
        range = null;
        if (string.IsNullOrWhiteSpace(input)) return false;

        var parts = input.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

        string? minVer = null, maxVer = null;
        bool minInclusive = true, maxInclusive = false;

        foreach (var part in parts)
        {
            var m = PartPattern.Match(part);
            if (!m.Success) return false;

            var op = m.Groups["op"].Value;
            var ver = m.Groups["ver"].Value;

            switch (op)
            {
                case "<":  maxVer = ver; maxInclusive = false; break;
                case "<=": maxVer = ver; maxInclusive = true;  break;
                case ">":  minVer = ver; minInclusive = false; break;
                case ">=": minVer = ver; minInclusive = true;  break;
                case "=":
                    if (!NuGetVersion.TryParse(ver, out var exact)) return false;
                    range = new VersionRange(exact, includeMinVersion: true, maxVersion: exact, includeMaxVersion: true);
                    return true;
                default:
                    return false;
            }
        }

        NuGetVersion? min = null, max = null;
        if (minVer is not null && !NuGetVersion.TryParse(minVer, out min)) return false;
        if (maxVer is not null && !NuGetVersion.TryParse(maxVer, out max)) return false;

        range = new VersionRange(min, minInclusive, max, maxInclusive);
        return true;
    }
}
