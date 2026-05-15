using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using NuGet.Versioning;
using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Core.Cve;

public sealed class GitHubAdvisorySource(HttpClient httpClient) : ICveSource
{
    private const string AdvisoriesPath = "/advisories?type=reviewed&ecosystem=nuget&per_page=100";
    private static readonly JsonSerializerOptions JsonOpts = new() { PropertyNameCaseInsensitive = true };
    private static readonly Regex NextLinkPattern = new(@"<([^>]+)>;\s*rel=""next""", RegexOptions.Compiled);

    public async Task<IReadOnlyList<Advisory>> QueryAsync(
        IReadOnlyCollection<PackageVersionKey> packages,
        CancellationToken ct = default)
    {
        var allAdvisories = await FetchAllAdvisoriesAsync(ct);
        return MatchAdvisories(allAdvisories, packages);
    }

    private async Task<List<GhAdvisory>> FetchAllAdvisoriesAsync(CancellationToken ct)
    {
        var all = new List<GhAdvisory>();
        string? nextUrl = AdvisoriesPath;

        while (nextUrl is not null)
        {
            var response = await httpClient.GetAsync(nextUrl, ct);
            if (!response.IsSuccessStatusCode) return [];

            GhAdvisory[] page;
            try
            {
                page = await response.Content.ReadFromJsonAsync<GhAdvisory[]>(JsonOpts, ct) ?? [];
            }
            catch (JsonException)
            {
                break;
            }
            all.AddRange(page);

            nextUrl = ParseNextLink(response);
        }

        return all;
    }

    private static string? ParseNextLink(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Link", out var linkHeaders)) return null;
        foreach (var header in linkHeaders)
        {
            var match = NextLinkPattern.Match(header);
            if (match.Success) return match.Groups[1].Value;
        }
        return null;
    }

    private static List<Advisory> MatchAdvisories(
        IEnumerable<GhAdvisory> ghAdvisories,
        IReadOnlyCollection<PackageVersionKey> packages)
    {
        var packageIndex = packages.ToLookup(p => p.PackageId, StringComparer.OrdinalIgnoreCase);
        var results = new List<Advisory>();

        foreach (var gha in ghAdvisories)
        {
            if (gha.Vulnerabilities is null) continue;

            foreach (var vuln in gha.Vulnerabilities)
            {
                if (vuln.Package?.Name is null) continue;
                var affectedPackages = packageIndex[vuln.Package.Name];

                if (!GhVersionRangeParser.TryParse(vuln.VulnerableVersionRange, out var range) || range is null) continue;

                foreach (var pkg in affectedPackages)
                {
                    if (!range.Satisfies(pkg.Version)) continue;

                    var severity = ParseSeverity(gha.Severity);
                    var fixedIn = vuln.FirstPatchedVersion;
                    var cveId = gha.CveId ?? gha.GhsaId;
                    if (cveId is null) continue;

                    results.Add(new Advisory(
                        CveId: cveId,
                        PackageId: vuln.Package.Name,
                        VulnerableRange: range,
                        Severity: severity,
                        Description: gha.Summary ?? string.Empty,
                        FixedInVersion: fixedIn,
                        Source: CveSource.GitHubAdvisory));
                }
            }
        }

        return results;
    }

    private static Severity ParseSeverity(string? severity) => severity?.ToLowerInvariant() switch
    {
        "critical" => Severity.Critical,
        "high"     => Severity.High,
        "medium"   => Severity.Medium,
        _          => Severity.Low
    };

    // --- API DTOs ---

    private sealed class GhAdvisory
    {
        [JsonPropertyName("ghsa_id")]   public string? GhsaId { get; set; }
        [JsonPropertyName("cve_id")]    public string? CveId { get; set; }
        [JsonPropertyName("summary")]   public string? Summary { get; set; }
        [JsonPropertyName("severity")]  public string? Severity { get; set; }
        [JsonPropertyName("vulnerabilities")] public GhVulnerability[]? Vulnerabilities { get; set; }
    }

    private sealed class GhVulnerability
    {
        [JsonPropertyName("package")]                  public GhPackage? Package { get; set; }
        [JsonPropertyName("vulnerable_version_range")] public string? VulnerableVersionRange { get; set; }
        [JsonPropertyName("first_patched_version")]    public string? FirstPatchedVersion { get; set; }
    }

    private sealed class GhPackage
    {
        [JsonPropertyName("name")] public string? Name { get; set; }
    }
}
