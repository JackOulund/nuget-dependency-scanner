using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using NuGet.Versioning;
using NuGetTransitiveScanner.Core.Model;

namespace NuGetTransitiveScanner.Core.Cve;

public sealed class OssIndexSource(HttpClient httpClient, int maxRetries = 2) : ICveSource
{
    private const int BatchSize = 64;
    private const string ReportPath = "/api/v3/component-report";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public async Task<IReadOnlyList<Advisory>> QueryAsync(
        IReadOnlyCollection<PackageVersionKey> packages,
        CancellationToken ct = default)
    {
        var results = new List<Advisory>();

        foreach (var batch in packages.Chunk(BatchSize))
        {
            var advisories = await QueryBatchAsync(batch, ct);
            results.AddRange(advisories);
        }

        return results;
    }

    private async Task<IReadOnlyList<Advisory>> QueryBatchAsync(
        PackageVersionKey[] batch,
        CancellationToken ct)
    {
        var purls = batch.Select(p => $"pkg:nuget/{p.PackageId}@{p.Version.ToNormalizedString()}").ToList();
        var body = JsonSerializer.Serialize(new { coordinates = purls });

        for (var attempt = 0; attempt <= maxRetries; attempt++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, ReportPath);
            request.Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json");

            HttpResponseMessage response;
            try
            {
                response = await httpClient.SendAsync(request, ct);
            }
            catch (Exception)
            {
                if (attempt == maxRetries) return [];
                await DelayAsync(attempt, ct);
                continue;
            }

            if (response.StatusCode == HttpStatusCode.Unauthorized ||
                response.StatusCode == HttpStatusCode.Forbidden)
                return []; // auth required — caller should provide --ossindex-token

            if (response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                if (attempt == maxRetries) return [];
                await DelayAsync(attempt, ct);
                continue;
            }

            if (!response.IsSuccessStatusCode) return [];

            var components = await response.Content.ReadFromJsonAsync<OssComponent[]>(JsonOpts, ct) ?? [];
            return ParseAdvisories(components, batch);
        }

        return [];
    }

    private static List<Advisory> ParseAdvisories(OssComponent[] components, PackageVersionKey[] batch)
    {
        var packageIndex = batch.ToDictionary(
            p => $"pkg:nuget/{p.PackageId}@{p.Version.ToNormalizedString()}".ToLowerInvariant());

        var advisories = new List<Advisory>();

        foreach (var component in components)
        {
            if (component.Vulnerabilities is not { Length: > 0 }) continue;
            if (component.Coordinates is null) continue;

            if (!packageIndex.TryGetValue(component.Coordinates.ToLowerInvariant(), out var pkg)) continue;

            foreach (var vuln in component.Vulnerabilities)
            {
                if (vuln.Cve is null) continue;

                var severity = CvssScoreToSeverity(vuln.CvssScore);
                var range = VersionRange.Parse($"(, {pkg.Version.ToNormalizedString()}]");

                advisories.Add(new Advisory(
                    CveId: vuln.Cve,
                    PackageId: pkg.PackageId,
                    VulnerableRange: range,
                    Severity: severity,
                    Description: vuln.Description ?? vuln.Title ?? string.Empty,
                    FixedInVersion: null,
                    Source: CveSource.OssIndex));
            }
        }

        return advisories;
    }

    private static Severity CvssScoreToSeverity(double? score) => score switch
    {
        >= 9.0 => Severity.Critical,
        >= 7.0 => Severity.High,
        >= 4.0 => Severity.Medium,
        _ => Severity.Low
    };

    private static Task DelayAsync(int attempt, CancellationToken ct) =>
        Task.Delay(TimeSpan.FromSeconds(Math.Pow(2, attempt + 1)), ct);

    // --- API DTOs ---

    private sealed class OssComponent
    {
        public string? Coordinates { get; set; }
        public OssVulnerability[]? Vulnerabilities { get; set; }
    }

    private sealed class OssVulnerability
    {
        public string? Id { get; set; }
        public string? Cve { get; set; }
        public string? Title { get; set; }
        public string? Description { get; set; }
        public double? CvssScore { get; set; }
    }
}
