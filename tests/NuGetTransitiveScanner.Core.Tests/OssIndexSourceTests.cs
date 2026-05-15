using System.Net;
using System.Text.Json;
using NuGet.Versioning;
using NuGetTransitiveScanner.Core.Cve;
using NuGetTransitiveScanner.Core.Model;
using Shouldly;

namespace NuGetTransitiveScanner.Core.Tests;

public class OssIndexSourceTests
{
    private static HttpClient MakeClient(string responseJson, HttpStatusCode status = HttpStatusCode.OK)
    {
        var handler = new StubHttpHandler(status, responseJson);
        return new HttpClient(handler) { BaseAddress = new Uri("https://ossindex.sonatype.org") };
    }

    [Fact]
    public async Task Returns_advisory_for_vulnerable_package()
    {
        var responseJson = """
        [
          {
            "coordinates": "pkg:nuget/Newtonsoft.Json@12.0.2",
            "vulnerabilities": [
              {
                "id": "CVE-2024-21907",
                "title": "Improper Handling of Exceptional Conditions in Newtonsoft.Json",
                "description": "Newtonsoft.Json before 13.0.1 allows attackers to cause DoS via crafted JSON.",
                "cvssScore": 7.5,
                "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "cve": "CVE-2024-21907",
                "reference": "https://github.com/advisories/GHSA-5crp-9r3c-p9vr"
              }
            ]
          }
        ]
        """;

        var packages = new[] { new PackageVersionKey("Newtonsoft.Json", new NuGetVersion("12.0.2")) };
        var sut = new OssIndexSource(MakeClient(responseJson));

        var results = await sut.QueryAsync(packages);

        results.Count.ShouldBe(1);
        results[0].CveId.ShouldBe("CVE-2024-21907");
        results[0].PackageId.ShouldBe("Newtonsoft.Json");
        results[0].Severity.ShouldBe(Severity.High);
        results[0].Source.ShouldBe(CveSource.OssIndex);
    }

    [Fact]
    public async Task Returns_empty_for_package_with_no_vulnerabilities()
    {
        var responseJson = """
        [
          {
            "coordinates": "pkg:nuget/Newtonsoft.Json@13.0.3",
            "vulnerabilities": []
          }
        ]
        """;

        var packages = new[] { new PackageVersionKey("Newtonsoft.Json", new NuGetVersion("13.0.3")) };
        var sut = new OssIndexSource(MakeClient(responseJson));

        var results = await sut.QueryAsync(packages);

        results.ShouldBeEmpty();
    }

    [Fact]
    public async Task Batches_requests_at_64_packages()
    {
        var handler = new CountingHttpHandler(HttpStatusCode.OK, "[]");
        var client = new HttpClient(handler) { BaseAddress = new Uri("https://ossindex.sonatype.org") };
        var packages = Enumerable.Range(1, 130)
            .Select(i => new PackageVersionKey($"Package{i}", new NuGetVersion("1.0.0")))
            .ToList();

        var sut = new OssIndexSource(client);
        await sut.QueryAsync(packages);

        handler.RequestCount.ShouldBe(3); // 64 + 64 + 2
    }

    [Fact]
    public async Task Tolerates_rate_limit_response_gracefully()
    {
        var client = MakeClient("", HttpStatusCode.TooManyRequests);
        var packages = new[] { new PackageVersionKey("Any.Package", new NuGetVersion("1.0.0")) };
        var sut = new OssIndexSource(client, maxRetries: 0);

        var results = await sut.QueryAsync(packages);

        results.ShouldBeEmpty();
    }
}

// --- test doubles ---

file sealed class StubHttpHandler(HttpStatusCode status, string body) : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        Task.FromResult(new HttpResponseMessage(status)
        {
            Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
        });
}

file sealed class CountingHttpHandler(HttpStatusCode status, string body) : HttpMessageHandler
{
    public int RequestCount { get; private set; }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        RequestCount++;
        return Task.FromResult(new HttpResponseMessage(status)
        {
            Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
        });
    }
}
