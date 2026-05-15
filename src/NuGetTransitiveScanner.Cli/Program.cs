using System.CommandLine;
using System.CommandLine.Invocation;
using Microsoft.Extensions.DependencyInjection;
using NuGetTransitiveScanner.Cli.Commands;
using NuGetTransitiveScanner.Core.Cve;
using NuGetTransitiveScanner.Core.Discovery;
using NuGetTransitiveScanner.Core.Graph;
using NuGetTransitiveScanner.Core.Model;

var pathOption = new Option<string>(
    "--path", getDefaultValue: () => ".", description: "Root path to scan for .csproj files.");

var failOnOption = new Option<string>(
    "--fail-on", getDefaultValue: () => "Critical,High",
    description: "Comma-separated severity levels that cause exit code 1.");

var formatOption = new Option<string>(
    "--format", getDefaultValue: () => "console",
    description: "Output formats: console, json, sarif (comma-separated).");

var outputOption        = new Option<string?>("--output",         "Output directory for json/sarif files.");
var excludeOption       = new Option<string?>("--exclude",        "Comma-separated glob patterns for projects to skip.");
var ossIndexTokenOption = new Option<string?>("--ossindex-token", "Optional user:token for OSS Index.");
var noGitHubOption      = new Option<bool>  ("--no-github",      "Disable GitHub Advisory source.");
var noOssIndexOption    = new Option<bool>  ("--no-ossindex",    "Disable OSS Index source.");

var scanCommand = new Command("scan", "Scan NuGet dependencies for known CVEs.")
{
    pathOption, failOnOption, formatOption, outputOption,
    excludeOption, ossIndexTokenOption, noGitHubOption, noOssIndexOption
};

scanCommand.SetHandler(async (InvocationContext ctx) =>
{
    var path         = ctx.ParseResult.GetValueForOption(pathOption)!;
    var failOnRaw    = ctx.ParseResult.GetValueForOption(failOnOption)!;
    var formatRaw    = ctx.ParseResult.GetValueForOption(formatOption)!;
    var outputDir    = ctx.ParseResult.GetValueForOption(outputOption);
    var excludeRaw   = ctx.ParseResult.GetValueForOption(excludeOption);
    var ossToken     = ctx.ParseResult.GetValueForOption(ossIndexTokenOption);
    var noGitHub     = ctx.ParseResult.GetValueForOption(noGitHubOption);
    var noOssIndex   = ctx.ParseResult.GetValueForOption(noOssIndexOption);
    var ct           = ctx.GetCancellationToken();

    var failOn = failOnRaw
        .Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
        .Select(s => Enum.Parse<Severity>(s, ignoreCase: true))
        .ToList();

    var formats = formatRaw
        .Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
        .Select(s => Enum.Parse<OutputFormat>(s, ignoreCase: true))
        .ToList();

    var excludeGlobs = excludeRaw?
        .Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    var services = new ServiceCollection();
    services.AddHttpClient<GitHubAdvisorySource>(c =>
    {
        c.BaseAddress = new Uri("https://api.github.com");
        c.DefaultRequestHeaders.Add("User-Agent", "NuGetTransitiveScanner/1.0");
        c.DefaultRequestHeaders.Add("X-GitHub-Api-Version", "2022-11-28");
    });
    services.AddHttpClient<OssIndexSource>(c =>
    {
        c.BaseAddress = new Uri("https://ossindex.sonatype.org");
        if (ossToken is not null)
        {
            var encoded = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(ossToken));
            c.DefaultRequestHeaders.Add("Authorization", $"Basic {encoded}");
        }
    });

    await using var sp = services.BuildServiceProvider();

    var cveSources = new List<ICveSource>();
    if (!noGitHub)   cveSources.Add(sp.GetRequiredService<GitHubAdvisorySource>());
    if (!noOssIndex) cveSources.Add(sp.GetRequiredService<OssIndexSource>());

    var command = new ScanCommand(
        new ProjectDiscoverer(),
        new DependencyGraphBuilder(),
        cveSources);

    ctx.ExitCode = await command.ExecuteAsync(path, failOn, formats, outputDir, excludeGlobs, ct);
});

var root = new RootCommand("NuGet Transitive Dependency Scanner") { scanCommand };
return await root.InvokeAsync(args);
