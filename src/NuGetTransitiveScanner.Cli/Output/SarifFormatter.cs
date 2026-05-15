using Microsoft.CodeAnalysis.Sarif;
using Microsoft.CodeAnalysis.Sarif.Writers;
using NuGetTransitiveScanner.Core.Model;
using Newtonsoft.Json;

namespace NuGetTransitiveScanner.Cli.Output;

internal static class SarifFormatter
{
    public static void Write(IReadOnlyList<ScanResult> results, string outputPath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);

        var run = new Run
        {
            Tool = new Tool
            {
                Driver = new ToolComponent
                {
                    Name = "NuGetTransitiveScanner",
                    InformationUri = new Uri("https://github.com/nuget-transitive-scanner/nuget-transitive-scanner"),
                    Rules = BuildRules(results)
                }
            },
            Results = BuildResults(results)
        };

        var log = new SarifLog { Runs = [run] };

        using var writer = new JsonTextWriter(new StreamWriter(outputPath));
        var serializer = new JsonSerializer { Formatting = Formatting.Indented };
        serializer.Serialize(writer, log);
    }

    private static List<ReportingDescriptor> BuildRules(IReadOnlyList<ScanResult> results) =>
        results
            .Select(r => r.CveId)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(cveId =>
            {
                var example = results.First(r => r.CveId == cveId);
                return new ReportingDescriptor
                {
                    Id = cveId,
                    Name = cveId,
                    ShortDescription = new MultiformatMessageString { Text = example.Description },
                    DefaultConfiguration = new ReportingConfiguration
                    {
                        Level = SeverityToLevel(example.Severity)
                    }
                };
            })
            .ToList();

    private static List<Result> BuildResults(IReadOnlyList<ScanResult> results) =>
        results.Select(r =>
        {
            var chain = r.Chains.FirstOrDefault() is { } c ? string.Join(" → ", c) : r.PackageId;
            return new Result
            {
                RuleId = r.CveId,
                Level = SeverityToLevel(r.Severity),
                Message = new Message
                {
                    Text = $"{r.PackageId}@{r.Version} is affected by {r.CveId}. Chain: {chain}."
                           + (r.FixedInVersion is not null ? $" Fixed in {r.FixedInVersion}." : "")
                },
                Locations =
                [
                    new Location
                    {
                        PhysicalLocation = new PhysicalLocation
                        {
                            ArtifactLocation = new ArtifactLocation
                            {
                                Uri = new Uri(r.ProjectPath, UriKind.RelativeOrAbsolute)
                            }
                        }
                    }
                ]
            };
        }).ToList();

    private static FailureLevel SeverityToLevel(Severity s) => s switch
    {
        Severity.Critical => FailureLevel.Error,
        Severity.High     => FailureLevel.Error,
        Severity.Medium   => FailureLevel.Warning,
        _                 => FailureLevel.Note
    };
}
