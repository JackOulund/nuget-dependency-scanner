using NuGetTransitiveScanner.Core.Model;
using Spectre.Console;

namespace NuGetTransitiveScanner.Cli.Output;

internal static class ConsoleWriter
{
    private static readonly Dictionary<Severity, Color> SeverityColors = new()
    {
        [Severity.Critical] = Color.Red,
        [Severity.High]     = Color.OrangeRed1,
        [Severity.Medium]   = Color.Yellow,
        [Severity.Low]      = Color.Blue
    };

    public static void Write(IReadOnlyList<ScanResult> results)
    {
        if (results.Count == 0)
        {
            AnsiConsole.MarkupLine("[green]No vulnerabilities found.[/]");
            return;
        }

        var table = new Table()
            .Border(TableBorder.Rounded)
            .AddColumn("[bold]Package[/]")
            .AddColumn("[bold]Version[/]")
            .AddColumn("[bold]CVE[/]")
            .AddColumn("[bold]Severity[/]")
            .AddColumn("[bold]Fixed In[/]")
            .AddColumn("[bold]Chain[/]");

        foreach (var result in results.OrderByDescending(r => r.Severity))
        {
            var color = SeverityColors.GetValueOrDefault(result.Severity, Color.Default);
            var severityLabel = Markup.Escape(result.Severity.ToString().ToUpperInvariant());
            var chain = result.Chains.FirstOrDefault() is { } c
                ? Markup.Escape(string.Join(" → ", c))
                : "-";

            table.AddRow(
                Markup.Escape(result.PackageId),
                Markup.Escape(result.Version.ToNormalizedString()),
                Markup.Escape(result.CveId),
                $"[{color}]{severityLabel}[/]",
                Markup.Escape(result.FixedInVersion ?? "-"),
                chain);
        }

        AnsiConsole.Write(table);
        AnsiConsole.MarkupLine($"\n[bold]{results.Count} vulnerabilit{(results.Count == 1 ? "y" : "ies")} found.[/]");
    }
}
