using System.Reflection;
using System.Text.RegularExpressions;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

// The skill is copied into other repositories, so it must stay in step with the code and stay self-contained.
public sealed class SkillTests
{
    private static readonly string[] Lines = File.ReadAllLines(FindSkill());

    private static readonly string Text = string.Join('\n', Lines);

    private static string FindSkill()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "skills", "pqc-ready", "SKILL.md")))
        {
            dir = dir.Parent;
        }

        return dir is null
            ? throw new InvalidOperationException("skills/pqc-ready/SKILL.md not found above the test assembly.")
            : Path.Combine(dir.FullName, "skills", "pqc-ready", "SKILL.md");
    }

    [Fact]
    public void Frontmatter_names_the_skill_and_describes_it_within_the_limit()
    {
        Assert.Equal("---", Lines[0]);
        var close = Array.IndexOf(Lines, "---", 1);
        Assert.True(close > 0, "closing --- missing");
        var front = Lines[1..close];
        Assert.Contains("name: pqc-ready", front);
        var description = Assert.Single(front, l => l.StartsWith("description:", StringComparison.Ordinal));
        Assert.True(description["description:".Length..].Trim().Length is > 0 and <= 1024);
    }

    public static TheoryData<string> RuleIdValues()
    {
        var data = new TheoryData<string>();
        foreach (var f in typeof(RuleIds).GetFields(BindingFlags.Public | BindingFlags.Static).Where(f => f.IsLiteral))
        {
            data.Add((string)f.GetRawConstantValue()!);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(RuleIdValues))]
    public void Every_rule_id_appears(string ruleId) => Assert.Contains(ruleId, Text);

    [Fact]
    public void Every_classification_id_appears()
    {
        foreach (var c in ClassificationNames.InReportOrder.Where(c => c != Classification.Unknown))
        {
            Assert.Contains(ClassificationNames.Id(c), Text);
        }
    }

    [Theory]
    [InlineData("pqc-ready scan")]
    [InlineData("pqc-ready catalog")]
    [InlineData("--format json")]
    [InlineData("pqc:finding.<n>.classification")]
    [InlineData("pqc:finding.<n>.citation")]
    public void Key_commands_and_properties_appear(string needle) => Assert.Contains(needle, Text);

    [Fact]
    public void Stays_under_200_lines() => Assert.True(Lines.Length < 200, $"{Lines.Length} lines");

    [Fact]
    public void Every_link_target_is_absolute()
    {
        foreach (Match m in Regex.Matches(Text, @"\]\(([^)]*)\)"))
        {
            Assert.StartsWith("https://", m.Groups[1].Value, StringComparison.Ordinal);
        }
    }
}
