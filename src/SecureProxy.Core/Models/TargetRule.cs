using System.Text.Json.Serialization;

namespace SecureProxy.Core.Models;

public enum TargetRuleType
{
    Executable,
    RunningProcess
}

public sealed class TargetRule
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public TargetRuleType Type { get; set; } = TargetRuleType.Executable;
    public string DisplayName { get; set; } = string.Empty;
    public string? ExecutablePath { get; set; }
    public string? ExecutableName { get; set; }
    public int? ProcessId { get; set; }
    public bool Enabled { get; set; } = true;

    [JsonIgnore]
    public string TypeLabel => Type == TargetRuleType.Executable ? "Executable" : "Running PID";

    [JsonIgnore]
    public string TargetDetail => Type == TargetRuleType.RunningProcess && ProcessId.HasValue
        ? $"PID {ProcessId.Value} ({ExecutableName ?? DisplayName})"
        : (ExecutablePath ?? ExecutableName ?? DisplayName);
}
