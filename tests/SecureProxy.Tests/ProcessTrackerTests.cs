using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;
using Xunit;

namespace SecureProxy.Tests;

public class ProcessTrackerTests
{
    [Fact]
    public void ProcessTracker_AlwaysExcludesSelfPid_AndMatchesExecutablesAndPids()
    {
        var tracker = new ProcessTracker();
        int selfPid = Environment.ProcessId;

        tracker.UpdateRules(
        [
            new TargetRule
            {
                Type = TargetRuleType.RunningProcess,
                DisplayName = "Self",
                ProcessId = selfPid,
                Enabled = true
            },
            new TargetRule
            {
                Type = TargetRuleType.Executable,
                DisplayName = "Curl",
                ExecutablePath = @"C:\Windows\System32\curl.exe",
                ExecutableName = "curl.exe",
                Enabled = true
            },
            new TargetRule
            {
                Type = TargetRuleType.RunningProcess,
                DisplayName = "App4242",
                ProcessId = 4242,
                Enabled = true
            },
            new TargetRule
            {
                Type = TargetRuleType.Executable,
                DisplayName = "DisabledApp",
                ExecutableName = "disabled.exe",
                Enabled = false
            }
        ]);

        Assert.False(tracker.IsTargeted(selfPid, out _));
        Assert.False(tracker.IsMatch(selfPid, "testhost", @"C:\Windows\System32\curl.exe"));

        Assert.True(tracker.IsMatch(9001, "curl", @"C:\Windows\System32\curl.exe"));
        Assert.True(tracker.IsMatch(9002, "curl", null));
        Assert.True(tracker.IsMatch(4242, "anything", null));
        Assert.False(tracker.IsMatch(9003, "disabled", @"C:\disabled.exe"));
    }
}
