using NetSentinel.App;
using NetSentinel.Core;
using Xunit;

namespace NetSentinel.Windows.Tests;

public sealed class AppPolicyTests
{
    [Theory]
    [InlineData(SentinelMode.Observe)]
    [InlineData(SentinelMode.Assist)]
    [InlineData(SentinelMode.Automatic)]
    [InlineData(SentinelMode.Resilient)]
    public void SanitizePolicy_DisablesUnqualifiedIntegrationInEveryMode(SentinelMode requested)
    {
        var input = new PolicyDocument { Mode = requested, IntegrationEnabled = true };

        var actual = AppController.SanitizePolicy(input);

        Assert.Equal(requested == SentinelMode.Resilient ? SentinelMode.Automatic : requested, actual.Mode);
        Assert.False(actual.IntegrationEnabled);
        Assert.True(input.IntegrationEnabled);
    }
}
