using SecureProxy.Core.Services;
using Xunit;

namespace SecureProxy.Tests;

public class TrafficMeterTrackerTests
{
    [Fact]
    public void TrafficMeterTracker_ComputesRatesPeaksHistoryAndReset()
    {
        var meter = new TrafficMeterTracker();
        var t0 = new DateTime(2026, 11, 27, 12, 0, 0, DateTimeKind.Utc);

        meter.RecordSample(1000, 2000, t0);
        Assert.Equal(1000, meter.TotalSentBytes);
        Assert.Equal(2000, meter.TotalReceivedBytes);
        Assert.Equal(0, meter.CurrentUploadBytesPerSec);

        meter.RecordSample(3048, 6096, t0.AddSeconds(2));
        Assert.Equal(3048, meter.TotalSentBytes);
        Assert.Equal(6096, meter.TotalReceivedBytes);
        Assert.Equal(1024, meter.CurrentUploadBytesPerSec, 0.1);
        Assert.Equal(2048, meter.CurrentDownloadBytesPerSec, 0.1);
        Assert.Equal(1024, meter.PeakUploadBytesPerSec, 0.1);
        Assert.Equal(2048, meter.PeakDownloadBytesPerSec, 0.1);

        // History caps at MaxHistorySamples (60)
        for (int i = 1; i <= 70; i++)
        {
            meter.RecordSample(3048 + i * 100, 6096 + i * 200, t0.AddSeconds(2 + i));
        }
        Assert.Equal(TrafficMeterTracker.MaxHistorySamples, meter.GetHistorySnapshot().Count);

        // Reset zeroes totals and subtracts baseline for subsequent samples
        meter.Reset(10048, 20096);
        Assert.Equal(0, meter.TotalSentBytes);
        Assert.Equal(0, meter.TotalReceivedBytes);
        Assert.Empty(meter.GetHistorySnapshot());

        meter.RecordSample(10548, 21096, t0.AddSeconds(80));
        Assert.Equal(500, meter.TotalSentBytes);
        Assert.Equal(1000, meter.TotalReceivedBytes);

        Assert.Equal("1.5 KB/s", TrafficMeterTracker.FormatRate(1536));
        Assert.Equal("2.00 MB", TrafficMeterTracker.FormatBytes(2 * 1024 * 1024));
    }
}
