namespace SecureProxy.Core.Services;

public readonly record struct TrafficSample(
    DateTime TimestampUtc,
    double UploadBytesPerSec,
    double DownloadBytesPerSec);

/// <summary>
/// Tracks live proxy traffic totals, instantaneous upload/download rates, peaks,
/// and a rolling 60-sample history for UI metering.
/// </summary>
public sealed class TrafficMeterTracker
{
    public const int MaxHistorySamples = 60;

    private readonly object _lock = new();
    private readonly List<TrafficSample> _history = new(MaxHistorySamples);

    private long _baselineSent;
    private long _baselineReceived;
    private long _lastRawSent;
    private long _lastRawReceived;
    private DateTime _lastSampleTimeUtc;
    private bool _hasSample;

    public long TotalSentBytes { get; private set; }
    public long TotalReceivedBytes { get; private set; }
    public double CurrentUploadBytesPerSec { get; private set; }
    public double CurrentDownloadBytesPerSec { get; private set; }
    public double PeakUploadBytesPerSec { get; private set; }
    public double PeakDownloadBytesPerSec { get; private set; }

    public IReadOnlyList<TrafficSample> GetHistorySnapshot()
    {
        lock (_lock)
        {
            return [.. _history];
        }
    }

    public void RecordSample(long cumulativeSent, long cumulativeReceived, DateTime? nowUtc = null)
    {
        var timestamp = nowUtc ?? DateTime.UtcNow;

        lock (_lock)
        {
            if (!_hasSample)
            {
                _hasSample = true;
                _lastRawSent = cumulativeSent;
                _lastRawReceived = cumulativeReceived;
                _lastSampleTimeUtc = timestamp;
                TotalSentBytes = Math.Max(0, cumulativeSent - _baselineSent);
                TotalReceivedBytes = Math.Max(0, cumulativeReceived - _baselineReceived);
                AddHistorySample(new TrafficSample(timestamp, 0, 0));
                return;
            }

            if (cumulativeSent < _lastRawSent || cumulativeReceived < _lastRawReceived)
            {
                // Underlying engine restarted and counters reset
                _baselineSent = 0;
                _baselineReceived = 0;
                _lastRawSent = cumulativeSent;
                _lastRawReceived = cumulativeReceived;
                _lastSampleTimeUtc = timestamp;
                TotalSentBytes = cumulativeSent;
                TotalReceivedBytes = cumulativeReceived;
                CurrentUploadBytesPerSec = 0;
                CurrentDownloadBytesPerSec = 0;
                AddHistorySample(new TrafficSample(timestamp, 0, 0));
                return;
            }

            double elapsedSec = Math.Max(0.1, (timestamp - _lastSampleTimeUtc).TotalSeconds);
            long deltaSent = cumulativeSent - _lastRawSent;
            long deltaRecv = cumulativeReceived - _lastRawReceived;

            CurrentUploadBytesPerSec = deltaSent / elapsedSec;
            CurrentDownloadBytesPerSec = deltaRecv / elapsedSec;

            if (CurrentUploadBytesPerSec > PeakUploadBytesPerSec)
                PeakUploadBytesPerSec = CurrentUploadBytesPerSec;
            if (CurrentDownloadBytesPerSec > PeakDownloadBytesPerSec)
                PeakDownloadBytesPerSec = CurrentDownloadBytesPerSec;

            TotalSentBytes = Math.Max(0, cumulativeSent - _baselineSent);
            TotalReceivedBytes = Math.Max(0, cumulativeReceived - _baselineReceived);

            _lastRawSent = cumulativeSent;
            _lastRawReceived = cumulativeReceived;
            _lastSampleTimeUtc = timestamp;

            AddHistorySample(new TrafficSample(timestamp, CurrentUploadBytesPerSec, CurrentDownloadBytesPerSec));
        }
    }

    public void Reset(long currentCumulativeSent = 0, long currentCumulativeReceived = 0)
    {
        lock (_lock)
        {
            _baselineSent = currentCumulativeSent;
            _baselineReceived = currentCumulativeReceived;
            _lastRawSent = currentCumulativeSent;
            _lastRawReceived = currentCumulativeReceived;
            TotalSentBytes = 0;
            TotalReceivedBytes = 0;
            CurrentUploadBytesPerSec = 0;
            CurrentDownloadBytesPerSec = 0;
            PeakUploadBytesPerSec = 0;
            PeakDownloadBytesPerSec = 0;
            _history.Clear();
            _hasSample = false;
        }
    }

    private void AddHistorySample(TrafficSample sample)
    {
        if (_history.Count >= MaxHistorySamples)
        {
            _history.RemoveAt(0);
        }
        _history.Add(sample);
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024.0):F2} MB";
        return $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB";
    }

    public static string FormatRate(double bytesPerSec)
    {
        if (bytesPerSec < 1024) return $"{bytesPerSec:F0} B/s";
        if (bytesPerSec < 1024 * 1024) return $"{bytesPerSec / 1024.0:F1} KB/s";
        return $"{bytesPerSec / (1024.0 * 1024.0):F2} MB/s";
    }
}
