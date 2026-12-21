namespace Auth.GuestAccess;

/// <summary>Absolute guest lifetime and tenant-local rate limits per remote address.</summary>
public sealed class GuestAccessOptions
{
    /// <summary>Duration from issuance. Reads never extend the lifetime.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(30);
    /// <summary>Maximum sessions issued per ten minutes.</summary>
    public int StartLimit { get; set; } = 5;
    /// <summary>Maximum lookup requests per minute.</summary>
    public int ReadLimit { get; set; } = 60;
    /// <summary>Maximum submission attempts per minute.</summary>
    public int SubmitLimit { get; set; } = 10;
}
