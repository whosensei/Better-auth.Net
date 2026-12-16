namespace Auth.Core.Users;

/// <summary>Identifies a tenant user independently of application roles and grants.</summary>
public sealed record UserClassification
{
    /// <summary>Type of external relationship, if any.</summary>
    public string? ExternalType { get; }

    /// <summary>True for suppliers, invited participants and other external relationships.</summary>
    public bool IsExternal => ExternalType != null;

    /// <summary>Stable application-facing user category.</summary>
    public string Category => IsExternal ? "external_user" : "org_user";

    private UserClassification(string? externalType) => ExternalType = externalType;

    /// <summary>Checks that the flag and subtype agree and the application recognizes the subtype.</summary>
    public static UserClassification? Resolve(bool isExternal, string? externalType, IEnumerable<string> enabledTypes)
    {
        if (!isExternal)
            return externalType == null ? new UserClassification(externalType: null) : null;

        if (string.IsNullOrWhiteSpace(externalType) || externalType.Length > 64 ||
            externalType is "superadmin" or "org_user" or "external_user" ||
            !enabledTypes.Contains(externalType, StringComparer.Ordinal))
            return null;

        return new UserClassification(externalType);
    }
}
