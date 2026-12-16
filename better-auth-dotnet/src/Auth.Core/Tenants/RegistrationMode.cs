namespace Auth.Core;

/// <summary>Registration policies for tenant accounts.</summary>
public static class RegistrationMode
{
    /// <summary>Anyone can register an org user. Invitations are also available.</summary>
    public const string Public = "public";
    /// <summary>New users must present an invitation or be provisioned by an admin.</summary>
    public const string InvitationOnly = "invitation-only";
    /// <summary>Only administrator provisioning is allowed.</summary>
    public const string AdminOnly = "admin-only";

    /// <summary>Returns whether the wire value is recognized.</summary>
    public static bool IsValid(string? mode) => mode is Public or InvitationOnly or AdminOnly;

    /// <summary>Maps stored flags to the public registration mode.</summary>
    public static string Resolve(bool allowRegistration, bool invitationOnly) =>
        allowRegistration ? Public : invitationOnly ? InvitationOnly : AdminOnly;
}
