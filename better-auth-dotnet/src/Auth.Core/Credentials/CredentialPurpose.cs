namespace Auth.Core.Credentials;

/// <summary>Single operation authorized by an emailed code.</summary>
public enum CredentialPurpose
{
    /// <summary>Confirm the existing address.</summary>
    VerifyEmail = 1,
    /// <summary>Replace a forgotten password.</summary>
    ResetPassword = 2,
    /// <summary>Confirm a new address before switching to it.</summary>
    ChangeEmail = 3,
    /// <summary>Second-factor email challenge.</summary>
    TwoFactor = 4,
    /// <summary>Confirm a new social account mailbox.</summary>
    SocialRegistration = 5,
    /// <summary>Join a specific tenant as an administrator-selected user type.</summary>
    Invitation = 6,
    /// <summary>Confirm permanent account deletion.</summary>
    DeleteAccount = 7,
    /// <summary>First-factor sign-in by email link.</summary>
    MagicLink = 8,
    /// <summary>First-factor email sign-in code.</summary>
    SignInOtp = 9
}
