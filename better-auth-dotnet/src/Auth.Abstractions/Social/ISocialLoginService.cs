namespace Auth.Abstractions;

/// <summary>Optional social login. Preserve the same browser or client binding through the callback.</summary>
public interface ISocialLoginService
{
    /// <summary>List providers enabled for the current tenant.</summary>
    Task<AuthResult<IReadOnlyList<string>>> ListProvidersAsync(CancellationToken cancellation = default);

    /// <summary>Begin a provider authorization flow.</summary>
    Task<AuthResult<SocialRedirect>> StartAsync(StartSocialLogin request, CancellationToken cancellation = default);

    /// <summary>Resolve the configured sign-out URL for a linked provider before local sign-out.</summary>
    Task<AuthResult<SocialRedirect>> GetLogoutUrlAsync(string provider, CancellationToken cancellation = default);

    /// <summary>Redeem a single-use authorization code.</summary>
    Task<AuthResult<SignInOutcome>> CompleteAsync(SocialCallback input, CancellationToken cancellation = default);

    /// <summary>Complete mailbox verification when required.</summary>
    Task<AuthResult<SignInOutcome>> ConfirmEmailAsync(ConfirmEmailRequest input, CancellationToken cancellation = default);
}
