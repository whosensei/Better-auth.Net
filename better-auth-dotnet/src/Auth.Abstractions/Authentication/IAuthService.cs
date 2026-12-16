namespace Auth.Abstractions;

/// <summary>Scoped auth service operations. The library validates the caller on each call.</summary>
public interface IAuthService
{
    /// <summary>Sign up.</summary>
    Task<AuthResult<SignInOutcome>> SignUpAsync(SignUpRequest input, CancellationToken cancellation = default);

    /// <summary>Sign in.</summary>
    Task<AuthResult<SignInOutcome>> SignInAsync(SignInRequest input, CancellationToken cancellation = default);

    /// <summary>Sign out.</summary>
    Task<AuthResult<Confirmation>> SignOutAsync(CancellationToken cancellation = default);
}
