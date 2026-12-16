namespace Auth.Abstractions;

/// <summary>Scoped platform auth service operations. The library validates the caller on each call.</summary>
public interface IPlatformAuthService
{
    /// <summary>Sign in.</summary>
    Task<AuthResult<Administrator>> SignInAsync(SignInRequest input, CancellationToken cancellation = default);

    /// <summary>Sign out.</summary>
    Task<AuthResult<Confirmation>> SignOutAsync(CancellationToken cancellation = default);
}
