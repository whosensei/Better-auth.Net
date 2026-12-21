namespace Auth.Abstractions;

/// <summary>Tenant username sign-in. CallbackURL is an optional local path.</summary>
public sealed record UsernameSignInRequest(string? Username, string? Password, bool RememberMe = true,
    string? CallbackURL = null)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(UsernameSignInRequest);
}

/// <summary>Candidate login identifier.</summary>
public sealed record UsernameRequest(string? Username);

/// <summary>Availability at the time of the check. Only a committed write reserves the name.</summary>
public sealed record UsernameAvailability(bool Available);

/// <summary>Optional tenant login and username lookup.</summary>
public interface IUsernameService
{
    /// <summary>Verify credentials and initiate the same session or MFA flow as email sign-in.</summary>
    Task<AuthResult<SignInOutcome>> SignInAsync(UsernameSignInRequest input, CancellationToken cancellation = default);

    /// <summary>Check a normalized identifier in the bound tenant.</summary>
    Task<AuthResult<UsernameAvailability>> IsUsernameAvailableAsync(UsernameRequest input, CancellationToken cancellation = default);
}
