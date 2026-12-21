namespace Auth.AspNetCore;

internal sealed class UsernameService(OperationRunner runner) : IUsernameService
{
    public Task<AuthResult<SignInOutcome>> SignInAsync(UsernameSignInRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<SignInHandler, SignInOutcome>(new(Audience.Tenant, "/sign-in/username"),
            (handler, client, _) => handler.UsernameAsync(input, client), cancellation);

    public Task<AuthResult<UsernameAvailability>> IsUsernameAvailableAsync(UsernameRequest input,
        CancellationToken cancellation = default) =>
        runner.RunAsync<UsernameRules, UsernameAvailability>(new(Audience.Tenant, "/is-username-available"),
            async (rules, _, ct) =>
            {
                if (!rules.Enabled) return new(404, null);
                if (string.IsNullOrEmpty(input.Username)) return new(422, null, "INVALID_USERNAME");
                var (key, error) = await rules.ParseAsync(input.Username, ct, 422);
                if (error != null) return error.As<UsernameAvailability>();
                return new(200, new(!await rules.TakenAsync(key!, Guid.Empty, ct)));
            }, cancellation);
}
