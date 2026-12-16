using Auth.Abstractions;
using Auth.Abstractions.Plugins;

namespace Auth.PluginTests;

// The portable test client can begin sign-in but must never issue a session.
internal sealed class AnonymousClient : IPluginClient
{
    private static Exception Unexpected() => new InvalidOperationException("Unexpected client dependency.");
    public IPluginState State { get; } = new ClientState();
    public bool HasAuthorization => throw Unexpected();
    public Task<PluginSession?> CurrentAsync() => throw Unexpected();
    public Task<bool> IsActiveAsync(PluginSession session) => throw Unexpected();
    public Task<(PluginUser? User, AuthFailure? Error)> ConfirmAsync(string? password, bool passwordRequired) =>
        throw Unexpected();
    public Task<AuthResult<SignInOutcome>> StartAsync(Guid userId, string provider, bool requireFactor) =>
        throw Unexpected();
    public Task<AuthResult<SignInOutcome>> CompleteAsync(Guid userId, string[]? codes, string? provider) =>
        throw Unexpected();
    public void ClearSession() => throw Unexpected();
}
