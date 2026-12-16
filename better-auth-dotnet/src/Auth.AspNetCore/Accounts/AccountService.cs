namespace Auth.AspNetCore;

internal sealed class AccountService(OperationRunner runner) : IAccountService
{
    public Task<AuthResult<Confirmation>> UpdateProfileAsync(UpdateProfileRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<ProfileHandler, Confirmation>(new(Audience.Tenant, "/update-user"),
            (handler, client, _) => handler.UpdateAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> RequestDeletionAsync(DeleteAccountRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<DeletionHandler, Confirmation>(new(Audience.Tenant, "/delete-user"),
            (handler, client, _) => handler.RequestAsync(input, client), cancellation);

    public Task<AuthResult<Confirmation>> ConfirmDeletionAsync(ConfirmEmailRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<DeletionHandler, Confirmation>(new(Audience.Tenant, "/delete-user/confirm"),
            (handler, client, _) => handler.ConfirmAsync(input, client), cancellation);
}
