namespace Auth.AspNetCore;

internal sealed class InvitationService(OperationRunner runner) : IInvitationService
{
    public Task<AuthResult<IReadOnlyList<InvitationDetails>>> ListInvitationsAsync(string slug, int offset = 0, CancellationToken cancellation = default) =>
        runner.RunAsync<InvitationManagementHandler, IReadOnlyList<InvitationDetails>>(
            new(Audience.Workspace, "/tenants/{slug}/invitations", Write: false, Slug: slug),
            (handler, client, ct) => handler.ListAsync(ct, offset), cancellation);

    public Task<AuthResult<InvitationDetails>> InviteUserAsync(string slug, InviteUserRequest input, CancellationToken cancellation = default) =>
        runner.RunAsync<InvitationManagementHandler, InvitationDetails>(
            new(Audience.Workspace, "/tenants/{slug}/invitations", Slug: slug),
            (handler, client, ct) => handler.CreateAsync(input, client), cancellation);

    public Task<AuthResult<InvitationDetails>> ResendInvitationAsync(string slug, Guid id, CancellationToken cancellation = default) =>
        runner.RunAsync<InvitationManagementHandler, InvitationDetails>(
            new(Audience.Workspace, "/tenants/{slug}/invitations/{id:guid}/resend", ResourceId: id, Slug: slug),
            (handler, client, ct) => handler.ResendAsync(id, ct), cancellation);

    public Task<AuthResult<InvitationRevocation>> RevokeInvitationAsync(string slug, Guid id, CancellationToken cancellation = default) =>
        runner.RunAsync<InvitationManagementHandler, InvitationRevocation>(
            new(Audience.Workspace, "/tenants/{slug}/invitations/{id:guid}/revoke", ResourceId: id, Slug: slug),
            (handler, client, ct) => handler.RevokeAsync(id, ct), cancellation);

    public Task<AuthResult<SignInOutcome>> AcceptInvitationAsync(AcceptInvitationRequest request, CancellationToken cancellation = default) =>
        runner.RunAsync<AcceptInvitationHandler, SignInOutcome>(
            new(Audience.Tenant, "/invitations/accept"),
            (handler, client, ct) => handler.HandleAsync(request, client), cancellation);
}
