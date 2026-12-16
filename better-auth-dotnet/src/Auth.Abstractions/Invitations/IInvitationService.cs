namespace Auth.Abstractions;

/// <summary>Scoped invitation service operations. The library validates the caller on each call.</summary>
public interface IInvitationService
{
    /// <summary>List invitations.</summary>
    Task<AuthResult<IReadOnlyList<InvitationDetails>>> ListInvitationsAsync(string slug, int offset = 0, CancellationToken cancellation = default);

    /// <summary>Invite user.</summary>
    Task<AuthResult<InvitationDetails>> InviteUserAsync(string slug, InviteUserRequest input, CancellationToken cancellation = default);

    /// <summary>Resend invitation.</summary>
    Task<AuthResult<InvitationDetails>> ResendInvitationAsync(string slug, Guid id, CancellationToken cancellation = default);

    /// <summary>Revoke invitation.</summary>
    Task<AuthResult<InvitationRevocation>> RevokeInvitationAsync(string slug, Guid id, CancellationToken cancellation = default);

    /// <summary>Accept invitation.</summary>
    Task<AuthResult<SignInOutcome>> AcceptInvitationAsync(AcceptInvitationRequest request, CancellationToken cancellation = default);
}
