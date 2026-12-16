using System.Diagnostics;
using Auth.SqlServer;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Auth.AspNetCore;

internal sealed class AuditWriter(AuthDb db, TimeProvider clock, AuditSubject subject, ILogger<AuditWriter> logger)
{
    internal void RecordRejected(AuthOperation operation, int status) =>
        logger.LogWarning("Unbound native authentication operation {Action} rejected with status {Status}",
            Name(operation), status);

    internal Task RecordOfflineAsync(Guid resource, bool reset, CancellationToken cancellation)
    {
        var action = reset ? "platform.password.reset" : "platform.admin.create";
        var trace = Guid.NewGuid().ToString("N");
        return db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT auth.AuditEvents (OccurredAt,[Action],Outcome,Status,ResourceId,Source,TraceId)
            VALUES ({clock.GetUtcNow()},{action},'Success',200,{resource},'Offline',{trace})
            """, cancellation);
    }

    internal async Task RecordAsync<T>(AuthOperation operation, OperationContext client, AuthResult<T> result)
    {
        var created = result.Value as CreatedTenant;
        var tenantId = created?.Id ?? db.Current?.Id;
        var slug = created?.Slug ?? db.Current?.Slug;
        var admin = (result.Value as Administrator)?.Id ?? client.Administrator?.AdminId;
        var user = (result.Value as SignInOutcome)?.User?.Id ?? (result.Value as UserResponse)?.Id
            ?? operation.UserId ?? subject.UserId;
        var resource = (result.Value as InvitationDetails)?.Id ?? operation.ResourceId ?? subject.ResourceId;
        var action = subject.Action ?? Name(operation);
        var outcome = result.StatusCode == 429 ? "Limited" : !result.IsSuccess ? "Failed" :
            result.Value is SignInOutcome { TwoFactorRequired: true } or SignInOutcome { VerificationRequired: true }
                or SignInOutcome { SocialVerificationRequired: true } or SocialRedirect ? "Pending" : "Success";
        var trace = Activity.Current?.TraceId.ToHexString() ?? Guid.NewGuid().ToString("N");
        var source = client.IsWeb ? "Web" : "Native";
        var address = client.Address?.ToString();
        var issued = result.IsSuccess && (subject.Issued || result.Value is Administrator);
        var details = result.Value is UserStatus status ?
            string.Join(". ", new[] { subject.Details, $"Sessions revoked {status.Revoked}" }.OfType<string>()) :
            result.IsSuccess ? subject.Details : null;
        try
        {
            // Parameterized insert avoids saving pending tracked entities after a rejected operation.
            await db.Database.ExecuteSqlInterpolatedAsync($"""
                INSERT auth.AuditEvents (OccurredAt,TenantId,Tenant,[Action],Outcome,Status,ErrorCode,
                    AdminId,UserId,ResourceId,Provider,Address,Source,TraceId,Details,SessionIssued)
                VALUES ({clock.GetUtcNow()},{tenantId},{slug},{action},{outcome},{result.StatusCode},
                    {result.ErrorCode},{admin},{user},{resource},{subject.Provider},{address},{source},{trace},{details},{issued})
                """, CancellationToken.None);
        }
        catch (Exception error)
        {
            // Never turn a committed operation into a retry, or expose request data through logs.
            logger.LogCritical("Audit insert failed for {Action} in {TenantId}, trace {Trace}, type {Type}",
                action, tenantId, trace, error.GetType().Name);
        }
    }

    internal static string Name(AuthOperation op) => op.Route switch
    {
        "/tenants" => op.Write ? "tenant.create" : "tenant.list",
        "/tenants/{slug}" => "tenant.read",
        "/tenants/{slug}/users/{userId:guid}" => "user.read",
        "/tenants/{slug}/users/{userId:guid}/sessions/{sessionId:guid}/revoke" => "user.session.revoke",
        "/tenants/{slug}/users/impersonation" => "impersonation.read",
        "/tenants/{slug}/users/impersonation/stop" => "impersonation.stop",
        "/tenants/{slug}/users" => op.Write ? "user.create" : "user.list",
        "/tenants/{slug}/invitations" => op.Write ? "invitation.create" : "invitation.list",
        ApplicationTokenService.ExchangeRoute => "application-token.exchange",
        ApplicationTokenService.RefreshRoute => "application-token.refresh",
        "/social/account-info" => "social.account-info",
        "/update-user" => "profile.update",
        "/delete-user" => "account.deletion-request",
        "/delete-user/confirm" => "account.delete",
        "/change-password" => "password.change",
        "/reset-password" => "password.reset",
        "/request-password-reset" => "password.reset-request",
        "/social/complete" => "social.sign-in",
        _ => (op.Audience == Audience.Platform ? "platform." : "") + op.Route
            .Replace("/tenants/{slug}/users/{userId:guid}/", "user.")
            .Replace("/tenants/{slug}/invitations/{id:guid}/", "invitation.")
            .Replace("/tenants/{slug}/", "tenant.").TrimStart('/').Replace('/', '.')
    };
}
