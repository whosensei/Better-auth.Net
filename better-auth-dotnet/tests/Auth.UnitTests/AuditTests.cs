using Auth.AspNetCore;
using Auth.Abstractions;
using Shouldly;

namespace Auth.UnitTests;

public class AuditTests
{
    [Fact]
    public void ActionNamesExcludeTenantAndRecipientAndSeparateReadsFromWrites()
    {
        var operation = new AuthOperation(Audience.Workspace, "/tenants/{slug}/users",
            Slug: "private", Recipient: "private@example.test");
        AuditWriter.Name(operation).ShouldBe("user.create");
        AuditWriter.Name(operation with { Write = false }).ShouldBe("user.list");
        AuditWriter.Name(new(Audience.Platform, "/sign-in/email")).ShouldBe("platform.sign-in.email");
        AuditWriter.Name(new(Audience.Workspace, "/tenants/{slug}/users/{userId:guid}/sessions/{sessionId:guid}/revoke"))
            .ShouldBe("user.session.revoke");
        new SetUserPasswordRequest("secret").ToString().ShouldBe(nameof(SetUserPasswordRequest));
        new UnlinkRequest(Guid.NewGuid(), "secret").ToString().ShouldBe(nameof(UnlinkRequest));
    }
}
