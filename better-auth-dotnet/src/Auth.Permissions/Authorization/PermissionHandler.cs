using Auth.Core.Users;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace Auth.Permissions;

internal sealed class PermissionHandler(PermissionEvaluator evaluator, ILogger<PermissionHandler> logger)
    : AuthorizationHandler<PermissionRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context,
        PermissionRequirement requirement)
    {
        if (context.Resource is not HttpContext http)
            return;

        var subject = http.Features.Get<TenantUser>();
        if (subject == null)
            return;

        try
        {
            ResourceScope? resource = null;
            if (requirement.ResolveResource != null)
            {
                resource = await requirement.ResolveResource(http);
                if (resource == null)
                    return;
            }

            if (await evaluator.AllowsAsync(subject, requirement.Service, requirement.Action, resource, http.RequestAborted))
                context.Succeed(requirement);
        }
        catch (Exception error) when (!http.RequestAborted.IsCancellationRequested)
        {
            logger.LogError(error, "Unable to evaluate permissions for {Service}", requirement.Service);
            context.Fail();
        }
    }
}
