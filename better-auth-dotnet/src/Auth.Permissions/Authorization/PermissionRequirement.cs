using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

namespace Auth.Permissions;

internal sealed record PermissionRequirement(string Service, PermissionAction Action,
    Func<HttpContext, ValueTask<ResourceScope?>>? ResolveResource) : IAuthorizationRequirement;
