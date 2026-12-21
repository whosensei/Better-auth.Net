using Microsoft.AspNetCore.Authorization;

namespace Auth.GuestAccess;

/// <summary>Admit tenant guests alongside regular Auth users on this action.</summary>
[AttributeUsage(AttributeTargets.Method)]
public sealed class AllowGuestAttribute() : AuthorizeAttribute(GuestAccessExtensions.Scheme);
