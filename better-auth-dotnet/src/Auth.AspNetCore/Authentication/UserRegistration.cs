using Auth.Core.Credentials;
using Auth.Core.Users;
using Auth.SqlServer;
using Microsoft.AspNetCore.Identity;

namespace Auth.AspNetCore;

internal static class UserRegistration
{
    internal static User? CreateUser(SignUpRequest input, Guid tenantId, DateTimeOffset now, IPasswordHasher<User> hasher,
        Guid? createdBy = null, UserClassification? classification = null)
    {
        var email = AccountEmail.Normalize(input.Email);
        if (email == null || input.Password == null || !CredentialPolicy.AcceptsPassword(input.Password) ||
            string.IsNullOrWhiteSpace(input.Name) || input.Name.Length > 200)
            return null;
        var user = new User
        {
            TenantId = tenantId, PasswordChangedAt = now, Email = email, Name = input.Name.Trim(),
            CreatedByPlatformAdminId = createdBy,
            IsExternal = classification?.IsExternal ?? false,
            ExternalType = classification?.ExternalType
        };
        user.PasswordHash = hasher.HashPassword(user, input.Password);
        return user;
    }
}
