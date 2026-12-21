using Auth.SqlServer;
using Microsoft.Extensions.DependencyInjection;

namespace Auth.AspNetCore;

internal static class AuthServiceRegistration
{
    internal static void AddAuthOperations(this IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.AddScoped<AuditWriter>();
        services.AddScoped<AuditSubject>();
        services.AddScoped<AuditSearch>();
        services.AddScoped<IAuditService, AuditService>();
        services.AddScoped<AuthContext>();
        services.AddScoped<IAuthContext>(provider => provider.GetRequiredService<AuthContext>());
        services.AddScoped<OperationAuthorizer>();
        services.AddScoped<OperationRunner>();
        services.AddScoped<IPluginRunner, PluginRunner>();
        services.AddScoped<IProvisioningPipeline, ProvisioningPipeline>();
        services.AddScoped<IEmailProofStore, EmailProofStore>();
        services.AddScoped<IPhoneAccounts, PhoneAccounts>();
        services.AddScoped<IPrimaryAccounts, PrimaryAccounts>();
        services.AddScoped<IJwtKeyStore, JwtKeyStore>();
        services.AddScoped<IApiKeyStore, ApiKeyStore>();
        services.AddScoped<IProviderStore, ProviderStore>();
        services.AddScoped<IFederationStore, FederationStore>();
        services.AddScoped<DirectoryRoles>();
        services.AddScoped<Auth.Core.Users.IDirectoryRoleReader>(s => s.GetRequiredService<DirectoryRoles>());
        services.AddScoped<DirectoryStore>();
        services.AddScoped<IDirectoryStore>(s => s.GetRequiredService<DirectoryStore>());
        services.AddScoped<IScimConnectionStore>(s => s.GetRequiredService<DirectoryStore>());
        services.AddScoped(typeof(PluginHandler<>));
        services.AddScoped<IPluginTenant, PluginTenant>();
        services.AddScoped<IPluginTransactions, PluginTransactions>();
        services.AddScoped<IFactorStore, FactorStore>();
        services.AddScoped<ISocialFlowStore, SocialFlowStore>();
        services.AddScoped<ISocialStore, SocialStore>();
        services.AddScoped<ISocialRegistration, SocialRegistration>();
        services.AddDataProtection();
        services.AddSingleton<IPluginProtection, PluginProtection>();
        services.AddOptions<AccountOptions>();
        services.AddScoped<IAccountService, AccountService>();
        services.AddScoped<ProfileHandler>();
        services.AddScoped<DeletionHandler>();
        services.AddScoped<SignUpHandler>();
        services.AddScoped<UsernameRules>();
        services.AddScoped<SignInHandler>();
        services.AddScoped<SignOutHandler>();
        services.AddScoped<ChangePasswordHandler>();
        services.AddScoped<RequestPasswordResetHandler>();
        services.AddScoped<ResetPasswordHandler>();
        services.AddScoped<ChangeEmailHandler>();
        services.AddScoped<ConfirmEmailChangeHandler>();
        services.AddScoped<SendVerificationEmailHandler>();
        services.AddScoped<VerifyEmailHandler>();
        services.AddScoped<GetSessionHandler>();
        services.AddScoped<ListSessionsHandler>();
        services.AddScoped<RefreshSessionHandler>();
        services.AddScoped<RevokeSessionsHandler>();
        services.AddScoped<TokenHandler>();
        services.AddScoped<PlatformSignInHandler>();
        services.AddScoped<PlatformSignOutHandler>();
        services.AddScoped<TenantDirectoryHandler>();
        services.AddScoped<CreateTenantHandler>();
        services.AddScoped<TenantSettingsHandler>();
        services.AddScoped<UpdatePoliciesHandler>();
        services.AddScoped<ManageUsersHandler>();
        services.AddScoped<AdminUserHandler>();
        services.AddScoped<AdminSessionsHandler>();
        services.AddScoped<ImpersonationHandler>();
        services.AddScoped<UserDirectoryHandler>();
        services.AddScoped<CreateTenantUserHandler>();
        services.AddScoped<InvitationManagementHandler>();
        services.AddScoped<AcceptInvitationHandler>();
        services.AddScoped<IAuthService, AuthService>();
        services.AddScoped<ICredentialManagement, CredentialManagement>();
        services.AddScoped<ISessionService, SessionService>();
        services.AddScoped<IApplicationTokenService, ApplicationTokenService>();
        services.AddScoped<IPlatformAuthService, PlatformAuthService>();
        services.AddScoped<ITenantService, TenantService>();
        services.AddScoped<ITenantPolicyService, TenantPolicyService>();
        services.AddScoped<IUserService, UserService>();
        services.AddScoped<IInvitationService, InvitationService>();
    }
}
