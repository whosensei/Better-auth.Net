# Host provisioning hooks

Register one scoped implementation of `IUserProvisioningHooks` from `Auth.Abstractions.Plugins`. The auth runner creates a fresh dependency injection scope for each operation. The same object handles resolution, validation and SQL writes in that scope. Without registration the existing flows continue unchanged.

```csharp
builder.Services.AddScoped<IUserProvisioningHooks, EmployeeProvisioning>();
```

## Execution order

1. **ResolveAsync** receives a verified OIDC or SAML identity, or a validated SCIM User POST. Return `IdentityResolution.Default`, `IdentityResolution.Reject` or `IdentityResolution.Existing(userId)`. A selected user must exist in this tenant. A failed selection never falls back to account creation. A returning SSO sign-in includes `BoundUserId`. The resolver may reject it but cannot redirect it.
2. **BeforeCreateAsync** runs for a new user after the built-in registration checks. Return a display name of 1–200 characters or null to reject. Fetch HR data here, before the database transaction. Admin creation, password signup, accepted password invitations, social signup, email OTP and magic links also call this hook. Use `Source` to distinguish flows. A password signup address is unverified.
3. **BeforeCommitAsync** runs after the account or first enterprise link has been saved within the transaction. The argument `created` is false for links. Use the assigned ID to save host data. Return false to roll back. Returning SSO sign-ins, SCIM updates and group mutations do not repeat this step. A successful provisioning step may still require MFA.

Explicit rejections return HTTP 403. Hook exceptions return 503 without exposing exception text. Cancellation propagates. A failed transaction does not publish a session. Existing one-use authentication proofs remain consumed. Only writes enlisted in the supplied SQL transaction roll back. Do not commit or dispose that transaction. For external writes or notifications, store an outbox record in the transaction and process it after commit.

## Employee lookup example

The host supplies `IEmployeeDirectory`, `Employee` and `IEmployeeProfiles`. Lookups must be tenant-scoped and validate the directory or issuer against the host's trusted configuration. The SCIM profile exposes employee number, department, manager and other supported fields. The SSO input exposes the issuer, provider, verified subject, email and display name. No bearer secrets, passwords or raw tokens are supplied.

```csharp
using Auth.Abstractions;
using Auth.Abstractions.Plugins;
using System.Data.Common;

sealed class EmployeeProvisioning(IEmployeeDirectory hr, IEmployeeProfiles profiles)
    : IUserProvisioningHooks
{
    private Employee? employee;

    public async ValueTask<IdentityResolution> ResolveAsync(
        ProvisioningRequest request, CancellationToken ct)
    {
        employee = request.Source == ProvisioningSource.Scim
            ? await hr.ByEmployeeNumberAsync(request.TenantId, request.Directory,
                request.Profile?.EmployeeNumber, ct)
            : await hr.BySubjectAsync(request.TenantId, request.ProviderId,
                request.Issuer, request.Subject, ct);

        if (employee is not { Active: true }) return IdentityResolution.Reject;
        if (employee.UserId is not Guid id) return IdentityResolution.Default;
        if (request.Source == ProvisioningSource.Scim && !employee.AllowDirectoryAdoption)
            return IdentityResolution.Reject;
        return IdentityResolution.Existing(id);
    }

    public ValueTask<string?> BeforeCreateAsync(
        ProvisioningRequest request, CancellationToken ct) =>
        ValueTask.FromResult<string?>(employee?.DisplayName ?? request.Name);

    public async ValueTask<bool> BeforeCommitAsync(
        ProvisioningRequest request, Guid userId, bool created,
        DbTransaction transaction, CancellationToken ct)
    {
        if (employee == null) return true;
        return await profiles.UpsertAsync(request.TenantId, userId,
            employee.BranchId, employee.DepartmentId, transaction, ct);
    }
}
```

In this example the lookup runs during resolution because the host needs the HR result to choose an account. Move the lookup to `BeforeCreateAsync` when only new users need it. With ADO.NET create the command from `transaction.Connection` and set `command.Transaction = transaction`. With EF Core use the same connection and enlist the host context with `UseTransactionAsync`. An independent database or HTTP service cannot share this local transaction.

## Identity ownership

- **SSO** keeps tenant-wide first-login and JIT policies. An explicit selection can match a corporate alias to an admin-provisioned account under the same trusted domain. It cannot claim an address owned by someone else, mark a different address verified, replace a binding, override suspension or bypass an active SCIM assignment. A missing directory assignment fails before resolution.
- **SCIM** defaults to normal creation. An explicit existing-user decision transfers lifecycle control to the directory. The SQL store requires the exact local email, a nonempty external ID and an unsuspended administrator-provisioned account with no directory or SSO binding. Adoption preserves the initial local name and ID and invalidates sessions and API credentials. Future directory updates manage the profile. **SCIM DELETE removes the underlying auth user**, including an adopted account. Only opt into this when the directory should own that lifecycle. Pending invitations alone are not user records.
- **Portable hosts** using their own plugin runner must supply `IProvisioningPipeline` and transaction-aware stores. The ASP.NET Core integration registers the SQL pipeline. A custom directory store must implement `AdoptAsync` to support existing-user selection. Its default response is 403.

See the [SQL-backed HTTP tests](../tests/Auth.IntegrationTests/Modules/ProvisioningTests.cs) and [live Keycloak tests](../tests/Auth.IntegrationTests/Modules/KeycloakInterop.cs).

## Phone authentication

A phone registration uses `ProvisioningSource.PhoneNumber` and supplies the verified international number in `Subject`. The temporary email stays unverified. Returning null from `BeforeCreateAsync` rejects registration before a user or session is saved.

The tenant policy's `RegistrationFields` collection selects which keys are accepted in the verification request's `additionalFields` object. A new account's `Attributes` contains only those supplied values. Check the source and validate the data before using it. A phone proof establishes control of the number only. Never grant roles based on caller-supplied profile values.
