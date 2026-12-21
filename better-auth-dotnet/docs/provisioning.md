# Host provisioning hooks

Register one scoped implementation of `IUserProvisioningHooks` from `Auth.Abstractions.Plugins`. The auth runner creates a fresh dependency injection scope for each operation. The same object handles resolution, validation and SQL writes in that scope. Without registration the existing flows continue unchanged.

```csharp
builder.Services.AddScoped<IUserProvisioningHooks, EmployeeProvisioning>();
```

## Execution order

1. **ResolveAsync** receives a verified OIDC or SAML identity, or a validated SCIM User POST. Return `IdentityResolution.Default`, `IdentityResolution.Reject` or `IdentityResolution.Existing(userId)`. A selected user must exist in this tenant. A failed selection never falls back to account creation. A returning SSO sign-in includes `BoundUserId`. The resolver may reject it but cannot redirect it.
2. **BeforeCreateAsync** runs for a new user after the built-in registration checks. Return a display name of 1–200 characters or null to reject. Fetch HR data here, before the database transaction. Admin creation, password signup, accepted password invitations, social signup, email OTP and magic links also call this hook. Use `Source` to distinguish flows. A password signup address is unverified.
3. **BeforeCommitAsync** runs after the account or first enterprise link has been saved within the transaction. The argument `created` is false for links. Use the assigned ID to save host data. Return false to roll back. Returning SSO sign-ins repeat this step with created set to false when you enable `EnterpriseOptions.ProvisionUserOnEveryLogin`. SCIM updates and group mutations skip this step. A successful provisioning step may still require MFA.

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

- **SSO** keeps tenant-wide first-login and JIT policies. An explicit selection can match a corporate alias to an admin-provisioned account under the same trusted domain. It cannot claim an address owned by someone else, mark a different address verified, replace a binding, override suspension or bypass an active SCIM assignment. A missing directory assignment fails before resolution. `ProvisioningRequest.Subject` carries the original IdP subject. `DirectoryExternalId` carries the configured SCIM identifier when mapped. Read explicitly selected string fields from `Attributes` in the resolution hook. A first mapped directory binding invokes the transaction hook with `created = false`.
- **SCIM** creates a user by default. Return `IdentityResolution.Existing(userId)` only after validating the directory identity. A first link requires an unsuspended admin-created or already directory-managed user in this tenant, an exact canonical local email match and a stable external ID. A pending invitation alone is insufficient. Existing SSO bindings remain recorded. The first directory takes control of sign-in and revokes previous sessions and personal keys. Only active directory assignments can then authenticate the user.
- **Portable hosts** supply a transaction-aware `IProvisioningPipeline`. Custom stores must implement `IDirectoryStore.FindSourceAsync` including retained sources, enforce `DirectoryWrite` policy in `SaveAsync` and match the verified directory email and subject in `IFederationStore.ResolveDirectoryAsync`. Implement `IFederationStore.HasBindingAsync` to check for any prior subject for that tenant, provider and owner.

## Read directory attributes

For a SCIM User POST, inspect `request.Profile?.Attributes` during resolution or creation. The same typed data appears on the previous and current profiles during reconciliation. Each `DirectoryValue` represents a contact, address, role or entitlement. Use `Type` and `Primary` to select a value. Treat these as directory data. Only the canonical username participates in sign-in and linking. Roles and entitlements grant no application permissions.

## Reconcile directory changes

Implement the optional `IUserProvisioningHooks.ReconcileDirectoryAsync` to synchronize host records on every SCIM User write. The SQL store calls it after saving changes, before the first-link or creation callback and before commit. For User and Group permission changes use the separate [transactional permission hook](modules.md#transactional-host-permissions). Return false to roll back the entire operation, including revocations. Use the supplied transaction for host writes.

`DirectoryChange.Previous` is null on creation or a new link. `Current` is null on DELETE. Use `ActiveDirectories` to decide whether access remains, `ManagesProfile` to identify profile authority and `AccountRemoved` to distinguish permanent removal. A POST restoring a retained or inactive source supplies `BoundUserId` to resolution and sets `Reprovisioned` during reconciliation. It skips both creation callbacks.

See the [SQL-backed HTTP tests](../tests/Auth.IntegrationTests/Modules/ProvisioningTests.cs) and [live Keycloak tests](../tests/Auth.IntegrationTests/Modules/KeycloakInterop.cs).

## Phone authentication

A phone registration uses `ProvisioningSource.PhoneNumber` and supplies the verified international number in `Subject`. The temporary email stays unverified. Returning null from `BeforeCreateAsync` rejects registration before a user or session is saved.

The tenant policy's `RegistrationFields` collection selects which keys are accepted in the verification request's `additionalFields` object. A new account's `Attributes` contains only those supplied values. Check the source and validate the data before using it. A phone proof establishes control of the number only. Never grant roles based on caller-supplied profile values.
