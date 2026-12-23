# Better Auth SQL Server relationships

All tables use the auth schema except dbo.Feedback. Only declared foreign keys are shown. Solid lines identify children through their primary key. Dashed lines indicate other foreign keys. See the [column definitions](database-schema.md) for full types and indexes.

```mermaid
erDiagram
    direction LR
    Tenants ||--o{ ApiKeys : "TenantId"
    Users |o..o{ ApiKeys : "TenantId, UserId"
    ApiKeys["auth.ApiKeys"] {
        uniqueidentifier TenantId PK, FK
        uniqueidentifier Id PK
        uniqueidentifier UserId FK
    }
    AuditEvents["auth.AuditEvents"] {
        bigint Id PK
    }
    Users ||--o{ CredentialTokens : "TenantId, UserId"
    CredentialTokens["auth.CredentialTokens"] {
        uniqueidentifier TenantId PK, FK
        uniqueidentifier UserId PK, FK
        int Purpose PK
    }
    Tenants ||--o{ EmailProofs : "TenantId"
    EmailProofs["auth.EmailProofs"] {
        uniqueidentifier TenantId PK, FK
        nvarchar Kind PK
        nvarchar Email PK
    }
    Users ||..o{ FederationIdentities : "TenantId, UserId"
    FederationIdentities["auth.FederationIdentities"] {
        uniqueidentifier TenantId PK, FK
        varchar ProviderHash PK
        varchar SubjectHash PK
        uniqueidentifier UserId FK
    }
    Tenants ||--o{ FederationRequests : "TenantId"
    FederationRequests["auth.FederationRequests"] {
        uniqueidentifier TenantId PK, FK
        varchar StateHash PK
    }
    Tenants ||--o{ GuestSessions : "TenantId"
    GuestSessions["auth.GuestSessions"] {
        uniqueidentifier TenantId PK, FK
        varchar TokenHash PK
    }
    PlatformAdmins ||..o{ Invitations : "AdminId"
    Tenants ||--o{ Invitations : "TenantId"
    Invitations["auth.Invitations"] {
        uniqueidentifier TenantId PK, FK
        uniqueidentifier Id PK
        uniqueidentifier AdminId FK
    }
    Tenants ||--o{ JwtSigningKeys : "TenantId"
    JwtSigningKeys["auth.JwtSigningKeys"] {
        uniqueidentifier TenantId PK, FK
        varchar Id PK
    }
    PlatformAdmins["auth.PlatformAdmins"] {
        uniqueidentifier Id PK
    }
    PlatformAdmins ||..o{ PlatformSessions : "AdminId"
    PlatformSessions["auth.PlatformSessions"] {
        varchar TokenHash PK
        uniqueidentifier AdminId FK
    }
    Tenants ||--o{ SamlReplays : "TenantId"
    SamlReplays["auth.SamlReplays"] {
        uniqueidentifier TenantId PK, FK
        varchar Digest PK
    }
    ScimConnections ||..o{ ScimConnectionEvents : "TenantId, Directory"
    ScimConnectionEvents["auth.ScimConnectionEvents"] {
        uniqueidentifier TenantId PK, FK
        bigint Sequence PK
        nvarchar Directory FK
    }
    Tenants ||--o{ ScimConnections : "TenantId"
    ScimConnections["auth.ScimConnections"] {
        uniqueidentifier TenantId PK, FK
        nvarchar Id PK
    }
    ScimConnections ||..o{ ScimCredentials : "TenantId, Directory"
    ScimCredentials["auth.ScimCredentials"] {
        uniqueidentifier TenantId PK, FK
        uniqueidentifier Id PK
        nvarchar Directory FK
    }
    Tenants ||--o{ ScimGroups : "TenantId"
    ScimGroups["auth.ScimGroups"] {
        uniqueidentifier TenantId PK, FK
        nvarchar Directory PK
        uniqueidentifier Id PK
    }
    ScimGroups ||--o{ ScimMembers : "TenantId, Directory, GroupId"
    ScimUsers ||--o{ ScimMembers : "TenantId, Directory, UserId"
    ScimMembers["auth.ScimMembers"] {
        uniqueidentifier TenantId PK, FK
        nvarchar Directory PK, FK
        uniqueidentifier GroupId PK, FK
        uniqueidentifier UserId PK, FK
    }
    ScimUsers |o..o{ ScimUsers : "TenantId, Directory, Manager"
    Users ||--o{ ScimUsers : "TenantId, UserId"
    ScimUsers["auth.ScimUsers"] {
        uniqueidentifier TenantId PK, FK
        nvarchar Directory PK, FK
        uniqueidentifier UserId PK, FK
        uniqueidentifier Manager FK
    }
    SecurityCounters["auth.SecurityCounters"] {
        varchar Scope PK
        varchar Bucket PK
    }
    Users ||..o{ Sessions : "TenantId, UserId"
    Sessions["auth.Sessions"] {
        uniqueidentifier TenantId PK, FK
        varchar TokenHash PK
        uniqueidentifier UserId FK
    }
    Users ||..o{ SocialAccounts : "TenantId, UserId"
    SocialAccounts["auth.SocialAccounts"] {
        uniqueidentifier TenantId PK, FK
        nvarchar Provider PK
        varchar SubjectHash PK
        uniqueidentifier UserId FK
    }
    Tenants ||--o{ SocialRequests : "TenantId"
    SocialRequests["auth.SocialRequests"] {
        uniqueidentifier TenantId PK, FK
        varchar StateHash PK
    }
    Tenants ||--o{ SsoProviders : "TenantId"
    SsoProviders["auth.SsoProviders"] {
        uniqueidentifier TenantId PK, FK
        nvarchar Id PK
    }
    PlatformAdmins ||..o{ TenantCreations : "AdminId"
    Tenants ||--o| TenantCreations : "TenantId"
    TenantCreations["auth.TenantCreations"] {
        uniqueidentifier TenantId PK, FK
        uniqueidentifier AdminId FK
    }
    Tenants["auth.Tenants"] {
        uniqueidentifier Id PK
    }
    Users ||--o| TwoFactorStates : "TenantId, UserId"
    TwoFactorStates["auth.TwoFactorStates"] {
        uniqueidentifier TenantId PK, FK
        uniqueidentifier UserId PK, FK
    }
    PlatformAdmins |o..o{ Users : "CreatedByPlatformAdminId"
    Tenants ||--o{ Users : "TenantId"
    Users["auth.Users"] {
        uniqueidentifier TenantId PK, FK
        uniqueidentifier Id PK
        uniqueidentifier CreatedByPlatformAdminId FK
    }
    MigrationHistory["auth.__EFMigrationsHistory"] {
        nvarchar MigrationId PK
    }
    Feedback["dbo.Feedback"] {
        bigint Id PK
    }
```
