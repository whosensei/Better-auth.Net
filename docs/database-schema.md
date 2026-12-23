# Better Auth .NET SQL Server schema

The [AuthDb model](../better-auth-dotnet/src/Auth.SqlServer/Migrations/AuthDbModelSnapshot.cs) maps 26 tables. The [35 migrations](../better-auth-dotnet/src/Auth.SqlServer/Migrations) through `20261222192257_SessionProfileVersion` also define audit storage and preserve defaults on added columns. EF tracks the migrations in `auth.__EFMigrationsHistory`. The [demo API](../auth-demo/api/Program.cs) owns `dbo.Feedback`.

These definitions describe a fresh database after migrations. They are grouped for lookup. Use the [host walkthrough](../better-auth-dotnet/docs/host-integration.md) to apply migrations in dependency order. Column order may differ in SQL Server.

| Table | Primary key |
| --- | --- |
| [auth.ApiKeys](#authapikeys) | `TenantId, Id` |
| [auth.AuditEvents](#authauditevents) | `Id` |
| [auth.CredentialTokens](#authcredentialtokens) | `TenantId, UserId, Purpose` |
| [auth.EmailProofs](#authemailproofs) | `TenantId, Kind, Email` |
| [auth.FederationIdentities](#authfederationidentities) | `TenantId, ProviderHash, SubjectHash` |
| [auth.FederationRequests](#authfederationrequests) | `TenantId, StateHash` |
| [auth.GuestSessions](#authguestsessions) | `TenantId, TokenHash` |
| [auth.Invitations](#authinvitations) | `TenantId, Id` |
| [auth.JwtSigningKeys](#authjwtsigningkeys) | `TenantId, Id` |
| [auth.PlatformAdmins](#authplatformadmins) | `Id` |
| [auth.PlatformSessions](#authplatformsessions) | `TokenHash` |
| [auth.SamlReplays](#authsamlreplays) | `TenantId, Digest` |
| [auth.ScimConnectionEvents](#authscimconnectionevents) | `TenantId, Sequence` |
| [auth.ScimConnections](#authscimconnections) | `TenantId, Id` |
| [auth.ScimCredentials](#authscimcredentials) | `TenantId, Id` |
| [auth.ScimGroups](#authscimgroups) | `TenantId, Directory, Id` |
| [auth.ScimMembers](#authscimmembers) | `TenantId, Directory, GroupId, UserId` |
| [auth.ScimUsers](#authscimusers) | `TenantId, Directory, UserId` |
| [auth.SecurityCounters](#authsecuritycounters) | `Scope, Bucket` |
| [auth.Sessions](#authsessions) | `TenantId, TokenHash` |
| [auth.SocialAccounts](#authsocialaccounts) | `TenantId, Provider, SubjectHash` |
| [auth.SocialRequests](#authsocialrequests) | `TenantId, StateHash` |
| [auth.SsoProviders](#authssoproviders) | `TenantId, Id` |
| [auth.TenantCreations](#authtenantcreations) | `TenantId` |
| [auth.Tenants](#authtenants) | `Id` |
| [auth.TwoFactorStates](#authtwofactorstates) | `TenantId, UserId` |
| [auth.Users](#authusers) | `TenantId, Id` |
| [auth.__EFMigrationsHistory](#auth__efmigrationshistory) | `MigrationId` |
| [dbo.Feedback](#dbofeedback) | `Id` |

## auth.ApiKeys

```sql
CREATE TABLE [auth].[ApiKeys] (
    [TenantId] uniqueidentifier NOT NULL,
    [Id] uniqueidentifier NOT NULL,
    [OrganizationId] uniqueidentifier NULL,
    [ConfigId] nvarchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL DEFAULT N'default',
    [UserId] uniqueidentifier NULL,
    [KeyHash] varchar(64) NOT NULL,
    [Start] nvarchar(40) NOT NULL,
    [Name] nvarchar(128) NOT NULL,
    [Permissions] nvarchar(max) NOT NULL,
    [Enabled] bit NOT NULL,
    [CreatedAt] datetimeoffset NOT NULL,
    [ExpiresAt] datetimeoffset NULL,
    [LastUsedAt] datetimeoffset NULL,
    [Metadata] nvarchar(2048) NULL,
    [LastRefillAt] datetimeoffset NULL,
    [Remaining] int NULL,
    [WindowStart] datetimeoffset NOT NULL,
    [Requests] int NOT NULL,
    [Version] rowversion NOT NULL,
    CONSTRAINT [PK_ApiKeys] PRIMARY KEY ([TenantId], [Id]),
    CONSTRAINT [CK_ApiKeys_Owner] CHECK (([UserId] IS NULL AND [OrganizationId] IS NOT NULL) OR ([UserId] IS NOT NULL AND [OrganizationId] IS NULL)),
    CONSTRAINT [FK_ApiKeys_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE NO ACTION,
    CONSTRAINT [FK_ApiKeys_Users_TenantId_UserId] FOREIGN KEY ([TenantId], [UserId]) REFERENCES [auth].[Users] ([TenantId], [Id]) ON DELETE CASCADE
);

CREATE UNIQUE INDEX [IX_ApiKeys_TenantId_KeyHash] ON [auth].[ApiKeys] ([TenantId], [KeyHash]);
CREATE INDEX [IX_ApiKeys_TenantId_OrganizationId_ConfigId] ON [auth].[ApiKeys] ([TenantId], [OrganizationId], [ConfigId]);
CREATE INDEX [IX_ApiKeys_TenantId_UserId_CreatedAt] ON [auth].[ApiKeys] ([TenantId], [UserId], [CreatedAt]);
```

## auth.AuditEvents

```sql
CREATE TABLE [auth].[AuditEvents] (
    Id bigint IDENTITY PRIMARY KEY,
    OccurredAt datetimeoffset NOT NULL,
    TenantId uniqueidentifier NULL,
    Tenant nvarchar(63) NULL,
    [Action] nvarchar(120) NOT NULL,
    Outcome varchar(16) NOT NULL,
    Status int NOT NULL,
    ErrorCode varchar(100) NULL,
    AdminId uniqueidentifier NULL,
    UserId uniqueidentifier NULL,
    ResourceId uniqueidentifier NULL,
    Provider varchar(64) NULL,
    Address varchar(64) NULL,
    Source varchar(10) NOT NULL,
    TraceId varchar(32) NOT NULL,
    Details nvarchar(3000) NULL,
    SessionIssued bit NOT NULL CONSTRAINT DF_Audit_SessionIssued DEFAULT (0)
);

CREATE INDEX IX_Audit_Tenant ON auth.AuditEvents(TenantId, OccurredAt DESC) INCLUDE (Outcome, UserId);
CREATE INDEX IX_Audit_Time ON auth.AuditEvents(OccurredAt DESC) INCLUDE (Outcome);
CREATE INDEX IX_Audit_User ON auth.AuditEvents(TenantId, UserId, Id DESC);
```

## auth.CredentialTokens

```sql
CREATE TABLE [auth].[CredentialTokens] (
    [TenantId] uniqueidentifier NOT NULL,
    [UserId] uniqueidentifier NOT NULL,
    [Purpose] int NOT NULL,
    [TokenHash] varchar(64) NOT NULL,
    [Recipient] nvarchar(254) NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    [CredentialVersion] uniqueidentifier NOT NULL,
    CONSTRAINT [PK_CredentialTokens] PRIMARY KEY ([TenantId], [UserId], [Purpose]),
    CONSTRAINT [FK_CredentialTokens_Users_TenantId_UserId] FOREIGN KEY ([TenantId], [UserId]) REFERENCES [auth].[Users] ([TenantId], [Id]) ON DELETE CASCADE
);

CREATE UNIQUE INDEX [IX_CredentialTokens_TenantId_TokenHash] ON [auth].[CredentialTokens] ([TenantId], [TokenHash]);
```

## auth.EmailProofs

```sql
CREATE TABLE [auth].[EmailProofs] (
    [TenantId] uniqueidentifier NOT NULL,
    [Email] nvarchar(254) NOT NULL,
    [Kind] nvarchar(32) NOT NULL,
    [ProtectedCode] nvarchar(max) NOT NULL,
    [OwnerId] uniqueidentifier NULL,
    [CredentialVersion] uniqueidentifier NULL,
    [IssuedAt] datetimeoffset NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    [Failures] int NOT NULL,
    [Version] rowversion NOT NULL,
    CONSTRAINT [PK_EmailProofs] PRIMARY KEY ([TenantId], [Kind], [Email]),
    CONSTRAINT [FK_EmailProofs_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_EmailProofs_TenantId_ExpiresAt] ON [auth].[EmailProofs] ([TenantId], [ExpiresAt]);
```

## auth.FederationIdentities

```sql
CREATE TABLE [auth].[FederationIdentities] (
    [TenantId] uniqueidentifier NOT NULL,
    [ProviderHash] varchar(64) NOT NULL,
    [SubjectHash] varchar(64) NOT NULL,
    [UserId] uniqueidentifier NOT NULL,
    CONSTRAINT [PK_FederationIdentities] PRIMARY KEY ([TenantId], [ProviderHash], [SubjectHash]),
    CONSTRAINT [FK_FederationIdentities_Users_TenantId_UserId] FOREIGN KEY ([TenantId], [UserId]) REFERENCES [auth].[Users] ([TenantId], [Id]) ON DELETE CASCADE
);

CREATE UNIQUE INDEX [IX_FederationIdentities_TenantId_ProviderHash_UserId] ON [auth].[FederationIdentities] ([TenantId], [ProviderHash], [UserId]);
CREATE INDEX [IX_FederationIdentities_TenantId_UserId] ON [auth].[FederationIdentities] ([TenantId], [UserId]);
```

## auth.FederationRequests

```sql
CREATE TABLE [auth].[FederationRequests] (
    [TenantId] uniqueidentifier NOT NULL,
    [StateHash] varchar(64) NOT NULL,
    [ProviderHash] varchar(64) NOT NULL,
    [Nonce] varchar(64) NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    CONSTRAINT [PK_FederationRequests] PRIMARY KEY ([TenantId], [StateHash]),
    CONSTRAINT [FK_FederationRequests_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_FederationRequests_TenantId_ExpiresAt] ON [auth].[FederationRequests] ([TenantId], [ExpiresAt]);
```

## auth.GuestSessions

```sql
CREATE TABLE [auth].[GuestSessions] (
    [TenantId] uniqueidentifier NOT NULL,
    [TokenHash] varchar(64) NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    CONSTRAINT [PK_GuestSessions] PRIMARY KEY ([TenantId], [TokenHash]),
    CONSTRAINT [FK_GuestSessions_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_GuestSessions_TenantId_ExpiresAt] ON [auth].[GuestSessions] ([TenantId], [ExpiresAt]);
```

## auth.Invitations

```sql
CREATE TABLE [auth].[Invitations] (
    [TenantId] uniqueidentifier NOT NULL,
    [Id] uniqueidentifier NOT NULL,
    [AdminId] uniqueidentifier NOT NULL,
    [Email] nvarchar(254) COLLATE Latin1_General_100_CI_AS NOT NULL,
    [ExternalType] nvarchar(64) NULL,
    [TokenHash] varchar(64) NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    [AcceptedAt] datetimeoffset NULL,
    [RevokedAt] datetimeoffset NULL,
    [Version] rowversion NOT NULL,
    CONSTRAINT [PK_Invitations] PRIMARY KEY ([TenantId], [Id]),
    CONSTRAINT [FK_Invitations_PlatformAdmins_AdminId] FOREIGN KEY ([AdminId]) REFERENCES [auth].[PlatformAdmins] ([Id]) ON DELETE NO ACTION,
    CONSTRAINT [FK_Invitations_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE NO ACTION
);

CREATE INDEX [IX_Invitations_AdminId] ON [auth].[Invitations] ([AdminId]);
CREATE UNIQUE INDEX [IX_Invitations_TenantId_Email] ON [auth].[Invitations] ([TenantId], [Email]) WHERE [AcceptedAt] IS NULL AND [RevokedAt] IS NULL;
CREATE UNIQUE INDEX [IX_Invitations_TenantId_TokenHash] ON [auth].[Invitations] ([TenantId], [TokenHash]);
```

## auth.JwtSigningKeys

```sql
CREATE TABLE [auth].[JwtSigningKeys] (
    [TenantId] uniqueidentifier NOT NULL,
    [Id] varchar(64) NOT NULL,
    [Algorithm] varchar(16) NOT NULL,
    [PublicJwk] nvarchar(max) NOT NULL,
    [ProtectedPrivateKey] nvarchar(max) NOT NULL,
    [CreatedAt] datetimeoffset NOT NULL,
    [RotateAt] datetimeoffset NOT NULL,
    [RetireAt] datetimeoffset NOT NULL,
    CONSTRAINT [PK_JwtSigningKeys] PRIMARY KEY ([TenantId], [Id]),
    CONSTRAINT [FK_JwtSigningKeys_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_JwtSigningKeys_TenantId_Algorithm_RotateAt] ON [auth].[JwtSigningKeys] ([TenantId], [Algorithm], [RotateAt]);
```

## auth.PlatformAdmins

```sql
CREATE TABLE [auth].[PlatformAdmins] (
    [Id] uniqueidentifier NOT NULL,
    [Email] nvarchar(254) NOT NULL,
    [PasswordChangedAt] datetimeoffset NOT NULL DEFAULT (SYSUTCDATETIME()),
    [PasswordHash] nvarchar(max) NOT NULL,
    CONSTRAINT [PK_PlatformAdmins] PRIMARY KEY ([Id])
);

CREATE UNIQUE INDEX [IX_PlatformAdmins_Email] ON [auth].[PlatformAdmins] ([Email]);
```

## auth.PlatformSessions

```sql
CREATE TABLE [auth].[PlatformSessions] (
    [TokenHash] varchar(64) NOT NULL,
    [AdminId] uniqueidentifier NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    CONSTRAINT [PK_PlatformSessions] PRIMARY KEY ([TokenHash]),
    CONSTRAINT [FK_PlatformSessions_PlatformAdmins_AdminId] FOREIGN KEY ([AdminId]) REFERENCES [auth].[PlatformAdmins] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_PlatformSessions_AdminId] ON [auth].[PlatformSessions] ([AdminId]);
```

## auth.SamlReplays

```sql
CREATE TABLE [auth].[SamlReplays] (
    [TenantId] uniqueidentifier NOT NULL,
    [Digest] varchar(64) NOT NULL,
    [Expires] datetimeoffset NOT NULL,
    CONSTRAINT [PK_SamlReplays] PRIMARY KEY ([TenantId], [Digest]),
    CONSTRAINT [FK_SamlReplays_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_SamlReplays_TenantId_Expires] ON [auth].[SamlReplays] ([TenantId], [Expires]);
```

## auth.ScimConnectionEvents

```sql
CREATE TABLE [auth].[ScimConnectionEvents] (
    [TenantId] uniqueidentifier NOT NULL,
    [Sequence] bigint NOT NULL IDENTITY,
    [Directory] nvarchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [Actor] uniqueidentifier NOT NULL,
    [Credential] uniqueidentifier NULL,
    [Action] nvarchar(32) NOT NULL,
    [Created] datetimeoffset NOT NULL,
    CONSTRAINT [PK_ScimConnectionEvents] PRIMARY KEY ([TenantId], [Sequence]),
    CONSTRAINT [FK_ScimConnectionEvents_ScimConnections_TenantId_Directory] FOREIGN KEY ([TenantId], [Directory]) REFERENCES [auth].[ScimConnections] ([TenantId], [Id]) ON DELETE NO ACTION
);

CREATE INDEX [IX_ScimConnectionEvents_TenantId_Directory_Sequence] ON [auth].[ScimConnectionEvents] ([TenantId], [Directory], [Sequence]);
```

## auth.ScimConnections

```sql
CREATE TABLE [auth].[ScimConnections] (
    [TenantId] uniqueidentifier NOT NULL,
    [Id] nvarchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [RequestId] uniqueidentifier NOT NULL,
    [Name] nvarchar(128) NOT NULL,
    [Domain] nvarchar(253) NOT NULL,
    [Created] datetimeoffset NOT NULL,
    [Disabled] datetimeoffset NULL,
    [Completed] datetimeoffset NULL,
    CONSTRAINT [PK_ScimConnections] PRIMARY KEY ([TenantId], [Id]),
    CONSTRAINT [CK_ScimConnections_Complete] CHECK ([Completed] IS NULL OR [Disabled] IS NOT NULL),
    CONSTRAINT [FK_ScimConnections_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE NO ACTION
);

CREATE UNIQUE INDEX [IX_ScimConnections_TenantId_RequestId] ON [auth].[ScimConnections] ([TenantId], [RequestId]);
```

## auth.ScimCredentials

```sql
CREATE TABLE [auth].[ScimCredentials] (
    [TenantId] uniqueidentifier NOT NULL,
    [Id] uniqueidentifier NOT NULL,
    [Directory] nvarchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [Digest] varchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [Scopes] varchar(128) NOT NULL,
    [Created] datetimeoffset NOT NULL,
    [Expires] datetimeoffset NOT NULL,
    [Revoked] datetimeoffset NULL,
    [LastUsed] datetimeoffset NULL,
    CONSTRAINT [PK_ScimCredentials] PRIMARY KEY ([TenantId], [Id]),
    CONSTRAINT [CK_ScimCredentials_Expiry] CHECK ([Expires] > [Created]),
    CONSTRAINT [FK_ScimCredentials_ScimConnections_TenantId_Directory] FOREIGN KEY ([TenantId], [Directory]) REFERENCES [auth].[ScimConnections] ([TenantId], [Id]) ON DELETE NO ACTION
);

CREATE UNIQUE INDEX [IX_ScimCredentials_TenantId_Digest] ON [auth].[ScimCredentials] ([TenantId], [Digest]);
CREATE INDEX [IX_ScimCredentials_TenantId_Directory_Expires] ON [auth].[ScimCredentials] ([TenantId], [Directory], [Expires]);
```

## auth.ScimGroups

```sql
CREATE TABLE [auth].[ScimGroups] (
    [TenantId] uniqueidentifier NOT NULL,
    [Directory] nvarchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [Id] uniqueidentifier NOT NULL,
    [DisplayName] nvarchar(200) NOT NULL,
    [ExternalId] nvarchar(256) COLLATE Latin1_General_100_BIN2 NULL,
    [Created] datetimeoffset NOT NULL,
    [Modified] datetimeoffset NOT NULL,
    [Version] rowversion NOT NULL,
    CONSTRAINT [PK_ScimGroups] PRIMARY KEY ([TenantId], [Directory], [Id]),
    CONSTRAINT [FK_ScimGroups_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE NO ACTION
);

CREATE UNIQUE INDEX [IX_ScimGroups_TenantId_Directory_DisplayName] ON [auth].[ScimGroups] ([TenantId], [Directory], [DisplayName]);
CREATE UNIQUE INDEX [IX_ScimGroups_TenantId_Directory_ExternalId] ON [auth].[ScimGroups] ([TenantId], [Directory], [ExternalId]) WHERE [ExternalId] IS NOT NULL;
```

## auth.ScimMembers

```sql
CREATE TABLE [auth].[ScimMembers] (
    [TenantId] uniqueidentifier NOT NULL,
    [Directory] nvarchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [GroupId] uniqueidentifier NOT NULL,
    [UserId] uniqueidentifier NOT NULL,
    CONSTRAINT [PK_ScimMembers] PRIMARY KEY ([TenantId], [Directory], [GroupId], [UserId]),
    CONSTRAINT [FK_ScimMembers_ScimGroups_TenantId_Directory_GroupId] FOREIGN KEY ([TenantId], [Directory], [GroupId]) REFERENCES [auth].[ScimGroups] ([TenantId], [Directory], [Id]) ON DELETE CASCADE,
    CONSTRAINT [FK_ScimMembers_ScimUsers_TenantId_Directory_UserId] FOREIGN KEY ([TenantId], [Directory], [UserId]) REFERENCES [auth].[ScimUsers] ([TenantId], [Directory], [UserId]) ON DELETE CASCADE
);

CREATE INDEX [IX_ScimMembers_TenantId_Directory_UserId] ON [auth].[ScimMembers] ([TenantId], [Directory], [UserId]);
```

## auth.ScimUsers

```sql
CREATE TABLE [auth].[ScimUsers] (
    [TenantId] uniqueidentifier NOT NULL,
    [Directory] nvarchar(64) COLLATE Latin1_General_100_BIN2 NOT NULL,
    [UserId] uniqueidentifier NOT NULL,
    [Deleted] bit NOT NULL DEFAULT CAST(0 AS bit),
    [ManagesProfile] bit NOT NULL DEFAULT CAST(0 AS bit),
    [CreatedAccount] bit NOT NULL DEFAULT CAST(0 AS bit),
    [Email] nvarchar(254) COLLATE Latin1_General_100_CI_AS NOT NULL DEFAULT N'',
    [DisplayName] nvarchar(200) NOT NULL DEFAULT N'',
    [ExternalId] nvarchar(256) COLLATE Latin1_General_100_BIN2 NULL,
    [EmployeeNumber] nvarchar(256) NULL,
    [CostCenter] nvarchar(256) NULL,
    [Organization] nvarchar(256) NULL,
    [Division] nvarchar(256) NULL,
    [Department] nvarchar(256) NULL,
    [GivenName] nvarchar(256) NULL,
    [FamilyName] nvarchar(256) NULL,
    [AttributesJson] nvarchar(max) NULL,
    [Title] nvarchar(256) NULL,
    [UserType] nvarchar(256) NULL,
    [Locale] nvarchar(256) NULL,
    [PreferredLanguage] nvarchar(256) NULL,
    [Timezone] nvarchar(256) NULL,
    [Manager] uniqueidentifier NULL,
    [Active] bit NOT NULL,
    [Created] datetimeoffset NOT NULL,
    [Modified] datetimeoffset NOT NULL,
    [Version] rowversion NOT NULL,
    CONSTRAINT [PK_ScimUsers] PRIMARY KEY ([TenantId], [Directory], [UserId]),
    CONSTRAINT [CK_ScimUsers_DeletedInactive] CHECK ([Deleted] = 0 OR [Active] = 0),
    CONSTRAINT [FK_ScimUsers_ScimUsers_TenantId_Directory_Manager] FOREIGN KEY ([TenantId], [Directory], [Manager]) REFERENCES [auth].[ScimUsers] ([TenantId], [Directory], [UserId]) ON DELETE NO ACTION,
    CONSTRAINT [FK_ScimUsers_Users_TenantId_UserId] FOREIGN KEY ([TenantId], [UserId]) REFERENCES [auth].[Users] ([TenantId], [Id]) ON DELETE CASCADE
);

CREATE UNIQUE INDEX [IX_ScimUsers_TenantId_Directory_Email] ON [auth].[ScimUsers] ([TenantId], [Directory], [Email]);
CREATE UNIQUE INDEX [IX_ScimUsers_TenantId_Directory_ExternalId] ON [auth].[ScimUsers] ([TenantId], [Directory], [ExternalId]) WHERE [ExternalId] IS NOT NULL;
CREATE INDEX [IX_ScimUsers_TenantId_Directory_Manager] ON [auth].[ScimUsers] ([TenantId], [Directory], [Manager]);
CREATE UNIQUE INDEX [IX_ScimUsers_TenantId_UserId] ON [auth].[ScimUsers] ([TenantId], [UserId]) WHERE [ManagesProfile] = 1;
```

## auth.SecurityCounters

```sql
CREATE TABLE [auth].[SecurityCounters] (
    [Scope] varchar(40) NOT NULL,
    [Bucket] varchar(64) NOT NULL,
    [Attempts] int NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    [Generation] uniqueidentifier NOT NULL,
    CONSTRAINT [PK_SecurityCounters] PRIMARY KEY ([Scope], [Bucket])
);

CREATE INDEX [IX_SecurityCounters_Scope_ExpiresAt] ON [auth].[SecurityCounters] ([Scope], [ExpiresAt]);
```

## auth.Sessions

```sql
CREATE TABLE [auth].[Sessions] (
    [TenantId] uniqueidentifier NOT NULL,
    [TokenHash] varchar(64) NOT NULL,
    [PlatformSessionHash] varchar(64) NULL,
    [ImpersonatedBy] uniqueidentifier NULL,
    [Id] uniqueidentifier NOT NULL DEFAULT (NEWID()),
    [CreatedAt] datetimeoffset NULL,
    [LastSeenAt] datetimeoffset NULL,
    [UserAgent] nvarchar(512) NULL,
    [RefreshExpiresAt] datetimeoffset NULL,
    [RefreshTokenHash] varchar(64) NULL,
    [Directory] nvarchar(64) COLLATE Latin1_General_100_BIN2 NULL,
    [SamlIndexHash] nvarchar(64) NULL,
    [SocialProvider] nvarchar(64) NULL,
    [TransientCookie] bit NOT NULL DEFAULT CAST(0 AS bit),
    [TwoFactorVerified] bit NOT NULL DEFAULT CAST(0 AS bit),
    [CredentialVersion] uniqueidentifier NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    [UserId] uniqueidentifier NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    CONSTRAINT [PK_Sessions] PRIMARY KEY ([TenantId], [TokenHash]),
    CONSTRAINT [FK_Sessions_Users_TenantId_UserId] FOREIGN KEY ([TenantId], [UserId]) REFERENCES [auth].[Users] ([TenantId], [Id]) ON DELETE CASCADE
);

CREATE UNIQUE INDEX [IX_Sessions_TenantId_Id] ON [auth].[Sessions] ([TenantId], [Id]);
CREATE UNIQUE INDEX [IX_Sessions_TenantId_PlatformSessionHash] ON [auth].[Sessions] ([TenantId], [PlatformSessionHash]) WHERE [PlatformSessionHash] IS NOT NULL;
CREATE UNIQUE INDEX [IX_Sessions_TenantId_RefreshTokenHash] ON [auth].[Sessions] ([TenantId], [RefreshTokenHash]) WHERE [RefreshTokenHash] IS NOT NULL;
CREATE INDEX [IX_Sessions_TenantId_UserId] ON [auth].[Sessions] ([TenantId], [UserId]);
```

## auth.SocialAccounts

```sql
CREATE TABLE [auth].[SocialAccounts] (
    [TenantId] uniqueidentifier NOT NULL,
    [Provider] nvarchar(64) NOT NULL,
    [SubjectHash] varchar(64) NOT NULL,
    [AccountId] uniqueidentifier NOT NULL DEFAULT (NEWID()),
    [LinkedAt] datetimeoffset NULL,
    [ProtectedGrant] nvarchar(max) NULL,
    [UserId] uniqueidentifier NOT NULL,
    CONSTRAINT [PK_SocialAccounts] PRIMARY KEY ([TenantId], [Provider], [SubjectHash]),
    CONSTRAINT [FK_SocialAccounts_Users_TenantId_UserId] FOREIGN KEY ([TenantId], [UserId]) REFERENCES [auth].[Users] ([TenantId], [Id]) ON DELETE CASCADE
);

CREATE UNIQUE INDEX [IX_SocialAccounts_TenantId_AccountId] ON [auth].[SocialAccounts] ([TenantId], [AccountId]);
CREATE UNIQUE INDEX [IX_SocialAccounts_TenantId_UserId_Provider] ON [auth].[SocialAccounts] ([TenantId], [UserId], [Provider]);
```

## auth.SocialRequests

```sql
CREATE TABLE [auth].[SocialRequests] (
    [TenantId] uniqueidentifier NOT NULL,
    [StateHash] varchar(64) NOT NULL,
    [ProtectedGrant] nvarchar(max) NULL,
    [Provider] nvarchar(64) NOT NULL,
    [ConfigurationHash] nvarchar(64) NOT NULL,
    [Nonce] nvarchar(64) NOT NULL,
    [InvitationHash] varchar(64) NULL,
    [LinkSessionId] uniqueidentifier NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    [SubjectHash] varchar(64) NULL,
    [Email] nvarchar(254) NULL,
    [Name] nvarchar(200) NULL,
    CONSTRAINT [PK_SocialRequests] PRIMARY KEY ([TenantId], [StateHash]),
    CONSTRAINT [FK_SocialRequests_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_SocialRequests_TenantId_ExpiresAt] ON [auth].[SocialRequests] ([TenantId], [ExpiresAt]);
```

## auth.SsoProviders

```sql
CREATE TABLE [auth].[SsoProviders] (
    [TenantId] uniqueidentifier NOT NULL,
    [Id] nvarchar(44) NOT NULL,
    [Domain] nvarchar(253) NOT NULL,
    [ProtectedSettings] nvarchar(max) NOT NULL,
    [Challenge] varchar(64) NOT NULL,
    [Deadline] datetimeoffset NOT NULL,
    [Verified] bit NOT NULL,
    CONSTRAINT [PK_SsoProviders] PRIMARY KEY ([TenantId], [Id]),
    CONSTRAINT [FK_SsoProviders_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE CASCADE
);

CREATE INDEX [IX_SsoProviders_TenantId_Domain] ON [auth].[SsoProviders] ([TenantId], [Domain]);
```

## auth.TenantCreations

```sql
CREATE TABLE [auth].[TenantCreations] (
    [TenantId] uniqueidentifier NOT NULL,
    [AdminId] uniqueidentifier NOT NULL,
    [CreatedAt] datetimeoffset NOT NULL,
    CONSTRAINT [PK_TenantCreations] PRIMARY KEY ([TenantId]),
    CONSTRAINT [FK_TenantCreations_PlatformAdmins_AdminId] FOREIGN KEY ([AdminId]) REFERENCES [auth].[PlatformAdmins] ([Id]) ON DELETE NO ACTION,
    CONSTRAINT [FK_TenantCreations_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE NO ACTION
);

CREATE INDEX [IX_TenantCreations_AdminId] ON [auth].[TenantCreations] ([AdminId]);
```

## auth.Tenants

```sql
CREATE TABLE [auth].[Tenants] (
    [Id] uniqueidentifier NOT NULL,
    [Slug] nvarchar(63) NOT NULL,
    [Active] bit NOT NULL,
    [AllowRegistration] bit NOT NULL,
    [InvitationOnly] bit NOT NULL DEFAULT CAST(0 AS bit),
    [GenericOAuthEnabled] bit NULL,
    [GoogleEnabled] bit NULL,
    [MicrosoftEnabled] bit NULL,
    [RequireMfa] bit NULL,
    [AllowTotp] bit NULL,
    [AllowEmailOtp] bit NULL,
    [RequestLimit] int NULL,
    [SensitiveRequestLimit] int NULL,
    [DeliveryLimit] int NULL,
    [RequestWindowSeconds] int NULL,
    [CheckPwnedPasswords] bit NULL,
    [SessionLifetimeMinutes] int NULL,
    [MaximumSessionMinutes] int NULL,
    [SlidingExpiration] bit NULL,
    [RenewalIntervalMinutes] int NULL,
    [AccessTokenMinutes] int NULL,
    [TrustedDeviceMinutes] int NULL,
    [AllowRecoveryCodes] bit NULL,
    [PasswordLifetimeSeconds] int NULL,
    [FailureLimit] int NOT NULL DEFAULT 5,
    [FailureWindowMinutes] int NOT NULL DEFAULT 10,
    [LockDurationMinutes] int NOT NULL DEFAULT 15,
    [Version] rowversion NOT NULL,
    [AllowPassword] bit NOT NULL,
    CONSTRAINT [PK_Tenants] PRIMARY KEY ([Id])
);

CREATE UNIQUE INDEX [IX_Tenants_Slug] ON [auth].[Tenants] ([Slug]);
```

## auth.TwoFactorStates

```sql
CREATE TABLE [auth].[TwoFactorStates] (
    [TenantId] uniqueidentifier NOT NULL,
    [UserId] uniqueidentifier NOT NULL,
    [ProtectedSecret] nvarchar(max) NULL,
    [LastAcceptedStep] bigint NOT NULL,
    [SourceSessionId] uniqueidentifier NULL,
    [ChallengeFailures] int NOT NULL DEFAULT 0,
    [ProtectedRecoveryCodes] nvarchar(max) NOT NULL DEFAULT N'[]',
    [RecoveryHashes] nvarchar(max) NOT NULL,
    [ChallengeHash] varchar(64) NULL,
    [UsernameRememberMe] bit NULL,
    [UsernameCallback] nvarchar(2048) NULL,
    [SamlIndexHash] nvarchar(64) NULL,
    [SocialProvider] nvarchar(64) NULL,
    [Operation] nvarchar(32) NULL,
    [CredentialVersion] uniqueidentifier NOT NULL,
    [ExpiresAt] datetimeoffset NOT NULL,
    [ProtectedEmailCode] nvarchar(max) NULL,
    [LastSentAt] datetimeoffset NULL,
    [FailedAttempts] int NOT NULL,
    [LockedUntil] datetimeoffset NULL,
    [Version] rowversion NOT NULL,
    CONSTRAINT [PK_TwoFactorStates] PRIMARY KEY ([TenantId], [UserId]),
    CONSTRAINT [FK_TwoFactorStates_Users_TenantId_UserId] FOREIGN KEY ([TenantId], [UserId]) REFERENCES [auth].[Users] ([TenantId], [Id]) ON DELETE CASCADE
);

CREATE UNIQUE INDEX [IX_TwoFactorStates_TenantId_ChallengeHash] ON [auth].[TwoFactorStates] ([TenantId], [ChallengeHash]) WHERE [ChallengeHash] IS NOT NULL;
```

## auth.Users

```sql
CREATE TABLE [auth].[Users] (
    [TenantId] uniqueidentifier NOT NULL,
    [Id] uniqueidentifier NOT NULL,
    [ProfileVersion] rowversion NOT NULL,
    [Email] nvarchar(254) COLLATE Latin1_General_100_CI_AS NOT NULL,
    [SuspendedUntil] datetimeoffset NULL,
    [SuspensionReason] nvarchar(500) NULL,
    [TwoFactorEnabled] bit NOT NULL DEFAULT CAST(0 AS bit),
    [DeviceTrustVersion] uniqueidentifier NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    [Username] nvarchar(256) COLLATE Latin1_General_100_BIN2 NULL,
    [DisplayUsername] nvarchar(256) NULL,
    [PhoneNumber] nvarchar(16) NULL,
    [EmailVerified] bit NOT NULL DEFAULT CAST(0 AS bit),
    [CredentialVersion] uniqueidentifier NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    [Image] nvarchar(2048) NULL,
    [Name] nvarchar(200) NOT NULL,
    [PasswordChangedAt] datetimeoffset NOT NULL DEFAULT (SYSUTCDATETIME()),
    [PasswordHash] nvarchar(max) NOT NULL,
    [CreatedByPlatformAdminId] uniqueidentifier NULL,
    [IsExternal] bit NOT NULL,
    [ExternalType] nvarchar(64) NULL,
    CONSTRAINT [PK_Users] PRIMARY KEY ([TenantId], [Id]),
    CONSTRAINT [FK_Users_PlatformAdmins_CreatedByPlatformAdminId] FOREIGN KEY ([CreatedByPlatformAdminId]) REFERENCES [auth].[PlatformAdmins] ([Id]) ON DELETE NO ACTION,
    CONSTRAINT [FK_Users_Tenants_TenantId] FOREIGN KEY ([TenantId]) REFERENCES [auth].[Tenants] ([Id]) ON DELETE NO ACTION
);

CREATE INDEX [IX_Users_CreatedByPlatformAdminId] ON [auth].[Users] ([CreatedByPlatformAdminId]);
CREATE UNIQUE INDEX [IX_Users_TenantId_Email] ON [auth].[Users] ([TenantId], [Email]);
CREATE UNIQUE INDEX [IX_Users_TenantId_PhoneNumber] ON [auth].[Users] ([TenantId], [PhoneNumber]) WHERE [PhoneNumber] IS NOT NULL;
CREATE UNIQUE INDEX [IX_Users_TenantId_Username] ON [auth].[Users] ([TenantId], [Username]) WHERE [Username] IS NOT NULL;
```

## auth.__EFMigrationsHistory

```sql
CREATE TABLE [auth].[__EFMigrationsHistory] (
    [MigrationId] nvarchar(150) NOT NULL,
    [ProductVersion] nvarchar(32) NOT NULL,
    CONSTRAINT [PK___EFMigrationsHistory] PRIMARY KEY ([MigrationId])
);
```

## dbo.Feedback

```sql
CREATE TABLE [dbo].[Feedback] (
    [Id] bigint IDENTITY PRIMARY KEY,
    [TenantId] uniqueidentifier NOT NULL,
    [Rating] int NOT NULL
);
```
