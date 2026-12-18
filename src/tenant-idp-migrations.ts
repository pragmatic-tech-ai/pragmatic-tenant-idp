import { SqlMigration, SqlMigrationModule } from '@pragmatic-tech-ai/pragmatic-realm-adapters';

/** The schema history of the realm sign-in service's own tables: one module per store, frozen literal SQL per step. */
export class IdpClientMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_clients (realm_id text NOT NULL, client_id text NOT NULL, redirect_uris jsonb NOT NULL, post_logout_redirect_uris jsonb NOT NULL, secret_hash text NOT NULL, updated_at timestamptz NOT NULL, PRIMARY KEY (realm_id, client_id))',
    ]);

    /** `plexus` became a seeded client (E.s S1): a row registered under that id before is dropped (it could never be
     *  found, listed or removed again). */
    private static readonly V2 = new SqlMigration(2, [
        "DELETE FROM tenant_idp_clients WHERE client_id = 'plexus'",
    ]);

    /** Service accounts (lane B1): a client kind, its registered public JWKs, and whether it may obtain tokens. */
    private static readonly V3 = new SqlMigration(3, [
        "ALTER TABLE tenant_idp_clients ADD COLUMN kind text NOT NULL DEFAULT 'confidential'",
        'ALTER TABLE tenant_idp_clients ADD COLUMN jwks jsonb',
        'ALTER TABLE tenant_idp_clients ADD COLUMN enabled boolean NOT NULL DEFAULT true',
    ]);

    public readonly Name = 'tenant_idp.clients';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpClientMigrations.V1, IdpClientMigrations.V2, IdpClientMigrations.V3];
    }
}

export class IdpRealmCatalogueMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_realms (realm_id text PRIMARY KEY, display_name text NOT NULL, created_at timestamptz NOT NULL)',
    ]);

    public readonly Name = 'tenant_idp.realms';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpRealmCatalogueMigrations.V1];
    }
}

/** The runtime-authored configuration documents of realms (sources set through the admin API, no restart): one document
 *  per realm, the same options object a configuration file carries, so a restart rebuilds each realm's sources. */
export class IdpRealmConfigurationMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_realm_configurations (realm_id text PRIMARY KEY, document jsonb NOT NULL, updated_at timestamptz NOT NULL)',
    ]);

    public readonly Name = 'tenant_idp.realm_configurations';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpRealmConfigurationMigrations.V1];
    }
}

export class IdpAccountProfileMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_account_profiles (realm_id text NOT NULL, account_id text NOT NULL, display_name text NOT NULL, credentials_changed_at timestamptz, PRIMARY KEY (realm_id, account_id))',
    ]);

    public readonly Name = 'tenant_idp.account_profiles';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpAccountProfileMigrations.V1];
    }
}

export class IdpFederatedAccountMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_federated_accounts (realm_id text NOT NULL, source text NOT NULL, subject text NOT NULL, account_id text NOT NULL, email text NOT NULL, display_name text NOT NULL, created_at timestamptz NOT NULL, last_sign_in_at timestamptz NOT NULL, disabled boolean NOT NULL DEFAULT false, PRIMARY KEY (realm_id, source, subject))',
        'CREATE UNIQUE INDEX tenant_idp_federated_accounts_account ON tenant_idp_federated_accounts (realm_id, account_id)',
    ]);

    public readonly Name = 'tenant_idp.federated_accounts';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpFederatedAccountMigrations.V1];
    }
}

export class IdpAuthorizationCodeMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_authorization_codes (code_hash text PRIMARY KEY, realm_id text NOT NULL, grant_facts jsonb NOT NULL, expires_at timestamptz NOT NULL, used_at timestamptz, family_id text)',
        'CREATE INDEX tenant_idp_authorization_codes_expires ON tenant_idp_authorization_codes (expires_at)',
    ]);

    public readonly Name = 'tenant_idp.authorization_codes';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpAuthorizationCodeMigrations.V1];
    }
}

export class IdpSsoSessionMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_sso_sessions (id_hash text PRIMARY KEY, realm_id text NOT NULL, account_id text NOT NULL, sign_in jsonb NOT NULL, expires_at timestamptz NOT NULL)',
        'CREATE INDEX tenant_idp_sso_sessions_account ON tenant_idp_sso_sessions (realm_id, account_id)',
        'CREATE INDEX tenant_idp_sso_sessions_expires ON tenant_idp_sso_sessions (expires_at)',
    ]);

    public readonly Name = 'tenant_idp.sso_sessions';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpSsoSessionMigrations.V1];
    }
}

export class IdpRefreshTokenMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_refresh_tokens (token_hash text PRIMARY KEY, family_id text NOT NULL, realm_id text NOT NULL, client_id text NOT NULL, account_id text NOT NULL, sso_id_hash text, sign_in jsonb NOT NULL, issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, family_expires_at timestamptz NOT NULL, used_at timestamptz, revoked_at timestamptz)',
        'CREATE INDEX tenant_idp_refresh_tokens_family ON tenant_idp_refresh_tokens (family_id)',
        'CREATE INDEX tenant_idp_refresh_tokens_account ON tenant_idp_refresh_tokens (realm_id, account_id)',
        'CREATE INDEX tenant_idp_refresh_tokens_sso ON tenant_idp_refresh_tokens (sso_id_hash)',
        'CREATE INDEX tenant_idp_refresh_tokens_expires ON tenant_idp_refresh_tokens (family_expires_at)',
    ]);

    /** The refresh tokens of a confidential client once registered as `plexus` end: the seeded public client must never
     *  redeem a token issued to a secret-holding client (E.s S1). */
    private static readonly V2 = new SqlMigration(2, [
        "UPDATE tenant_idp_refresh_tokens SET revoked_at = now() WHERE client_id = 'plexus' AND revoked_at IS NULL",
    ]);

    public readonly Name = 'tenant_idp.refresh_tokens';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpRefreshTokenMigrations.V1, IdpRefreshTokenMigrations.V2];
    }
}

/** The one-shot replay guard for service-account client assertions: a jti is kept only until its own `exp` (B1). */
export class AssertionJtiMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_assertion_jtis (realm_id text NOT NULL, jti text NOT NULL, expires_at timestamptz NOT NULL, PRIMARY KEY (realm_id, jti))',
        'CREATE INDEX tenant_idp_assertion_jtis_expires ON tenant_idp_assertion_jtis (expires_at)',
    ]);

    public readonly Name = 'tenant_idp.assertion_jtis';

    public Migrations(): readonly SqlMigration[]
    {
        return [AssertionJtiMigrations.V1];
    }
}

/** A realm's local groups and their member accounts (federated-parent IdP): a group is an opaque path string
 *  (`/operators`), membership is by realm account id (a local account's principal id), and a member's group paths are
 *  emitted in the realm's `groups` claim. Members are deleted with their group (no orphan rows). */
export class IdpRealmGroupMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_groups (realm_id text NOT NULL, group_path text NOT NULL, created_at timestamptz NOT NULL, PRIMARY KEY (realm_id, group_path))',
        'CREATE TABLE tenant_idp_group_members (realm_id text NOT NULL, group_path text NOT NULL, account_id text NOT NULL, created_at timestamptz NOT NULL, PRIMARY KEY (realm_id, group_path, account_id))',
        'CREATE INDEX tenant_idp_group_members_account ON tenant_idp_group_members (realm_id, account_id)',
    ]);

    public readonly Name = 'tenant_idp.groups';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpRealmGroupMigrations.V1];
    }
}

/** Realms whose configuration secrets moved from the service's own sealed store into the realm secrets home (2.5). */
export class IdpRealmSecretsImportMigrations extends SqlMigrationModule
{
    private static readonly V1 = new SqlMigration(1, [
        'CREATE TABLE tenant_idp_realm_secrets_imports (realm_id text PRIMARY KEY, moved integer NOT NULL, completed_at timestamptz NOT NULL)',
    ]);

    public readonly Name = 'tenant_idp.realm_secrets_imports';

    public Migrations(): readonly SqlMigration[]
    {
        return [IdpRealmSecretsImportMigrations.V1];
    }
}
