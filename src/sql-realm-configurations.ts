import type { ISqlSession } from '@pragmatic-tech-ai/todl';
import { SqlMigrationRunner } from '@pragmatic-tech-ai/pragmatic-realm-adapters';
import { SqlJson } from './sql-json.js';
import { IdpRealmConfigurationMigrations } from './tenant-idp-migrations.js';

/**
 * The runtime-authored configuration documents of realms: the sources an admin set live through the admin API, one
 * document per realm. The document is the realm's options object (`{ options: { <source>: { ... } } }`), the same shape
 * a configuration file carries, so a restart rebuilds the realm's sources from it. The secret values a document names
 * live in the realm's secrets store (a `secret:realm/<name>` reference), never here: the document carries references
 * only.
 */
export class SqlRealmConfigurations
{
    private static readonly UpsertSql = 'INSERT INTO tenant_idp_realm_configurations (realm_id, document, updated_at) VALUES ($1, $2, $3) ON CONFLICT (realm_id) DO UPDATE SET document = EXCLUDED.document, updated_at = EXCLUDED.updated_at';
    private static readonly GetSql = 'SELECT document FROM tenant_idp_realm_configurations WHERE realm_id = $1';
    private static readonly DeleteSql = 'DELETE FROM tenant_idp_realm_configurations WHERE realm_id = $1';

    private constructor(private readonly session: ISqlSession)
    {
    }

    public static async Open(session: ISqlSession): Promise<SqlRealmConfigurations>
    {
        await SqlMigrationRunner.Run(session, new IdpRealmConfigurationMigrations());
        return new SqlRealmConfigurations(session);
    }

    /** The realm's runtime configuration document, or undefined when it has none. */
    public async Get(realmId: string): Promise<Record<string, unknown> | undefined>
    {
        const rows = await this.session.Query(SqlRealmConfigurations.GetSql, [realmId]);
        const row = rows[0];
        if (row === undefined)
        {
            return undefined;
        }
        const document = SqlJson.Read(row.document);
        return typeof document === 'object' && document !== null && !Array.isArray(document) ? document as Record<string, unknown> : undefined;
    }

    public async Put(realmId: string, document: Record<string, unknown>): Promise<void>
    {
        await this.session.Execute(SqlRealmConfigurations.UpsertSql, [realmId, SqlJson.Write(document), new Date()]);
    }

    public async Delete(realmId: string): Promise<void>
    {
        await this.session.Execute(SqlRealmConfigurations.DeleteSql, [realmId]);
    }
}
