import type { ISqlSession } from '@pragmatic-tech-ai/todl';
import { SqlMigrationRunner } from '@pragmatic-tech-ai/pragmatic-realm-adapters';
import { AssertionJtiMigrations } from './tenant-idp-migrations.js';

/**
 * The one-shot replay guard for service-account client assertions: each `jti` is recorded until its own `exp`, so the
 * same assertion is accepted once even across replicas (the first insert wins atomically; a second insert of the same
 * (realm, jti) conflicts and reads as a replay). Each write first sweeps the rows whose `exp` has passed, so the table
 * holds only live assertions — an expired `jti` may be used again, which is harmless since the assertion itself is dead.
 */
export class SqlAssertionJtiStore
{
    private static readonly SweepSql = 'DELETE FROM tenant_idp_assertion_jtis WHERE expires_at <= $1';
    private static readonly FindSql = 'SELECT 1 FROM tenant_idp_assertion_jtis WHERE realm_id = $1 AND jti = $2';
    private static readonly RecordSql = 'INSERT INTO tenant_idp_assertion_jtis (realm_id, jti, expires_at) VALUES ($1, $2, $3)';

    private constructor(private readonly session: ISqlSession, private readonly now: () => Date)
    {
    }

    public static async Open(session: ISqlSession, now: () => Date = () => new Date()): Promise<SqlAssertionJtiStore>
    {
        await SqlMigrationRunner.Run(session, new AssertionJtiMigrations());
        return new SqlAssertionJtiStore(session, now);
    }

    /**
     * True when the jti was already recorded and still live (a replay); false the first time, recording it until `exp`.
     * The insert is what makes it one-shot even across replicas: a concurrent first use loses the primary-key race, and
     * its re-read then reports the jti as seen (fail-closed — an unexpected write error is rethrown, never a free pass).
     */
    public async Seen(realmId: string, jti: string, expiresAt: Date): Promise<boolean>
    {
        const S = SqlAssertionJtiStore;
        await this.session.Execute(S.SweepSql, [this.now()]);
        if ((await this.session.Query(S.FindSql, [realmId, jti])).length > 0)
        {
            return true;
        }
        try
        {
            await this.session.Execute(S.RecordSql, [realmId, jti, expiresAt]);
            return false;
        }
        catch (error)
        {
            if ((await this.session.Query(S.FindSql, [realmId, jti])).length > 0)
            {
                return true;
            }
            throw error;
        }
    }
}
