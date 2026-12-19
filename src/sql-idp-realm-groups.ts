import type { ISqlSession } from '@pragmatic-tech-ai/todl';
import { SqlMigrationRunner } from '@pragmatic-tech-ai/pragmatic-realm-adapters';
import { IdpRealmGroupMigrations } from './tenant-idp-migrations.js';

/**
 * A realm's local groups and their member accounts (federated-parent IdP). A group is an opaque path string
 * (`/operators`); membership is by realm account id (a local account's principal id). `GroupsOf` feeds the `groups`
 * claim the realm emits for a signed-in account, so a parent realm's operator group flows to a tenant realm that
 * federates up to it. Every read and write is scoped to the realm. Members are removed with their group.
 */
export class SqlIdpRealmGroups
{
    private static readonly EnsureSql = 'INSERT INTO tenant_idp_groups (realm_id, group_path, created_at) VALUES ($1, $2, $3) ON CONFLICT (realm_id, group_path) DO NOTHING';
    private static readonly ExistsSql = 'SELECT 1 FROM tenant_idp_groups WHERE realm_id = $1 AND group_path = $2';
    private static readonly ListGroupsSql = 'SELECT group_path FROM tenant_idp_groups WHERE realm_id = $1 ORDER BY group_path';
    private static readonly DeleteGroupSql = 'DELETE FROM tenant_idp_groups WHERE realm_id = $1 AND group_path = $2';
    private static readonly DeleteMembersOfGroupSql = 'DELETE FROM tenant_idp_group_members WHERE realm_id = $1 AND group_path = $2';
    private static readonly AddMemberSql = 'INSERT INTO tenant_idp_group_members (realm_id, group_path, account_id, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT (realm_id, group_path, account_id) DO NOTHING';
    private static readonly IsMemberSql = 'SELECT 1 FROM tenant_idp_group_members WHERE realm_id = $1 AND group_path = $2 AND account_id = $3';
    private static readonly RemoveMemberSql = 'DELETE FROM tenant_idp_group_members WHERE realm_id = $1 AND group_path = $2 AND account_id = $3';
    private static readonly MembersSql = 'SELECT account_id FROM tenant_idp_group_members WHERE realm_id = $1 AND group_path = $2 ORDER BY account_id';
    private static readonly GroupsOfSql = 'SELECT group_path FROM tenant_idp_group_members WHERE realm_id = $1 AND account_id = $2 ORDER BY group_path';
    private static readonly GroupPathColumn = 'group_path';
    private static readonly AccountIdColumn = 'account_id';

    private constructor(private readonly session: ISqlSession)
    {
    }

    public static async Open(session: ISqlSession): Promise<SqlIdpRealmGroups>
    {
        await SqlMigrationRunner.Run(session, new IdpRealmGroupMigrations());
        return new SqlIdpRealmGroups(session);
    }

    /** Creates the group unless it exists; true when it was newly created. Idempotent. (Checks first rather than reading the
     *  affected-row count of an ON CONFLICT insert, which some SQL back ends — pg-mem in tests — do not report reliably.) */
    public async EnsureGroup(realmId: string, group: string, at: Date): Promise<boolean>
    {
        if (await this.HasGroup(realmId, group))
        {
            return false;
        }
        await this.session.Execute(SqlIdpRealmGroups.EnsureSql, [realmId, group, at]);
        return true;
    }

    /** Whether the realm has this group. */
    public async HasGroup(realmId: string, group: string): Promise<boolean>
    {
        return (await this.session.Query(SqlIdpRealmGroups.ExistsSql, [realmId, group])).length > 0;
    }

    /** The realm's group paths, ordered. */
    public async ListGroups(realmId: string): Promise<string[]>
    {
        return (await this.session.Query(SqlIdpRealmGroups.ListGroupsSql, [realmId])).map(row => String(row[SqlIdpRealmGroups.GroupPathColumn]));
    }

    /** Removes the group and its members; true when the group existed. */
    public async DeleteGroup(realmId: string, group: string): Promise<boolean>
    {
        await this.session.Execute(SqlIdpRealmGroups.DeleteMembersOfGroupSql, [realmId, group]);
        return (await this.session.Execute(SqlIdpRealmGroups.DeleteGroupSql, [realmId, group])) > 0;
    }

    /** Adds the account to the group; true when it was newly added. Checks first (see EnsureGroup) rather than relying on
     *  the ON CONFLICT insert's affected-row count; the ON CONFLICT clause still guards against a concurrent add. */
    public async AddMember(realmId: string, group: string, accountId: string, at: Date): Promise<boolean>
    {
        if ((await this.session.Query(SqlIdpRealmGroups.IsMemberSql, [realmId, group, accountId])).length > 0)
        {
            return false;
        }
        await this.session.Execute(SqlIdpRealmGroups.AddMemberSql, [realmId, group, accountId, at]);
        return true;
    }

    /** Removes the account from the group; true when it was a member. */
    public async RemoveMember(realmId: string, group: string, accountId: string): Promise<boolean>
    {
        return (await this.session.Execute(SqlIdpRealmGroups.RemoveMemberSql, [realmId, group, accountId])) > 0;
    }

    /** The account ids in the group, ordered. */
    public async Members(realmId: string, group: string): Promise<string[]>
    {
        return (await this.session.Query(SqlIdpRealmGroups.MembersSql, [realmId, group])).map(row => String(row[SqlIdpRealmGroups.AccountIdColumn]));
    }

    /** The group paths the account belongs to in the realm, ordered. */
    public async GroupsOf(realmId: string, accountId: string): Promise<string[]>
    {
        return (await this.session.Query(SqlIdpRealmGroups.GroupsOfSql, [realmId, accountId])).map(row => String(row[SqlIdpRealmGroups.GroupPathColumn]));
    }
}
