import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { SqlIdpRealmGroups } from '../sql-idp-realm-groups.js';
import { RealmTestConfiguration } from './realm-test-configuration.js';
import { TenantIdpTestHost } from './tenant-idp-test-host.js';

/** The admin API's local groups and their members, and that membership reaches the store `GroupsOf` feeds the groups claim. */
describe('realm local groups (federated-parent IdP)', () =>
{
    const Realm = 'org-groups-realm';
    const Group = '/operators';
    const Account = 'p-op-1';
    let host: TenantIdpTestHost;
    let groups: SqlIdpRealmGroups;

    before(async () =>
    {
        host = await TenantIdpTestHost.Start({ Configurations: [RealmTestConfiguration.Of(Realm, { options: {} })] });
        groups = await SqlIdpRealmGroups.Open(host.Session);
    });

    after(async () =>
    {
        await host.Close();
    });

    it('creates a group (idempotent) and lists it', async () =>
    {
        const created = await host.Admin('POST', Realm + '/groups', { group: Group });
        assert.equal(created.Status, 200, created.Text);
        assert.equal((created.Json() as { added: boolean }).added, true);
        const again = await host.Admin('POST', Realm + '/groups', { group: Group });
        assert.equal((again.Json() as { added: boolean }).added, false, 're-creating an existing group is a no-op');
        const list = await host.Admin('GET', Realm + '/groups');
        assert.ok((list.Json() as Array<{ group: string }>).some(g => g.group === Group));
    });

    it('rejects a malformed group path', async () =>
    {
        assert.equal((await host.Admin('POST', Realm + '/groups', { group: 'operators' })).Status, 400, 'a group path must be absolute');
        assert.equal((await host.Admin('POST', Realm + '/groups', { group: '/a b' })).Status, 400, 'a group path has no spaces');
    });

    it('adds and removes a member, and the membership reaches GroupsOf', async () =>
    {
        const added = await host.Admin('POST', Realm + '/group-members', { group: Group, principalId: Account });
        assert.equal(added.Status, 200, added.Text);
        assert.equal((added.Json() as { added: boolean }).added, true);
        assert.deepEqual(await groups.GroupsOf(Realm, Account), [Group]);
        assert.deepEqual(await groups.Members(Realm, Group), [Account]);
        const again = await host.Admin('POST', Realm + '/group-members', { group: Group, principalId: Account });
        assert.equal((again.Json() as { added: boolean }).added, false, 'adding an existing member is a no-op');
        const removed = await host.Admin('DELETE', Realm + '/group-members', { group: Group, principalId: Account });
        assert.equal((removed.Json() as { removed: boolean }).removed, true);
        assert.deepEqual(await groups.GroupsOf(Realm, Account), []);
    });

    it('refuses a member on an unknown group', async () =>
    {
        const result = await host.Admin('POST', Realm + '/group-members', { group: '/nope', principalId: Account });
        assert.equal(result.Status, 404);
        assert.equal((result.Json() as { error: string }).error, 'unknown_group');
    });

    it('deletes a group and its members', async () =>
    {
        const member = 'p-temp-1';
        await host.Admin('POST', Realm + '/groups', { group: '/temp' });
        await host.Admin('POST', Realm + '/group-members', { group: '/temp', principalId: member });
        const removed = await host.Admin('DELETE', Realm + '/groups', { group: '/temp' });
        assert.equal((removed.Json() as { removed: boolean }).removed, true);
        assert.deepEqual(await groups.GroupsOf(Realm, member), [], 'a deleted group leaves no membership rows');
        const again = await host.Admin('DELETE', Realm + '/groups', { group: '/temp' });
        assert.equal(again.Status, 200, 'deleting an absent group is a no-op');
        assert.equal((again.Json() as { removed: boolean }).removed, false);
    });
});
