import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { ClientKind } from '../clients/client-kind.js';
import { SqlIdpClientStore } from '../sql-idp-client-store.js';
import { RealmTestConfiguration } from './realm-test-configuration.js';
import { TenantIdpTestHost } from './tenant-idp-test-host.js';

class AdminFixture
{
    public static readonly Realm = 'svc-admin-realm';
    public static readonly Account = 'svc-admin-1';
    private static readonly X = 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU';
    private static readonly Y = 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0';
    private static readonly Modulus = 'sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw';

    public static Jwk(kid: string): Record<string, unknown>
    {
        return { kty: 'EC', kid, use: 'sig', alg: 'ES256', crv: 'P-256', x: AdminFixture.X, y: AdminFixture.Y };
    }

    public static RsaJwk(kid: string, alg: string): Record<string, unknown>
    {
        return { kty: 'RSA', kid, use: 'sig', alg, n: AdminFixture.Modulus, e: 'AQAB' };
    }

    public static PrivateJwk(kid: string): Record<string, unknown>
    {
        return { ...AdminFixture.Jwk(kid), d: 'privatekeymaterialvaluewouldgohere123456789' };
    }
}

describe('service-account admin CRUD', () =>
{
    const F = AdminFixture;
    let host: TenantIdpTestHost;
    let clients: SqlIdpClientStore;

    before(async () =>
    {
        host = await TenantIdpTestHost.Start({ Configurations: [RealmTestConfiguration.Of(F.Realm, { options: {} })] });
        clients = await SqlIdpClientStore.Open(host.Session);
    });

    after(async () =>
    {
        await host.Close();
    });

    it('creates a service account that then appears in the list', async () =>
    {
        const created = await host.Admin('POST', F.Realm + '/service-accounts', { clientId: F.Account, jwk: F.Jwk('k1') });
        assert.equal(created.Status, 200, created.Text);
        const list = await host.Admin('GET', F.Realm + '/service-accounts');
        assert.equal(list.Status, 200);
        assert.ok((list.Json() as Array<{ clientId: string }>).some(a => a.clientId === F.Account));
    });

    it('disables and re-enables a service account', async () =>
    {
        await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-toggle', jwk: F.Jwk('k1') });
        assert.equal((await host.Admin('POST', F.Realm + '/service-accounts/svc-toggle/disable')).Status, 200);
        assert.equal((await clients.Find(F.Realm, 'svc-toggle'))?.Enabled, false);
        assert.equal((await host.Admin('POST', F.Realm + '/service-accounts/svc-toggle/enable')).Status, 200);
        assert.equal((await clients.Find(F.Realm, 'svc-toggle'))?.Enabled, true);
    });

    it('adds a second key and removes one', async () =>
    {
        await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-keys', jwk: F.Jwk('k1') });
        assert.equal((await host.Admin('POST', F.Realm + '/service-accounts/svc-keys/add-key', { jwk: F.Jwk('k2') })).Status, 200);
        assert.equal((await clients.Find(F.Realm, 'svc-keys'))?.Keys.length, 2);
        assert.equal((await host.Admin('POST', F.Realm + '/service-accounts/svc-keys/remove-key', { kid: 'k1' })).Status, 200);
        assert.deepEqual((await clients.Find(F.Realm, 'svc-keys'))?.Keys.map(k => k.KeyId), ['k2']);
    });

    it('deletes a service account', async () =>
    {
        await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-gone', jwk: F.Jwk('k1') });
        assert.equal((await host.Admin('DELETE', F.Realm + '/service-accounts/svc-gone')).Status, 200);
        assert.equal(await clients.Find(F.Realm, 'svc-gone'), undefined);
    });

    it('refuses a confidential-client registration over an existing service account (409, no secret planted)', async () =>
    {
        await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-collide', jwk: F.Jwk('k1') });
        const reply = await host.Admin('POST', F.Realm + '/clients', { clientId: 'svc-collide', secret: 'a-secret', redirectUris: ['https://x.example/cb'] });
        assert.equal(reply.Status, 409);
        const still = await clients.Find(F.Realm, 'svc-collide');
        assert.equal(still?.Kind, ClientKind.ServiceAccount);
        assert.equal(still?.SecretHash, '');
    });

    it('accepts an RS256 key, the other algorithm the assertion verifier honours', async () =>
    {
        const reply = await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-rsa', jwk: F.RsaJwk('k1', 'RS256') });
        assert.equal(reply.Status, 200);
    });

    for (const [label, jwk] of [
        ['ES384', { ...AdminFixture.Jwk('k1'), alg: 'ES384', crv: 'P-384' }],
        ['ES512', { ...AdminFixture.Jwk('k1'), alg: 'ES512', crv: 'P-521' }],
        ['ES256 on P-384', { ...AdminFixture.Jwk('k1'), crv: 'P-384' }],
        ['RS384', AdminFixture.RsaJwk('k1', 'RS384')],
        ['PS256', AdminFixture.RsaJwk('k1', 'PS256')],
    ] as const)
    {
        it(`refuses an unusable ${label} key on create and on add-key with invalid_body`, async () =>
        {
            const created = await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-alg', jwk });
            assert.equal(created.Status, 400);
            assert.equal(created.Json().error, 'invalid_body');
            assert.equal(await clients.Find(F.Realm, 'svc-alg'), undefined);

            await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-alg-add', jwk: F.Jwk('k1') });
            const added = await host.Admin('POST', F.Realm + '/service-accounts/svc-alg-add/add-key', { jwk: { ...jwk, kid: 'k2' } });
            assert.equal(added.Status, 400);
            assert.equal(added.Json().error, 'invalid_body');
            assert.deepEqual((await clients.Find(F.Realm, 'svc-alg-add'))?.Keys.map(key => key.KeyId), ['k1']);
        });
    }

    it('refuses a JWK carrying private key material with invalid_body', async () =>
    {
        const reply = await host.Admin('POST', F.Realm + '/service-accounts', { clientId: 'svc-bad', jwk: F.PrivateJwk('k1') });
        assert.equal(reply.Status, 400);
        assert.equal(reply.Json().error, 'invalid_body');
        assert.equal(await clients.Find(F.Realm, 'svc-bad'), undefined);
    });
});
