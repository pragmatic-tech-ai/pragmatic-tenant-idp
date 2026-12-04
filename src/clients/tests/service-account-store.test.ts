import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SqlTestSessions } from '@pragmatic-tech-ai/pragmatic-realm-adapters/testing';
import { ServiceAccountKey } from '@pragmatic-tech-ai/pragmatic-hive-protocol';
import { ClientKind } from '../client-kind.js';
import { SqlIdpClientStore } from '../../sql-idp-client-store.js';

class KeyFixture
{
    public static readonly Realm = 'tenant-1';
    public static readonly Account = 'acct-1';
    /** The RFC 7515 example P-256 public point: pattern-valid x/y, no private member. */
    private static readonly X = 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU';
    private static readonly Y = 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0';

    public static Key(kid: string): ServiceAccountKey
    {
        return ServiceAccountKey.Parse({ kty: 'EC', kid, use: 'sig', alg: 'ES256', crv: 'P-256', x: KeyFixture.X, y: KeyFixture.Y }, 'jwk');
    }
}

SqlTestSessions.Describe('service-account client storage', (makeSession, label) =>
{
    describe(label, () =>
    {
        it('registers a service account with one EC public JWK, enabled, found by its kind', async () =>
        {
            const F = KeyFixture;
            const clients = await SqlIdpClientStore.Open(await makeSession());
            assert.equal(await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k1')), true);
            const found = await clients.Find(F.Realm, F.Account);
            assert.equal(found?.Kind, ClientKind.ServiceAccount);
            assert.equal(found?.Enabled, true);
            assert.deepEqual(found?.Keys.map(k => k.KeyId), ['k1']);
            assert.equal(found?.SecretHash, '');
            assert.deepEqual(found?.RedirectUris, []);
            assert.ok((await clients.List(F.Realm)).some(c => c.ClientId === F.Account));
        });

        it('a second register of the same id does not replace it (false)', async () =>
        {
            const F = KeyFixture;
            const clients = await SqlIdpClientStore.Open(await makeSession());
            assert.equal(await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k1')), true);
            assert.equal(await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k9')), false);
            assert.deepEqual((await clients.Find(F.Realm, F.Account))?.Keys.map(k => k.KeyId), ['k1']);
        });

        it('holds at most two keys: a second is added, a third is refused', async () =>
        {
            const F = KeyFixture;
            const clients = await SqlIdpClientStore.Open(await makeSession());
            await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k1'));
            await clients.AddKey(F.Realm, F.Account, F.Key('k2'));
            assert.deepEqual((await clients.Find(F.Realm, F.Account))?.Keys.map(k => k.KeyId), ['k1', 'k2']);
            await assert.rejects(() => clients.AddKey(F.Realm, F.Account, F.Key('k3')));
        });

        it('removes a key but never the last', async () =>
        {
            const F = KeyFixture;
            const clients = await SqlIdpClientStore.Open(await makeSession());
            await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k1'));
            await clients.AddKey(F.Realm, F.Account, F.Key('k2'));
            await clients.RemoveKey(F.Realm, F.Account, 'k1');
            assert.deepEqual((await clients.Find(F.Realm, F.Account))?.Keys.map(k => k.KeyId), ['k2']);
            await assert.rejects(() => clients.RemoveKey(F.Realm, F.Account, 'k2'));
        });

        it('disables a service account', async () =>
        {
            const F = KeyFixture;
            const clients = await SqlIdpClientStore.Open(await makeSession());
            await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k1'));
            await clients.SetEnabled(F.Realm, F.Account, false);
            assert.equal((await clients.Find(F.Realm, F.Account))?.Enabled, false);
            await clients.SetEnabled(F.Realm, F.Account, true);
            assert.equal((await clients.Find(F.Realm, F.Account))?.Enabled, true);
        });

        it('refuses to register a confidential client over an existing service account (never plants a secret)', async () =>
        {
            const F = KeyFixture;
            const clients = await SqlIdpClientStore.Open(await makeSession());
            await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k1'));
            await assert.rejects(() => clients.Register(F.Realm, F.Account, ['https://x.example/cb'], 'a-secret'));
            const still = await clients.Find(F.Realm, F.Account);
            assert.equal(still?.Kind, ClientKind.ServiceAccount);
            assert.equal(still?.SecretHash, '');
        });

        it('refuses a second key that duplicates an existing kid', async () =>
        {
            const F = KeyFixture;
            const clients = await SqlIdpClientStore.Open(await makeSession());
            await clients.RegisterServiceAccount(F.Realm, F.Account, F.Key('k1'));
            await assert.rejects(() => clients.AddKey(F.Realm, F.Account, F.Key('k1')));
            assert.deepEqual((await clients.Find(F.Realm, F.Account))?.Keys.map(k => k.KeyId), ['k1']);
        });

        it('rejects a JWK carrying private key material at parse time', () =>
        {
            assert.doesNotThrow(() => KeyFixture.Key('k1'));
            assert.throws(() => ServiceAccountKey.Parse({ kty: 'EC', kid: 'k1', use: 'sig', alg: 'ES256', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0', d: 'privatekeymaterialvaluewouldgohere123456789' }, 'jwk'));
        });
    });
});
