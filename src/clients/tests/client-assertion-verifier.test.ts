import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { SqlTestSessions } from '@pragmatic-tech-ai/pragmatic-realm-adapters/testing';
import { ServiceAccountKey } from '@pragmatic-tech-ai/pragmatic-hive-protocol';
import { SqlIdpClientStore } from '../../sql-idp-client-store.js';
import { SqlAssertionJtiStore } from '../../sql-assertion-jti-store.js';
import { ClientAssertionVerifier } from '../client-assertion-verifier.js';

interface Keypair
{
    Key: ServiceAccountKey;
    Private: CryptoKey;
}

class Assertions
{
    public static readonly Realm = 'tenant-1';
    public static readonly Audience = 'https://idp.example/realms/tenant-1';
    public static readonly Account = 'acct-1';
    public static readonly Now = new Date('2026-06-01T00:00:00Z');

    public static get NowSeconds(): number
    {
        return Math.floor(Assertions.Now.getTime() / 1000);
    }

    public static async Keypair(kid: string): Promise<Keypair>
    {
        const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
        const jwk = await exportJWK(publicKey);
        const key = ServiceAccountKey.Parse({ kty: jwk.kty, kid, use: 'sig', alg: 'ES256', crv: jwk.crv, x: jwk.x, y: jwk.y }, 'k');
        return { Key: key, Private: privateKey };
    }

    public static Sign(privateKey: CryptoKey, kid: string, claims: Record<string, unknown>): Promise<string>
    {
        return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid }).sign(privateKey);
    }

    public static Claims(overrides: Record<string, unknown> = {}): Record<string, unknown>
    {
        const A = Assertions;
        return { iss: A.Account, sub: A.Account, aud: A.Audience, iat: A.NowSeconds, exp: A.NowSeconds + 60, jti: 'jti-' + Math.random().toString(16).slice(2), ...overrides };
    }
}

SqlTestSessions.Describe('client assertion verifier', (makeSession, label) =>
{
    describe(label, () =>
    {
        it('accepts a valid assertion and returns the enabled service account', async () =>
        {
            const session = await makeSession();
            const clients = await SqlIdpClientStore.Open(session);
            const verifier = new ClientAssertionVerifier(clients, await SqlAssertionJtiStore.Open(session, () => Assertions.Now), () => Assertions.Now);
            const k1 = await Assertions.Keypair('k1');
            await clients.RegisterServiceAccount(Assertions.Realm, Assertions.Account, k1.Key);
            const assertion = await Assertions.Sign(k1.Private, 'k1', Assertions.Claims());
            const client = await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience);
            assert.equal(client?.ClientId, Assertions.Account);
        });

        it('refuses an assertion that lives longer than 60s', async () =>
        {
            const session = await makeSession();
            const clients = await SqlIdpClientStore.Open(session);
            const verifier = new ClientAssertionVerifier(clients, await SqlAssertionJtiStore.Open(session, () => Assertions.Now), () => Assertions.Now);
            const k1 = await Assertions.Keypair('k1');
            await clients.RegisterServiceAccount(Assertions.Realm, Assertions.Account, k1.Key);
            const assertion = await Assertions.Sign(k1.Private, 'k1', Assertions.Claims({ exp: Assertions.NowSeconds + 120 }));
            assert.equal(await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience), undefined);
        });

        it('refuses an assertion dated in the future', async () =>
        {
            const session = await makeSession();
            const clients = await SqlIdpClientStore.Open(session);
            const verifier = new ClientAssertionVerifier(clients, await SqlAssertionJtiStore.Open(session, () => Assertions.Now), () => Assertions.Now);
            const k1 = await Assertions.Keypair('k1');
            await clients.RegisterServiceAccount(Assertions.Realm, Assertions.Account, k1.Key);
            const assertion = await Assertions.Sign(k1.Private, 'k1', Assertions.Claims({ iat: Assertions.NowSeconds + 3600, exp: Assertions.NowSeconds + 3660 }));
            assert.equal(await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience), undefined);
        });

        it('refuses a kid registered to a different account', async () =>
        {
            const session = await makeSession();
            const clients = await SqlIdpClientStore.Open(session);
            const verifier = new ClientAssertionVerifier(clients, await SqlAssertionJtiStore.Open(session, () => Assertions.Now), () => Assertions.Now);
            const k1 = await Assertions.Keypair('k1');
            const k2 = await Assertions.Keypair('k2');
            await clients.RegisterServiceAccount(Assertions.Realm, Assertions.Account, k1.Key);
            await clients.RegisterServiceAccount(Assertions.Realm, 'acct-2', k2.Key);
            const assertion = await Assertions.Sign(k2.Private, 'k2', Assertions.Claims());
            assert.equal(await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience), undefined);
        });

        it('refuses a signature from an unregistered key', async () =>
        {
            const session = await makeSession();
            const clients = await SqlIdpClientStore.Open(session);
            const verifier = new ClientAssertionVerifier(clients, await SqlAssertionJtiStore.Open(session, () => Assertions.Now), () => Assertions.Now);
            const k1 = await Assertions.Keypair('k1');
            const impostor = await Assertions.Keypair('k1');
            await clients.RegisterServiceAccount(Assertions.Realm, Assertions.Account, k1.Key);
            const assertion = await Assertions.Sign(impostor.Private, 'k1', Assertions.Claims());
            assert.equal(await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience), undefined);
        });

        it('refuses a replayed assertion', async () =>
        {
            const session = await makeSession();
            const clients = await SqlIdpClientStore.Open(session);
            const verifier = new ClientAssertionVerifier(clients, await SqlAssertionJtiStore.Open(session, () => Assertions.Now), () => Assertions.Now);
            const k1 = await Assertions.Keypair('k1');
            await clients.RegisterServiceAccount(Assertions.Realm, Assertions.Account, k1.Key);
            const assertion = await Assertions.Sign(k1.Private, 'k1', Assertions.Claims());
            assert.equal((await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience))?.ClientId, Assertions.Account);
            assert.equal(await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience), undefined);
        });

        it('refuses a disabled account even with a perfect assertion', async () =>
        {
            const session = await makeSession();
            const clients = await SqlIdpClientStore.Open(session);
            const verifier = new ClientAssertionVerifier(clients, await SqlAssertionJtiStore.Open(session, () => Assertions.Now), () => Assertions.Now);
            const k1 = await Assertions.Keypair('k1');
            await clients.RegisterServiceAccount(Assertions.Realm, Assertions.Account, k1.Key);
            await clients.SetEnabled(Assertions.Realm, Assertions.Account, false);
            const assertion = await Assertions.Sign(k1.Private, 'k1', Assertions.Claims());
            assert.equal(await verifier.Verify(Assertions.Realm, assertion, Assertions.Audience), undefined);
        });
    });
});
