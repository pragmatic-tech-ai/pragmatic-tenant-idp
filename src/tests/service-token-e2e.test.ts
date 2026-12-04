import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { createLocalJWKSet, decodeProtectedHeader, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { ComponentDescriptorBuilder } from '@pragmatic-tech-ai/pragmatic-component';
import { RealmIssuer, RealmRole, RoleMapping, RoleMember } from '@pragmatic-tech-ai/pragmatic-identity';
import { SqlRoleMappingStore } from '@pragmatic-tech-ai/pragmatic-realm-adapters';
import { ServiceAccountKey } from '@pragmatic-tech-ai/pragmatic-hive-protocol';
import { SqlIdpClientStore } from '../sql-idp-client-store.js';
import { RealmTestConfiguration } from './realm-test-configuration.js';
import { TenantIdpTestHost } from './tenant-idp-test-host.js';

interface Keypair
{
    Key: ServiceAccountKey;
    Private: CryptoKey;
}

class ServiceFixture
{
    public static readonly Realm = 'svc-realm';
    public static readonly Account = 'svc-1';
    public static readonly Disabled = 'svc-disabled';
    public static readonly Resource = 'ledger';
    public static readonly Kid = 'k1';
    public static readonly AssertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    public static readonly Ledger = new ComponentDescriptorBuilder('ledger', '1.0.0').Role('viewer', 'Reads').Build();

    public static async Keypair(kid: string): Promise<Keypair>
    {
        const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
        const jwk = await exportJWK(publicKey);
        const key = ServiceAccountKey.Parse({ kty: jwk.kty, kid, use: 'sig', alg: 'ES256', crv: jwk.crv, x: jwk.x, y: jwk.y }, 'k');
        return { Key: key, Private: privateKey };
    }

    public static Assertion(host: TenantIdpTestHost, account: string, privateKey: CryptoKey, kid: string, overrides: Record<string, unknown> = {}): Promise<string>
    {
        const F = ServiceFixture;
        const nowSeconds = Math.floor(Date.now() / 1000);
        const claims = { iss: account, sub: account, aud: host.Issuer(F.Realm), iat: nowSeconds, exp: nowSeconds + 60, jti: randomUUID(), ...overrides };
        return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid }).sign(privateKey);
    }

    public static Exchange(host: TenantIdpTestHost, assertion: string, resource: string)
    {
        const F = ServiceFixture;
        return host.Http.Send('POST', host.Issuer(F.Realm) + RealmIssuer.TokenPath, { Form: { grant_type: 'client_credentials', client_assertion_type: F.AssertionType, client_assertion: assertion, resource } });
    }
}

describe('end to end: a service account exchanges a client assertion for a service token', () =>
{
    const F = ServiceFixture;
    let host: TenantIdpTestHost;
    let key: Keypair;
    let disabledKey: Keypair;

    before(async () =>
    {
        host = await TenantIdpTestHost.Start({ Configurations: [RealmTestConfiguration.Of(F.Realm, { options: {} })], Applications: [F.Ledger] });
        const clients = await SqlIdpClientStore.Open(host.Session);
        const mappings = await SqlRoleMappingStore.Open(host.Session);
        key = await F.Keypair(F.Kid);
        disabledKey = await F.Keypair('kd');
        await clients.RegisterServiceAccount(F.Realm, F.Account, key.Key);
        await clients.RegisterServiceAccount(F.Realm, F.Disabled, disabledKey.Key);
        await clients.SetEnabled(F.Realm, F.Disabled, false);
        await mappings.Add(F.Realm, new RoleMapping(RealmRole.Tenant('admin'), RoleMember.Service(F.Account)));
        await mappings.Add(F.Realm, new RoleMapping(RealmRole.OfApplication('ledger', 'viewer'), RoleMember.Service(F.Account)));
    });

    after(async () =>
    {
        await host.Close();
    });

    it('issues an at+jwt with the service principal, resolved roles, a 300s life and no person claims', async () =>
    {
        const assertion = await F.Assertion(host, F.Account, key.Private, F.Kid);
        const reply = await F.Exchange(host, assertion, F.Resource);
        assert.equal(reply.Status, 200, reply.Text);
        const body = reply.Json();
        assert.equal(body.token_type, 'Bearer');
        assert.equal(body.id_token, undefined);
        assert.equal(body.refresh_token, undefined);
        assert.equal(decodeProtectedHeader(body.access_token).typ, 'at+jwt');
        const certs = await host.Http.Send('GET', host.Issuer(F.Realm) + RealmIssuer.CertsPath);
        const { payload } = await jwtVerify(body.access_token, createLocalJWKSet(certs.Json()), { issuer: host.Issuer(F.Realm), audience: F.Resource, typ: 'at+jwt' });
        assert.equal(payload.sub, 'service:svc-1');
        assert.equal(payload.azp, 'svc-1');
        assert.equal(payload.client_id, 'svc-1');
        assert.equal(payload.pragmatic_principal, 'service');
        assert.deepEqual(payload.roles, ['admin']);
        assert.deepEqual(payload.app_roles, { ledger: ['viewer'] });
        assert.equal(payload.exp! - payload.iat!, 300);
        assert.equal(payload.email, undefined);
        assert.equal(payload.sid, undefined);
    });

    it('refuses a replayed assertion with invalid_client', async () =>
    {
        const assertion = await F.Assertion(host, F.Account, key.Private, F.Kid);
        assert.equal((await F.Exchange(host, assertion, F.Resource)).Status, 200);
        const replay = await F.Exchange(host, assertion, F.Resource);
        assert.equal(replay.Status, 401);
        assert.equal(replay.Json().error, 'invalid_client');
    });

    it('refuses a disabled account with invalid_client', async () =>
    {
        // A perfect assertion signed by the account's own registered key: only the disabled flag refuses it.
        const assertion = await F.Assertion(host, F.Disabled, disabledKey.Private, 'kd');
        const reply = await F.Exchange(host, assertion, F.Resource);
        assert.equal(reply.Status, 401);
        assert.equal(reply.Json().error, 'invalid_client');
    });

    it('refuses an unknown resource with invalid_target', async () =>
    {
        const assertion = await F.Assertion(host, F.Account, key.Private, F.Kid);
        const reply = await F.Exchange(host, assertion, 'no-such-app');
        assert.equal(reply.Status, 400);
        assert.equal(reply.Json().error, 'invalid_target');
    });

    it('refuses client_credentials without an assertion with invalid_client', async () =>
    {
        const reply = await host.Http.Send('POST', host.Issuer(F.Realm) + RealmIssuer.TokenPath, { Form: { grant_type: 'client_credentials', resource: F.Resource } });
        assert.equal(reply.Status, 401);
        assert.equal(reply.Json().error, 'invalid_client');
    });
});
