import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, describe, it } from 'node:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { ComponentDescriptorBuilder } from '@pragmatic-tech-ai/pragmatic-component';
import { AuditEventKind, RealmIssuer, RealmRole, RoleMapping, RoleMember } from '@pragmatic-tech-ai/pragmatic-identity';
import { SqlAuditStore, SqlRoleMappingStore } from '@pragmatic-tech-ai/pragmatic-realm-adapters';
import { ServiceAccountKey } from '@pragmatic-tech-ai/pragmatic-hive-protocol';
import { SqlIdpClientStore } from '../sql-idp-client-store.js';
import { RealmTestConfiguration } from './realm-test-configuration.js';
import { TenantIdpTestHost } from './tenant-idp-test-host.js';

interface Keypair
{
    Key: ServiceAccountKey;
    Private: CryptoKey;
}

class AuditFixture
{
    public static readonly Realm = 'svc-audit-realm';
    public static readonly Account = 'svc-audit-1';
    public static readonly Resource = 'ledger';
    public static readonly Kid = 'k1';
    public static readonly AssertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    public static readonly Ledger = new ComponentDescriptorBuilder('ledger', '1.0.0').Role('viewer', 'Reads').Build();

    public static async Keypair(kid: string): Promise<Keypair>
    {
        const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
        const jwk = await exportJWK(publicKey);
        return { Key: ServiceAccountKey.Parse({ kty: jwk.kty, kid, use: 'sig', alg: 'ES256', crv: jwk.crv, x: jwk.x, y: jwk.y }, 'k'), Private: privateKey };
    }

    public static Assertion(host: TenantIdpTestHost, privateKey: CryptoKey): Promise<string>
    {
        const F = AuditFixture;
        const nowSeconds = Math.floor(Date.now() / 1000);
        return new SignJWT({ iss: F.Account, sub: F.Account, aud: host.Issuer(F.Realm), iat: nowSeconds, exp: nowSeconds + 60, jti: randomUUID() }).setProtectedHeader({ alg: 'ES256', kid: F.Kid }).sign(privateKey);
    }

    public static Exchange(host: TenantIdpTestHost, assertion: string)
    {
        const F = AuditFixture;
        return host.Http.Send('POST', host.Issuer(F.Realm) + RealmIssuer.TokenPath, { Form: { grant_type: 'client_credentials', client_assertion_type: F.AssertionType, client_assertion: assertion, resource: F.Resource } });
    }

    public static async Rows(host: TenantIdpTestHost, kind: AuditEventKind)
    {
        const F = AuditFixture;
        const audit = await SqlAuditStore.Open(host.Session);
        return audit.Records(F.Realm).filter(record => record.Event.Kind === kind).map(record => record.Event);
    }
}

describe('realm audit for service tokens', () =>
{
    const F = AuditFixture;
    let host: TenantIdpTestHost;
    let key: Keypair;

    before(async () =>
    {
        host = await TenantIdpTestHost.Start({ Configurations: [RealmTestConfiguration.Of(F.Realm, { options: {} })], Applications: [F.Ledger] });
        const clients = await SqlIdpClientStore.Open(host.Session);
        const mappings = await SqlRoleMappingStore.Open(host.Session);
        key = await F.Keypair(F.Kid);
        await clients.RegisterServiceAccount(F.Realm, F.Account, key.Key);
        await mappings.Add(F.Realm, new RoleMapping(RealmRole.OfApplication('ledger', 'viewer'), RoleMember.Service(F.Account)));
    });

    after(async () =>
    {
        await host.Close();
    });

    it('writes one service-token-issued row with the client, resource and roles, and no secret', async () =>
    {
        const before = (await F.Rows(host, AuditEventKind.ServiceTokenIssued)).length;
        assert.equal((await F.Exchange(host, await F.Assertion(host, key.Private))).Status, 200);
        const issued = await F.Rows(host, AuditEventKind.ServiceTokenIssued);
        assert.equal(issued.length - before, 1);
        const event = issued[issued.length - 1]!;
        assert.equal(event.PrincipalId, 'service:svc-audit-1');
        assert.equal(event.Detail.get('resource'), F.Resource);
        assert.ok(event.Detail.get('roles')!.includes('ledger:viewer'));
        const serialized = JSON.stringify([...event.Detail]);
        assert.ok(!serialized.includes('client_assertion') && !serialized.includes('BEGIN') && !serialized.includes('"x"'));
    });

    it('writes one service-token-refused row carrying only a reason class on a replay', async () =>
    {
        const assertion = await F.Assertion(host, key.Private);
        assert.equal((await F.Exchange(host, assertion)).Status, 200);
        const before = (await F.Rows(host, AuditEventKind.ServiceTokenRefused)).length;
        assert.equal((await F.Exchange(host, assertion)).Status, 401);
        const refused = await F.Rows(host, AuditEventKind.ServiceTokenRefused);
        assert.equal(refused.length - before, 1);
        const event = refused[refused.length - 1]!;
        assert.deepEqual([...event.Detail.keys()], ['reason']);
        assert.equal(event.Detail.get('reason'), 'invalid_client');
    });
});
