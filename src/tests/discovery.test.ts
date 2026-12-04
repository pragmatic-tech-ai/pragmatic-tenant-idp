import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { RealmIssuer } from '@pragmatic-tech-ai/pragmatic-identity';
import { TenantIdpTestHost } from './tenant-idp-test-host.js';

describe('discovery advertises service-account support (B1)', () =>
{
    const realm = 'tenant-disco';
    let host: TenantIdpTestHost;

    before(async () =>
    {
        host = await TenantIdpTestHost.Start();
        await host.Admin('PUT', realm, { displayName: realm });
    });

    after(async () =>
    {
        await host.Close();
    });

    it('lists client_credentials, private_key_jwt and the pragmatic_principal claim', async () =>
    {
        const doc = (await host.Http.Send('GET', host.Issuer(realm) + RealmIssuer.DiscoveryPath)).Json();
        assert.ok((doc.grant_types_supported as string[]).includes('client_credentials'));
        assert.ok((doc.token_endpoint_auth_methods_supported as string[]).includes('private_key_jwt'));
        assert.ok((doc.claims_supported as string[]).includes('pragmatic_principal'));
    });
});
