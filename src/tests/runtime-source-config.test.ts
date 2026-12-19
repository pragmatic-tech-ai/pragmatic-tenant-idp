import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { FakeOidcHttpClient, FakeOidcIdp } from '@pragmatic-tech-ai/pragmatic-identity-source-oidc/testing';
import { RealmIssuer } from '@pragmatic-tech-ai/pragmatic-identity';
import { IdpSourceClients } from '../idp-realm.js';
import { IdpTestFlow } from './idp-test-flow.js';
import { RealmTestConfiguration } from './realm-test-configuration.js';
import { TenantIdpTestHost } from './tenant-idp-test-host.js';

/** Runtime source configuration (T-A1): configuring a realm's source live through the admin API, no restart. */
class RuntimeFixture
{
    public static readonly Realm = 'runtime-realm';
    public static readonly FileRealm = 'file-realm';
    public static readonly ClientId = 'cabinet';
    public static readonly Secret = 'cabinet-secret';
    public static readonly Redirect = 'https://cabinet.example/cb';
    public static readonly UpstreamIssuer = 'https://upstream.example/realm';
    public static readonly SecretName = 'upstream';
    public static readonly UpstreamSecret = 'upstream-secret';
    public static readonly UpstreamClient = 'upstream-client';
    public static readonly Group = 'tenant-admins';
}

describe('runtime source configuration (T-A1)', () =>
{
    const F = RuntimeFixture;
    let host: TenantIdpTestHost;
    let upstream: FakeOidcIdp;
    let upstreamHttp: FakeOidcHttpClient;

    before(async () =>
    {
        upstream = await FakeOidcIdp.Create(F.UpstreamIssuer);
        upstreamHttp = new FakeOidcHttpClient(upstream);
        // A file-configured realm, to prove the runtime API refuses it (file-config precedence).
        const file = RealmTestConfiguration.Of(F.FileRealm, { options: { local: {} } });
        host = await TenantIdpTestHost.Start({ Configurations: [file], SourceClients: new IdpSourceClients(upstreamHttp, undefined) });
        // A realm created through the admin API: local accounts only, no sources from a file.
        assert.equal((await host.Admin('PUT', F.Realm, { displayName: 'Runtime Realm' })).Status, 200);
        assert.equal((await host.Admin('POST', F.Realm + '/clients', { clientId: F.ClientId, secret: F.Secret, redirectUris: [F.Redirect] })).Status, 200);
    });

    after(async () =>
    {
        await host.Close();
    });

    const OidcSettings = (): Record<string, unknown> => ({ issuer: F.UpstreamIssuer, discoveryUrl: upstream.DiscoveryUrl, clientId: F.UpstreamClient, clientSecret: 'secret:realm/' + F.SecretName });

    it('a new realm lists only local accounts until a source is configured', () =>
    {
        assert.deepEqual(host.Service.Realms.For(F.Realm)!.Settings.SourceIds(), ['local']);
    });

    it('configures an upstream OIDC source live and signs in through it with no restart', async () =>
    {
        // The client secret is set with the existing secrets verb; the source config references it.
        assert.equal((await host.Admin('PUT', F.Realm + '/secrets/' + F.SecretName, { value: F.UpstreamSecret })).Status, 200);
        const put = await host.Admin('PUT', F.Realm + '/sources/oidc', OidcSettings());
        assert.equal(put.Status, 200, put.Text);
        assert.deepEqual(put.Json().sources, ['local', 'oidc'], 'local stays, oidc added');
        assert.deepEqual(host.Service.Realms.For(F.Realm)!.Settings.SourceIds(), ['local', 'oidc'], 'the open realm now serves the source');

        assert.equal((await host.Admin('POST', F.Realm + '/role-mappings', { role: 'admin', member: { kind: 'source-group', source: 'oidc', value: F.Group } })).Json().added, true);
        const flow = new IdpTestFlow(host, F.Realm, F.ClientId, F.Secret, F.Redirect);
        const config = (await host.Http.Send('GET', flow.Issuer + RealmIssuer.LoginConfigPath)).Json();
        assert.deepEqual(config.sources.map((s: { id: string }) => s.id), ['oidc']);
        const request = flow.Request();
        const begin = await host.Http.Send('GET', host.BaseUrl + config.sources[0].login + request.Query);
        assert.equal(begin.Status, 302);
        const upstreamAuthorize = new URL(begin.Header('location')!);
        assert.equal(upstreamAuthorize.searchParams.get('redirect_uri'), flow.Issuer + '/broker/oidc/callback');
        const idToken = await upstream.MintIdToken({ sub: 'up-7', aud: F.UpstreamClient, nonce: upstreamAuthorize.searchParams.get('nonce'), email: 'up@example.com', name: 'Up Stream', groups: [F.Group] });
        upstreamHttp.NextTokenResponse = upstream.TokenResponse(idToken);
        const callback = await host.Http.Send('GET', flow.Issuer + '/broker/oidc/callback?' + new URLSearchParams({ code: 'upstream-code', state: upstreamAuthorize.searchParams.get('state')! }).toString(), { Headers: { cookie: begin.Cookie()! } });
        assert.equal(callback.Status, 302);
        const tokens = (await flow.Exchange(IdpTestFlow.CodeOf(callback.Header('location')!, request), request)).Json();
        const claims = IdpTestFlow.Claims(tokens.id_token);
        assert.equal(claims.email, 'up@example.com');
        assert.deepEqual(claims.roles, ['admin'], 'the group from the upstream maps to the realm role');
    });

    it('fails closed on a configuration that does not validate, leaving the source unchanged', async () =>
    {
        const before = host.Service.Realms.For(F.Realm)!.Settings.Upstream('oidc');
        // No clientId: the oidc option requires one, so the document does not validate.
        const bad = await host.Admin('PUT', F.Realm + '/sources/oidc', { issuer: F.UpstreamIssuer, clientSecret: 'secret:realm/' + F.SecretName });
        assert.equal(bad.Status, 400);
        assert.equal(bad.Json().error, 'invalid_source');
        assert.equal(host.Service.Realms.For(F.Realm)!.Settings.Upstream('oidc')?.ClientId, before?.ClientId, 'the live source is untouched');
    });

    it('rejects a source kind the service does not have', async () =>
    {
        const reply = await host.Admin('PUT', F.Realm + '/sources/bogus', { clientId: 'x' });
        assert.equal(reply.Status, 400);
        assert.equal(reply.Json().error, 'invalid_body');
    });

    it('refuses to change the sources of a file-configured realm (file-config precedence)', async () =>
    {
        const reply = await host.Admin('PUT', F.FileRealm + '/sources/oidc', OidcSettings());
        assert.equal(reply.Status, 409);
        assert.equal(reply.Json().error, 'realm_file_configured');
    });

    it('removes a source live, and the local source remains', async () =>
    {
        const reply = await host.Admin('DELETE', F.Realm + '/sources/oidc');
        assert.equal(reply.Status, 200);
        assert.deepEqual(reply.Json().sources, ['local']);
        assert.deepEqual(host.Service.Realms.For(F.Realm)!.Settings.SourceIds(), ['local']);
        // Put it back for the restart check below.
        assert.equal((await host.Admin('PUT', F.Realm + '/sources/oidc', OidcSettings())).Status, 200);
    });

    it('rebuilds a runtime-configured source after a restart, with no configuration file', async () =>
    {
        const restarted = await TenantIdpTestHost.Start({ Session: host.Session, MasterKey: host.MasterKey, SourceClients: new IdpSourceClients(upstreamHttp, undefined) });
        try
        {
            assert.deepEqual(restarted.Service.Realms.For(F.Realm)!.Settings.SourceIds(), ['local', 'oidc'], 'the persisted source comes back');
            assert.equal(restarted.Service.Realms.For(F.Realm)!.Settings.Upstream('oidc')?.ClientId, F.UpstreamClient);
        }
        finally
        {
            await restarted.Close();
        }
    });

    it('takes an inline caBundle for a parent on a private CA, and refuses one that holds no certificate', async () =>
    {
        const pem = '-----BEGIN CERTIFICATE-----\nMIIBTESTONLY\n-----END CERTIFICATE-----\n';
        const settings = { clientId: 'broker', issuer: F.UpstreamIssuer, clientSecret: 'secret:realm/' + F.SecretName };
        const bad = await host.Admin('PUT', F.Realm + '/sources/parent', { ...settings, caBundle: 'not a certificate' });
        assert.equal(bad.Status, 400, bad.Text);
        assert.equal(bad.Json().error, 'invalid_source');
        assert.equal(host.Service.Realms.For(F.Realm)!.Settings.Upstream('parent'), undefined, 'a refused document leaves no source');
        const ok = await host.Admin('PUT', F.Realm + '/sources/parent', { ...settings, delegate: false, caBundle: pem });
        assert.equal(ok.Status, 200, ok.Text);
        assert.equal(host.Service.Realms.For(F.Realm)!.Settings.Upstream('parent')?.CaBundle, pem.trim());
        assert.equal((await host.Admin('DELETE', F.Realm + '/sources/parent')).Status, 200);
    });
});
