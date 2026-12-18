import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { FakeOidcHttpClient, FakeOidcIdp } from '@pragmatic-tech-ai/pragmatic-identity-source-oidc/testing';
import { RealmIssuer } from '@pragmatic-tech-ai/pragmatic-identity';
import { IdpSourceClients } from '../idp-realm.js';
import { LocalSignInMarker } from '../local-sign-in-marker.js';
import { IdpTestFlow } from './idp-test-flow.js';
import { TenantIdpTestHost } from './tenant-idp-test-host.js';

/**
 * The federated parent (T-A2): a realm with a `parent` source delegates human sign-in to the parent's issuer, a group
 * from the parent's groups claim maps to a realm role, local accounts still sign in alongside, and `delegate: false`
 * lists the parent as a source to pick instead of redirecting to it.
 */
class ParentFixture
{
    public static readonly Realm = 'tenant-9';
    public static readonly ClientId = 'cabinet';
    public static readonly Secret = 'cabinet-secret';
    public static readonly Redirect = 'https://cabinet.example/cb';
    public static readonly ParentIssuer = 'https://parent.example/realms/org-1';
    public static readonly ParentClient = 'tenant-9-broker';
    public static readonly SecretName = 'parent';
    public static readonly ParentSecret = 'parent-secret';
    public static readonly Group = 'org-operators';
    public static readonly LocalEmail = 'breakglass@tenant-9.example';
    public static readonly LocalPrincipal = 'breakglass';
    public static readonly LocalPassword = 'a long break-glass password';
}

describe('federated parent source (T-A2)', () =>
{
    const F = ParentFixture;
    let host: TenantIdpTestHost;
    let parent: FakeOidcIdp;
    let parentHttp: FakeOidcHttpClient;
    let flow: IdpTestFlow;

    const ParentSettings = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({
        issuer: F.ParentIssuer,
        discoveryUrl: parent.DiscoveryUrl,
        clientId: F.ParentClient,
        clientSecret: 'secret:realm/' + F.SecretName,
        ...extra,
    });

    before(async () =>
    {
        parent = await FakeOidcIdp.Create(F.ParentIssuer);
        parentHttp = new FakeOidcHttpClient(parent);
        host = await TenantIdpTestHost.Start({ SourceClients: new IdpSourceClients(parentHttp, undefined) });
        await host.Provision(
            F.Realm,
            { email: F.LocalEmail, principalId: F.LocalPrincipal, password: F.LocalPassword },
            { clientId: F.ClientId, secret: F.Secret, redirectUris: [F.Redirect] });
        assert.equal((await host.Admin('PUT', F.Realm + '/secrets/' + F.SecretName, { value: F.ParentSecret })).Status, 200);
        const put = await host.Admin('PUT', F.Realm + '/sources/parent', ParentSettings());
        assert.equal(put.Status, 200, put.Text);
        // Local stays alongside the parent; the parent is added as a source of the realm.
        assert.deepEqual(put.Json().sources, ['local', 'parent'], put.Text);
        assert.equal((await host.Admin('POST', F.Realm + '/role-mappings', { role: 'admin', member: { kind: 'source-group', source: 'parent', value: F.Group } })).Json().added, true);
        flow = new IdpTestFlow(host, F.Realm, F.ClientId, F.Secret, F.Redirect);
    });

    after(async () =>
    {
        await host.Close();
    });

    it('delegates human sign-in: the authorize request redirects straight to the parent issuer', async () =>
    {
        const request = flow.Request();
        const begin = await flow.Authorize(request);
        assert.equal(begin.Status, 302, begin.Text);
        const location = begin.Header('location')!;
        assert.ok(location.startsWith(F.ParentIssuer + '/'), 'redirects to the parent issuer: ' + location);
        const parentAuthorize = new URL(location);
        assert.equal(parentAuthorize.searchParams.get('redirect_uri'), flow.Issuer + '/broker/parent/callback', 'the parent returns to the realm\'s parent-source callback');
    });

    it('maps a group from the parent\'s groups claim to the realm role', async () =>
    {
        const request = flow.Request();
        const begin = await flow.Authorize(request);
        const parentAuthorize = new URL(begin.Header('location')!);
        const idToken = await parent.MintIdToken({ sub: 'org-sub-1', aud: F.ParentClient, nonce: parentAuthorize.searchParams.get('nonce'), email: 'owner@org.example', name: 'Org Owner', groups: [F.Group] });
        parentHttp.NextTokenResponse = parent.TokenResponse(idToken);
        const callback = await host.Http.Send('GET', flow.Issuer + '/broker/parent/callback?' + new URLSearchParams({ code: 'parent-code', state: parentAuthorize.searchParams.get('state')! }).toString(), { Headers: { cookie: begin.Cookie()! } });
        assert.equal(callback.Status, 302, callback.Text);
        const tokens = (await flow.Exchange(IdpTestFlow.CodeOf(callback.Header('location')!, request), request)).Json();
        const claims = IdpTestFlow.Claims(tokens.id_token);
        assert.equal(claims.email, 'owner@org.example');
        assert.deepEqual(claims.roles, ['admin'], 'the parent group maps to the realm role');
    });

    it('still signs in a local account (the break-glass Owner) on a delegating realm', async () =>
    {
        const { Tokens } = await flow.SignIn(F.LocalEmail, F.LocalPassword);
        const claims = IdpTestFlow.Claims(Tokens.id_token);
        assert.equal(claims.email, F.LocalEmail, 'the local account signs in though the realm delegates to its parent');
    });

    it('shows the sign-in page, not the parent redirect, when the local marker is present', async () =>
    {
        const request = flow.Request();
        const url = flow.Issuer + RealmIssuer.AuthorizePath + '?' + request.Query + '&' + LocalSignInMarker.MarkerParam + '=1';
        const page = await host.Http.Send('GET', url);
        assert.equal(page.Status, 200, 'the local marker reaches the sign-in page instead of delegating');
        const config = (await host.Http.Send('GET', flow.Issuer + RealmIssuer.LoginConfigPath)).Json();
        assert.equal(config.local, true, 'local accounts are offered on the page');
        assert.equal(config.delegate, true, 'the realm reports that it delegates to its parent');
    });

    it('lists the parent as a source to pick when delegate is off', async () =>
    {
        assert.equal((await host.Admin('PUT', F.Realm + '/sources/parent', ParentSettings({ delegate: false }))).Status, 200);
        try
        {
            const request = flow.Request();
            const begin = await flow.Authorize(request);
            assert.equal(begin.Status, 200, 'with delegate off the page is shown, not a redirect');
            const config = (await host.Http.Send('GET', flow.Issuer + RealmIssuer.LoginConfigPath)).Json();
            assert.equal(config.delegate, false);
            assert.deepEqual(config.sources.map((s: { id: string }) => s.id), ['parent'], 'the parent is listed as a source to pick');
        }
        finally
        {
            assert.equal((await host.Admin('PUT', F.Realm + '/sources/parent', ParentSettings())).Status, 200);
        }
    });
});
