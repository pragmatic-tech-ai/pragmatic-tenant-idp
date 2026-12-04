import { createHash } from 'node:crypto';
import { RealmRoleResolver, RealmRoleScope, SignInFacts } from '@pragmatic-tech-ai/pragmatic-identity-realm';
import { AuditEvent, AuditEventKind } from '@pragmatic-tech-ai/pragmatic-identity';
import type { IApplicationCatalogue, IAuditSink } from '@pragmatic-tech-ai/pragmatic-identity';
import type { IdpRealmSet } from './idp-realm-set.js';
import type { IdpRealm } from './idp-realm.js';
import { RealmSignIn } from './realm-sign-in.js';
import type { RealmTokenIssuer } from './realm-token-issuer.js';
import type { AccessTokenIssuer } from './tokens/access-token-issuer.js';
import type { ClientAssertionVerifier } from './clients/client-assertion-verifier.js';
import type { OidcClient, SqlIdpClientStore } from './sql-idp-client-store.js';
import type { SqlAuthorizationCodeStore } from './sql-authorization-code-store.js';
import { RefreshOutcome, type SqlRefreshTokenStore } from './sql-refresh-token-store.js';
import type { SqlSsoSessionStore } from './sql-sso-session-store.js';
import { RealmSourceKind } from './tenant-idp-options.js';

/** The answer of a form-bodied protocol endpoint (token, revocation): a status and a JSON body. */
export class ProtocolReply
{
    public constructor(public readonly Status: number, public readonly Body: Record<string, unknown>)
    {
        Object.freeze(this);
    }
}

/**
 * A client's credentials: `client_secret_basic` (RFC 6749 §2.3.1), `client_secret_post` fields, or `none` (a public
 * client: `client_id` in the form and no secret at all, RFC 8252 section 8.4). `Secret` is undefined only when the
 * request carried no credential in any form; any Authorization header counts as one (a public client may present none).
 */
export class ClientCredentials
{
    private static readonly ClientIdField = 'client_id';
    private static readonly ClientSecretField = 'client_secret';
    private static readonly BasicPrefix = 'basic ';
    private static readonly Base64 = 'base64';
    private static readonly Utf8 = 'utf8';
    private static readonly Colon = ':';
    private static readonly NoValue = '';
    private static readonly Plus = /\+/g;
    private static readonly Space = ' ';

    private constructor(public readonly ClientId: string, public readonly Secret: string | undefined)
    {
    }

    public static From(form: URLSearchParams, authorization: string | undefined): ClientCredentials
    {
        const C = ClientCredentials;
        if (authorization !== undefined && authorization.toLowerCase().startsWith(C.BasicPrefix))
        {
            const decoded = Buffer.from(authorization.slice(C.BasicPrefix.length).trim(), C.Base64).toString(C.Utf8);
            const colon = decoded.indexOf(C.Colon);
            if (colon > 0)
            {
                return new ClientCredentials(C.FormDecode(decoded.slice(0, colon)), C.FormDecode(decoded.slice(colon + 1)));
            }
        }
        if (authorization !== undefined)
        {
            // Any Authorization header (an unreadable Basic one, another scheme) is a credential presented: never `none`
            // (RFC 6749 section 2.3: one authentication method per request).
            return new ClientCredentials(form.get(C.ClientIdField) ?? C.NoValue, form.get(C.ClientSecretField) ?? C.NoValue);
        }
        return new ClientCredentials(form.get(C.ClientIdField) ?? C.NoValue, form.get(C.ClientSecretField) ?? undefined);
    }

    /** RFC 6749 §2.3.1: the Basic user and password are form-urlencoded. */
    private static FormDecode(value: string): string
    {
        try
        {
            return decodeURIComponent(value.replace(ClientCredentials.Plus, ClientCredentials.Space));
        }
        catch
        {
            return ClientCredentials.NoValue;
        }
    }
}

/**
 * `POST <issuer>/protocol/openid-connect/token` (form-encoded, RFC 6749 §3.2): the client authenticates by its kind (a
 * confidential client's secret; a public client's `none`, `ClientCredentials`); the authorization code grant
 * (single-use code, PKCE S256, the same redirect URI; the account still active and its credentials unchanged since the
 * sign-in) and the refresh token grant (a rotating token of the client: a refresh uses it up and answers the next one;
 * a reused token revokes its family; the account checked again and the roles resolved again). Every refusal is
 * `invalid_grant` / `invalid_client` / `unsupported_grant_type`, nothing more.
 */
export class TokenEndpoint
{
    private static readonly GrantTypeField = 'grant_type';
    private static readonly AuthorizationCodeGrant = 'authorization_code';
    private static readonly RefreshTokenGrant = 'refresh_token';
    private static readonly ClientCredentialsGrant = 'client_credentials';
    private static readonly CodeField = 'code';
    private static readonly VerifierField = 'code_verifier';
    private static readonly RedirectField = 'redirect_uri';
    private static readonly RefreshTokenField = 'refresh_token';
    private static readonly ClientAssertionField = 'client_assertion';
    private static readonly ClientAssertionTypeField = 'client_assertion_type';
    private static readonly JwtBearerAssertionType = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    private static readonly ResourceField = 'resource';
    private static readonly ErrorField = 'error';
    private static readonly InvalidGrant = 'invalid_grant';
    private static readonly InvalidClient = 'invalid_client';
    private static readonly InvalidTarget = 'invalid_target';
    private static readonly UnsupportedGrantType = 'unsupported_grant_type';
    private static readonly InvalidRequest = 'invalid_request';
    private static readonly RolesClaim = 'roles';
    private static readonly AppRolesClaim = 'app_roles';
    private static readonly MillisPerSecond = 1000;
    private static readonly AuditResourceKey = 'resource';
    private static readonly AuditRolesKey = 'roles';
    private static readonly AuditReasonKey = 'reason';
    private static readonly IdTokenField = 'id_token';
    private static readonly AccessTokenField = 'access_token';
    private static readonly TokenTypeField = 'token_type';
    private static readonly ExpiresInField = 'expires_in';
    private static readonly BearerType = 'Bearer';
    private static readonly HashAlgorithm = 'sha256';
    private static readonly Base64Url = 'base64url';
    private static readonly StatusOk = 200;
    private static readonly StatusBadRequest = 400;
    private static readonly StatusUnauthorized = 401;
    private static readonly NoValue = '';

    public constructor(
        private readonly realms: IdpRealmSet,
        private readonly clients: SqlIdpClientStore,
        private readonly codes: SqlAuthorizationCodeStore,
        private readonly refreshTokens: SqlRefreshTokenStore,
        private readonly sso: SqlSsoSessionStore,
        private readonly issuer: RealmTokenIssuer,
        private readonly assertions: ClientAssertionVerifier,
        private readonly accessIssuer: AccessTokenIssuer,
        private readonly roleResolver: RealmRoleResolver,
        private readonly applications: IApplicationCatalogue,
        private readonly audit: IAuditSink,
        private readonly now: () => Date = () => new Date())
    {
    }

    public async Handle(realmId: string, form: URLSearchParams, authorization: string | undefined): Promise<ProtocolReply>
    {
        const T = TokenEndpoint;
        const realm = this.realms.For(realmId);
        if (realm === undefined)
        {
            return T.Fail(T.StatusBadRequest, T.InvalidRequest);
        }
        const grantType = form.get(T.GrantTypeField);
        if (grantType === T.ClientCredentialsGrant)
        {
            return await this.ExchangeClientCredentials(realm, form);
        }
        if (grantType !== T.AuthorizationCodeGrant && grantType !== T.RefreshTokenGrant)
        {
            return T.Fail(T.StatusBadRequest, T.UnsupportedGrantType);
        }
        const credentials = ClientCredentials.From(form, authorization);
        const client = await this.clients.Authenticate(realm.Id, credentials.ClientId, credentials.Secret);
        if (client === undefined)
        {
            return T.Fail(T.StatusUnauthorized, T.InvalidClient);
        }
        return grantType === T.AuthorizationCodeGrant ? await this.ExchangeCode(realm, client, form) : await this.Refresh(realm, client, form);
    }

    /**
     * `grant_type=client_credentials` with a `private_key_jwt` client assertion (RFC 7523). The assertion authenticates
     * the service account (and is one-shot: its `jti` is consumed here); only then is the `resource` checked, so an
     * unauthenticated caller learns nothing of which resources exist. A valid exchange yields a service `at+jwt` for
     * the one requested resource, with the tenant roles and that application's roles resolved now; no refresh, no ID
     * token. An invalid assertion or disabled account is `invalid_client`; an unknown resource is `invalid_target`.
     */
    private async ExchangeClientCredentials(realm: IdpRealm, form: URLSearchParams): Promise<ProtocolReply>
    {
        const T = TokenEndpoint;
        const assertion = form.get(T.ClientAssertionField) ?? T.NoValue;
        if (form.get(T.ClientAssertionTypeField) !== T.JwtBearerAssertionType || assertion === T.NoValue)
        {
            return await this.RefuseService(realm, T.StatusUnauthorized, T.InvalidClient);
        }
        const client = await this.assertions.Verify(realm.Id, assertion, realm.Issuer);
        if (client === undefined)
        {
            return await this.RefuseService(realm, T.StatusUnauthorized, T.InvalidClient);
        }
        const resource = form.get(T.ResourceField) ?? T.NoValue;
        if (resource === T.NoValue || (await this.applications.Application(realm.Id, resource)) === null)
        {
            return await this.RefuseService(realm, T.StatusBadRequest, T.InvalidTarget);
        }
        return await this.IssueServiceToken(realm, client, resource);
    }

    private async IssueServiceToken(realm: IdpRealm, client: OidcClient, resource: string): Promise<ProtocolReply>
    {
        const T = TokenEndpoint;
        const iat = Math.floor(this.now().getTime() / T.MillisPerSecond);
        const subject = RealmRoleResolver.ServicePrincipalPrefix + client.ClientId;
        const facts = new SignInFacts(subject, RealmRoleResolver.ServiceSource, subject, []);
        const resolved = await this.roleResolver.Resolve(new RealmRoleScope(realm.Id, realm.Settings.SourceIds()), facts);
        const appRoles = resolved.RolesOf(resource);
        const roleClaims: Record<string, unknown> = {
            [T.RolesClaim]: resolved.TenantRoles,
            [T.AppRolesClaim]: appRoles.length > 0 ? { [resource]: appRoles } : {},
        };
        const token = await this.accessIssuer.IssueService(realm, client, resource, subject, roleClaims, iat);
        await this.audit.Record(new AuditEvent(AuditEventKind.ServiceTokenIssued, realm.Id, subject, this.now(), new Map([
            [T.AuditResourceKey, resource],
            [T.AuditRolesKey, resolved.Qualified().join(' ')],
        ])));
        return T.ServiceToken(token.Token, token.ExpiresIn);
    }

    /** Audits a refused service-token request with the reason class only (never the assertion, key or which check failed). */
    private async RefuseService(realm: IdpRealm, status: number, reason: string): Promise<ProtocolReply>
    {
        const T = TokenEndpoint;
        await this.audit.Record(new AuditEvent(AuditEventKind.ServiceTokenRefused, realm.Id, null, this.now(), new Map([[T.AuditReasonKey, reason]])));
        return T.Fail(status, reason);
    }

    private async ExchangeCode(realm: IdpRealm, client: OidcClient, form: URLSearchParams): Promise<ProtocolReply>
    {
        const T = TokenEndpoint;
        const verifier = form.get(T.VerifierField) ?? T.NoValue;
        const code = form.get(T.CodeField) ?? T.NoValue;
        const redemption = await this.codes.Take(code);
        if (redemption.Replayed && redemption.ReplayedFamily !== undefined)
        {
            // RFC 6749 §4.1.2: a code used twice revokes what its first use issued.
            await this.refreshTokens.RevokeFamily(redemption.ReplayedFamily);
        }
        const grant = redemption.Grant;
        if (grant === undefined
            || grant.RealmId !== realm.Id
            || grant.ClientId !== client.ClientId
            || grant.RedirectUri !== (form.get(T.RedirectField) ?? T.NoValue)
            || verifier === T.NoValue
            || createHash(T.HashAlgorithm).update(verifier).digest(T.Base64Url) !== grant.CodeChallenge
            || !(await this.StillValid(realm, grant.SignIn))
            || (grant.SsoIdHash !== undefined && !(await this.sso.Exists(grant.SsoIdHash))))
        {
            return T.Fail(T.StatusBadRequest, T.InvalidGrant);
        }
        // The family first: its id is the access token's `sid`.
        const refresh = await this.refreshTokens.IssueFamily(realm.Id, client.ClientId, grant.SignIn, grant.SsoIdHash, realm.Settings.Tokens, T.FamilyLifetimeOf(realm, grant.SignIn));
        await this.codes.RecordFamily(code, refresh.FamilyId);
        const tokens = await this.issuer.Issue(realm, client, grant.SignIn, grant.Nonce, refresh.FamilyId);
        return T.Tokens(tokens.IdToken, tokens.AccessToken, tokens.ExpiresIn, refresh.Token);
    }

    /**
     * How long a sign-in's refresh family may live. A local account is checked at every refresh, so it gets the realm's
     * maximum; an upstream account is checked by its source only when the person signs in there again, so its family
     * ends with the SSO session lifetime (a person removed upstream loses access within it).
     */
    private static FamilyLifetimeOf(realm: IdpRealm, signIn: RealmSignIn): number
    {
        const tokens = realm.Settings.Tokens;
        return signIn.Source === RealmSourceKind.Local ? tokens.RefreshMaxMs : Math.min(tokens.RefreshMaxMs, tokens.SsoSessionMs);
    }

    private async Refresh(realm: IdpRealm, client: OidcClient, form: URLSearchParams): Promise<ProtocolReply>
    {
        const T = TokenEndpoint;
        const redeemed = await this.refreshTokens.Redeem(form.get(T.RefreshTokenField) ?? T.NoValue, realm.Id, client.ClientId);
        const grant = redeemed.Grant;
        if (redeemed.Outcome !== RefreshOutcome.Redeemed || grant === undefined)
        {
            return T.Fail(T.StatusBadRequest, T.InvalidGrant);
        }
        const profile = await realm.Profile(grant.SignIn.AccountId);
        if (profile === undefined || !profile.Active || await realm.IsStale(grant.SignIn.AccountId, grant.SignIn.AuthenticatedAt))
        {
            await this.refreshTokens.RevokeFamily(grant.FamilyId);
            return T.Fail(T.StatusBadRequest, T.InvalidGrant);
        }
        const old = grant.SignIn;
        const signIn = new RealmSignIn(old.AccountId, old.Source, old.Subject, old.Groups, profile.Email, profile.Name, old.EmailVerified, old.AuthenticatedAt);
        const tokens = await this.issuer.Issue(realm, client, signIn, undefined, grant.FamilyId);
        const next = await this.refreshTokens.Rotate(grant, signIn, realm.Settings.Tokens);
        if (next === undefined)
        {
            return T.Fail(T.StatusBadRequest, T.InvalidGrant);
        }
        return T.Tokens(tokens.IdToken, tokens.AccessToken, tokens.ExpiresIn, next);
    }

    /** The account still exists, is active, and its credentials did not change since the sign-in. */
    private async StillValid(realm: IdpRealm, signIn: RealmSignIn): Promise<boolean>
    {
        const profile = await realm.Profile(signIn.AccountId);
        return profile !== undefined && profile.Active && !(await realm.IsStale(signIn.AccountId, signIn.AuthenticatedAt));
    }

    private static Tokens(idToken: string, accessToken: string, expiresIn: number, refreshToken: string): ProtocolReply
    {
        const T = TokenEndpoint;
        return new ProtocolReply(T.StatusOk, {
            [T.IdTokenField]: idToken,
            [T.AccessTokenField]: accessToken,
            [T.TokenTypeField]: T.BearerType,
            [T.ExpiresInField]: expiresIn,
            [T.RefreshTokenField]: refreshToken,
        });
    }

    /** A service token answer: the `at+jwt` access token only — no ID token and no refresh token (RFC 6749 §4.4.3). */
    private static ServiceToken(accessToken: string, expiresIn: number): ProtocolReply
    {
        const T = TokenEndpoint;
        return new ProtocolReply(T.StatusOk, {
            [T.AccessTokenField]: accessToken,
            [T.TokenTypeField]: T.BearerType,
            [T.ExpiresInField]: expiresIn,
        });
    }

    private static Fail(status: number, error: string): ProtocolReply
    {
        return new ProtocolReply(status, { [TokenEndpoint.ErrorField]: error });
    }
}

/**
 * `POST <issuer>/protocol/openid-connect/revoke` (form-encoded, RFC 7009): the client (authenticated by its kind, a
 * public one by `client_id` alone) revokes one of its refresh tokens, which ends the token's family. Another client's
 * token is left alone (RFC 7009 §2.1: the token must belong to the client). The answer is 200 whether or not the token
 * was known or the client's; a bad client is 401.
 */
export class RevocationEndpoint
{
    private static readonly TokenField = 'token';
    private static readonly ErrorField = 'error';
    private static readonly InvalidClient = 'invalid_client';
    private static readonly InvalidRequest = 'invalid_request';
    private static readonly StatusOk = 200;
    private static readonly StatusBadRequest = 400;
    private static readonly StatusUnauthorized = 401;
    private static readonly NoValue = '';

    public constructor(
        private readonly realms: IdpRealmSet,
        private readonly clients: SqlIdpClientStore,
        private readonly refreshTokens: SqlRefreshTokenStore)
    {
    }

    public async Handle(realmId: string, form: URLSearchParams, authorization: string | undefined): Promise<ProtocolReply>
    {
        const R = RevocationEndpoint;
        const realm = this.realms.For(realmId);
        if (realm === undefined)
        {
            return new ProtocolReply(R.StatusBadRequest, { [R.ErrorField]: R.InvalidRequest });
        }
        const credentials = ClientCredentials.From(form, authorization);
        const client = await this.clients.Authenticate(realm.Id, credentials.ClientId, credentials.Secret);
        if (client === undefined)
        {
            return new ProtocolReply(R.StatusUnauthorized, { [R.ErrorField]: R.InvalidClient });
        }
        await this.refreshTokens.RevokeToken(form.get(R.TokenField) ?? R.NoValue, realm.Id, client.ClientId);
        return new ProtocolReply(R.StatusOk, {});
    }
}
