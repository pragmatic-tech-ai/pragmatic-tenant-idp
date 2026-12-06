import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from 'jose';
import type { JWK } from 'jose';
import type { SqlIdpClientStore } from '../sql-idp-client-store.js';
import type { SqlAssertionJtiStore } from '../sql-assertion-jti-store.js';
import type { OidcClient } from './oidc-client.js';

/**
 * Verifies a service account's `private_key_jwt` client assertion (RFC 7523). The assertion must carry a header `alg`
 * of ES256 or RS256 and a `kid` registered to the presenting account, be signed by that account's registered public
 * key (no cross-account key confusion), name the account as both `iss` and `sub`, be addressed to the token endpoint
 * (`aud`), live at most 60s (`exp - iat`), be dated no later than now, and carry an unseen `jti`. The account must be
 * enabled. Any failed check — and an unknown, non-service, or disabled account — yields `undefined` and nothing more:
 * the caller turns that into `invalid_client` without ever revealing which check failed.
 */
export class ClientAssertionVerifier
{
    /** The only assertion algorithms honoured — also the only keys the admin API registers (an other key could never sign one). */
    public static readonly AllowedAlgorithms: readonly string[] = ['ES256', 'RS256'];
    /** ES256 is ECDSA over P-256 (RFC 7518 §3.4): an ES256 key on another curve could never verify. */
    public static readonly Es256Curve = 'P-256';
    private static readonly RequiredClaims: readonly string[] = ['iss', 'sub', 'exp', 'iat', 'jti'];
    private static readonly MaxAssertionLifetimeSeconds = 60;
    private static readonly DefaultSkewSeconds = 5;
    private static readonly MaxAssertionLength = 8192;
    private static readonly MsPerSecond = 1000;

    public constructor(
        private readonly clients: SqlIdpClientStore,
        private readonly jtis: SqlAssertionJtiStore,
        private readonly now: () => Date = () => new Date(),
        private readonly skewSeconds: number = ClientAssertionVerifier.DefaultSkewSeconds)
    {
    }

    /** The enabled service-account client the assertion authenticates as, or `undefined` for any invalid assertion. */
    public async Verify(realmId: string, assertion: string, expectedAudience: string): Promise<OidcClient | undefined>
    {
        const V = ClientAssertionVerifier;
        if (typeof assertion !== 'string' || assertion.length === 0 || assertion.length > V.MaxAssertionLength)
        {
            return undefined;
        }
        try
        {
            return await this.Check(realmId, assertion, expectedAudience);
        }
        catch
        {
            return undefined;
        }
    }

    private async Check(realmId: string, assertion: string, expectedAudience: string): Promise<OidcClient | undefined>
    {
        const V = ClientAssertionVerifier;
        const header = decodeProtectedHeader(assertion);
        if (typeof header.alg !== 'string' || !V.AllowedAlgorithms.includes(header.alg) || typeof header.kid !== 'string' || header.kid.length === 0)
        {
            return undefined;
        }
        const claimed = decodeJwt(assertion);
        if (typeof claimed.sub !== 'string' || claimed.sub.length === 0)
        {
            return undefined;
        }
        const clientId = claimed.sub;
        const client = await this.clients.Find(realmId, clientId);
        if (client === undefined || !client.IsServiceAccount || !client.Enabled)
        {
            return undefined;
        }
        if (!client.Keys.some(key => key.KeyId === header.kid))
        {
            return undefined;
        }
        const now = this.now();
        const jwks = createLocalJWKSet({ keys: client.Keys.map(key => key.ToJson() as JWK) });
        const { payload } = await jwtVerify(assertion, jwks, {
            algorithms: [...V.AllowedAlgorithms],
            audience: expectedAudience,
            currentDate: now,
            clockTolerance: this.skewSeconds,
            requiredClaims: [...V.RequiredClaims],
        });
        if (payload.iss !== clientId || payload.sub !== clientId)
        {
            return undefined;
        }
        if (typeof payload.iat !== 'number' || typeof payload.exp !== 'number' || typeof payload.jti !== 'string' || payload.jti.length === 0)
        {
            return undefined;
        }
        const nowSeconds = Math.floor(now.getTime() / V.MsPerSecond);
        if (payload.iat > nowSeconds + this.skewSeconds || payload.exp - payload.iat > V.MaxAssertionLifetimeSeconds)
        {
            return undefined;
        }
        if (await this.jtis.Seen(realmId, payload.jti, new Date(payload.exp * V.MsPerSecond)))
        {
            return undefined;
        }
        return client;
    }
}
