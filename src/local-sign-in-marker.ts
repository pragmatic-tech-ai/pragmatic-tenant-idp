/**
 * The marker a request carries to reach a delegate realm's local sign-in page instead of being sent straight to the
 * parent (`pragmatic_local`). A realm that delegates human login to its parent redirects the browser there by default;
 * this marker is how a local account still signs in — the break-glass Owner, a small client's accounts, an e2e test
 * identity. Like the sign-in notice, it is never part of the OIDC request: `Strip` takes it out before validation, so
 * it never rides along to a client or the parent, and it carries no value of its own.
 */
export class LocalSignInMarker
{
    public static readonly MarkerParam = 'pragmatic_local';

    /** Whether a request asks for the local sign-in page (the marker is present). */
    public static Requested(query: string): boolean
    {
        return new URLSearchParams(query).has(LocalSignInMarker.MarkerParam);
    }

    /** The query without the marker; unchanged (byte for byte) when it carries none. */
    public static Strip(query: string): string
    {
        const params = new URLSearchParams(query);
        if (!params.has(LocalSignInMarker.MarkerParam))
        {
            return query;
        }
        params.delete(LocalSignInMarker.MarkerParam);
        return params.toString();
    }
}
