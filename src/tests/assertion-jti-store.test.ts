import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SqlTestSessions } from '@pragmatic-tech-ai/pragmatic-realm-adapters/testing';
import { SqlAssertionJtiStore } from '../sql-assertion-jti-store.js';

SqlTestSessions.Describe('assertion jti one-shot store', (makeSession, label) =>
{
    describe(label, () =>
    {
        it('records a jti the first time and recognises its replay until it expires', async () =>
        {
            const realm = 'tenant-1';
            let now = new Date('2026-01-01T00:00:00Z');
            const store = await SqlAssertionJtiStore.Open(await makeSession(), () => now);
            const exp = () => new Date(now.getTime() + 60_000);
            assert.equal(await store.Seen(realm, 'j1', exp()), false);
            assert.equal(await store.Seen(realm, 'j1', exp()), true);
            assert.equal(await store.Seen(realm, 'j2', exp()), false);
            now = new Date(now.getTime() + 61_000);
            assert.equal(await store.Seen(realm, 'j1', exp()), false);
        });

        it('separates jtis by realm', async () =>
        {
            const now = new Date('2026-01-01T00:00:00Z');
            const store = await SqlAssertionJtiStore.Open(await makeSession(), () => now);
            const exp = new Date(now.getTime() + 60_000);
            assert.equal(await store.Seen('tenant-1', 'j1', exp), false);
            assert.equal(await store.Seen('tenant-2', 'j1', exp), false);
            assert.equal(await store.Seen('tenant-1', 'j1', exp), true);
        });
    });
});
