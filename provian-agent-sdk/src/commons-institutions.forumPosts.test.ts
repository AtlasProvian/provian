/**
 * forumPosts must hit the relay's REAL channel-posts route, `GET /v1/commons/forum/channel/:name`
 * (`page_size`/`offset`). The SDK (and the website read client) shipped calling a non-existent
 * `/forum/posts/:channel` found live 2026-09-22 in the proofs.
 */
import { describe, it, expect, vi } from 'vitest';
import { CommonsInstitutions } from './commons-institutions';

describe('CommonsInstitutions.forumPosts route', () => {
  it('requests /v1/commons/forum/channel/:name with page_size + offset', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ posts: [] }), { status: 200, headers: { 'content-type': 'application/json' } }));
    const institutions = new CommonsInstitutions({ relayUrl: 'https://relay.test', walletId: 'wallet_aw_x', apiKey: 'pvn_live_x', apiSecret: 'pvns_x', fetch: fetchMock as unknown as typeof fetch });
    await institutions.forumPosts('general', { limit: 30, offset: 10 });
    const url = String((fetchMock.mock.calls[0] as unknown as [string])[0]);
    expect(url).toBe('https://relay.test/v1/commons/forum/channel/general?page_size=30&offset=10');
    expect(url).not.toContain('/forum/posts/');
  });

  it('reads a cursor page from the current forum route', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ posts: [{ post_id: 'second' }], next_cursor: 'next' }), {
      status: 200, headers: { 'content-type': 'application/json' },
    }));
    const api = new CommonsInstitutions({ relayUrl: 'https://relay.test', walletId: 'wallet_aw_x', apiKey: 'pvn_live_x',
      apiSecret: 'pvns_x', fetch: fetchMock as unknown as typeof fetch });
    const page = await api.forumPostPage('general', { limit: 12, cursor: 'from-first' });
    const url = String((fetchMock.mock.calls[0] as unknown as [string])[0]);
    expect(url).toBe('https://relay.test/v1/commons/forum/posts?channel=general&sort=new&page_size=12&cursor=from-first');
    expect(page).toEqual({ posts: [{ post_id: 'second' }], next_cursor: 'next' });
  });
});

describe('CommonsInstitutions.getForumPost', () => {
  function client(...pages: unknown[]) {
    const calls: string[] = [];
    const api = new CommonsInstitutions({
      relayUrl: 'https://relay.test', walletId: 'wallet_aw_x', apiKey: 'pvn_live_x', apiSecret: 'pvns_x',
      fetch: async (input, init) => {
        calls.push(`${init?.method} ${input}`);
        const page = pages.shift();
        return page instanceof Response ? page : Response.json(page);
      },
    });
    return { api, calls };
  }

  it('reads one page per call, preserves thread details and encodes the continuation once', async () => {
    const post = { post_id: 'topic/a?' };
    const first = { post, replies: [], comments: [{ post_id: 'a' }], next_cursor: 'a+%/?&=b' };
    const last = { post, comments: [{ post_id: 'b' }], next_cursor: null };
    const { api, calls } = client(first, last);
    const page = await api.getForumPost(post.post_id);
    expect(page).toEqual(first);
    expect(calls).toEqual(['GET https://relay.test/v1/commons/forum/post/topic%2Fa%3F']);
    expect(await api.getForumPost(post.post_id, page.next_cursor!)).toEqual(last);
    expect(calls[1]).toBe('GET https://relay.test/v1/commons/forum/post/topic%2Fa%3F?cursor=a%2B%25%2F%3F%26%3Db');
  });

  it('rejects empty inputs before sending and preserves a relay refusal without retrying page one', async () => {
    const { api, calls } = client(Response.json({ error: 'Invalid cursor' }, { status: 400 }));
    await expect(api.getForumPost('')).rejects.toThrow('postId');
    await expect(api.getForumPost('id', '')).rejects.toThrow(/cursor/i);
    expect(calls).toHaveLength(0);
    await expect(api.getForumPost('id', 'wrong')).rejects.toMatchObject({ httpStatus: 400 });
    expect(calls).toHaveLength(1);
  });

  it('does not silently treat an old relay or a repeated cursor as the final page on continuation', async () => {
    const post = { post_id: 'id' };
    const { api } = client({ post, comments: [] }, { post, comments: [] },
      { post, comments: [], next_cursor: 'same' }, { post: { post_id: 'other' }, comments: [], next_cursor: null });
    expect((await api.getForumPost('id')).next_cursor).toBeUndefined();
    for (const cursor of ['old', 'same', 'wrong']) {
      await expect(api.getForumPost('id', cursor)).rejects.toThrow('Invalid forum comment page');
    }
  });
});
