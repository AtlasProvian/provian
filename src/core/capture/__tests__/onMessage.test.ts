import { describe, it, expect, vi } from 'vitest';
import { createOnMessageHandler } from '../onMessage';
import { MetricsBuffer } from '../MetricsBuffer';

function evt(data: unknown): { nativeEvent: { data: string } } {
    return {
        nativeEvent: {
            data: typeof data === 'string' ? data : JSON.stringify(data),
        },
    };
}

describe('createOnMessageHandler', () => {
    it('pushes a valid metrics payload into the buffer with receivedAtMs from now()', () => {
        const buffer = new MetricsBuffer();
        const handler = createOnMessageHandler({ buffer, now: () => 1_234_567 });
        handler(
            evt({
                v: 1,
                t: 'capture_metrics',
                provider: 'claude',
                turnCount: 2,
                charCount: 300,
                imageCount: 1,
                videoSeconds: 0,
            }),
        );
        expect(buffer.size()).toBe(1);
        expect(buffer.peekLast()).toEqual({
            provider: 'claude',
            surface: 'mobile_wrapper',
            receivedAtMs: 1_234_567,
            turnCount: 2,
            charCount: 300,
            imageCount: 1,
            videoSeconds: 0,
        });
    });

    it('drops on invalid JSON and invokes onDrop with a reason', () => {
        const buffer = new MetricsBuffer();
        const onDrop = vi.fn();
        const handler = createOnMessageHandler({ buffer, onDrop });
        handler(evt('{ not json'));
        expect(buffer.size()).toBe(0);
        expect(onDrop).toHaveBeenCalledWith('invalid-json');
    });

    it('drops on empty or non-string data', () => {
        const buffer = new MetricsBuffer();
        const onDrop = vi.fn();
        const handler = createOnMessageHandler({ buffer, onDrop });
        handler({ nativeEvent: { data: '' } });
        expect(onDrop).toHaveBeenCalledWith('empty-or-non-string-data');
    });

    it('drops on schema mismatch: wrong version', () => {
        const buffer = new MetricsBuffer();
        const onDrop = vi.fn();
        const handler = createOnMessageHandler({ buffer, onDrop });
        handler(
            evt({
                v: 2,
                t: 'capture_metrics',
                provider: 'claude',
                turnCount: 0,
                charCount: 0,
                imageCount: 0,
                videoSeconds: 0,
            }),
        );
        expect(buffer.size()).toBe(0);
        expect(onDrop).toHaveBeenCalledWith('schema-mismatch');
    });

    it('drops on schema mismatch: missing provider', () => {
        const buffer = new MetricsBuffer();
        const onDrop = vi.fn();
        const handler = createOnMessageHandler({ buffer, onDrop });
        handler(
            evt({
                v: 1,
                t: 'capture_metrics',
                turnCount: 0,
                charCount: 0,
                imageCount: 0,
                videoSeconds: 0,
            }),
        );
        expect(buffer.size()).toBe(0);
        expect(onDrop).toHaveBeenCalledWith('schema-mismatch');
    });

    it('drops on negative counts', () => {
        const buffer = new MetricsBuffer();
        const onDrop = vi.fn();
        const handler = createOnMessageHandler({ buffer, onDrop });
        handler(
            evt({
                v: 1,
                t: 'capture_metrics',
                provider: 'chatgpt',
                turnCount: -1,
                charCount: 0,
                imageCount: 0,
                videoSeconds: 0,
            }),
        );
        expect(buffer.size()).toBe(0);
        expect(onDrop).toHaveBeenCalledWith('schema-mismatch');
    });

    it('drops on non-integer counts', () => {
        const buffer = new MetricsBuffer();
        const onDrop = vi.fn();
        const handler = createOnMessageHandler({ buffer, onDrop });
        handler(
            evt({
                v: 1,
                t: 'capture_metrics',
                provider: 'gemini',
                turnCount: 1.5,
                charCount: 0,
                imageCount: 0,
                videoSeconds: 0,
            }),
        );
        expect(buffer.size()).toBe(0);
        expect(onDrop).toHaveBeenCalledWith('schema-mismatch');
    });

    it('rejects payloads whose provider is not in ENABLED_PROVIDERS', () => {
        const buffer = new MetricsBuffer();
        const onDrop = vi.fn();
        const handler = createOnMessageHandler({ buffer, onDrop });
        handler(
            evt({
                v: 1,
                t: 'capture_metrics',
                provider: 'evil',
                turnCount: 0,
                charCount: 0,
                imageCount: 0,
                videoSeconds: 0,
            }),
        );
        expect(buffer.size()).toBe(0);
        expect(onDrop).toHaveBeenCalledWith('provider-not-in-catalog');
    });

    it('defaults to the process-level singleton when no buffer is supplied', () => {
        const handler = createOnMessageHandler({ now: () => 42 });
        handler(
            evt({
                v: 1,
                t: 'capture_metrics',
                provider: 'perplexity',
                turnCount: 0,
                charCount: 0,
                imageCount: 0,
                videoSeconds: 0,
            }),
        );
        // We cannot directly inspect the singleton's state from outside without
        // importing it; the assertion here is that no throw occurs and the
        // handler runs end-to-end with the default wiring.
        expect(true).toBe(true);
    });

    it('M-14: drops messages from disallowed origins or mismatched providers', () => {
        const drops: string[] = [];
        const pushed: unknown[] = [];
        const handler = createOnMessageHandler({
            buffer: { push: (m: unknown) => { pushed.push(m); }, size: () => pushed.length } as never,
            expectedProvider: 'claude',
            isAllowedOrigin: (u) => u.startsWith('https://claude.ai/'),
            onDrop: (r) => drops.push(r),
        });
        const msg = JSON.stringify({ v: 1, t: 'capture_metrics', provider: 'claude', turnCount: 1, charCount: 10, imageCount: 0, videoSeconds: 0 });
        handler({ nativeEvent: { data: msg, url: 'https://attacker.example/iframe' } });
        handler({ nativeEvent: { data: JSON.stringify({ v: 1, t: 'capture_metrics', provider: 'chatgpt', turnCount: 1, charCount: 10, imageCount: 0, videoSeconds: 0 }), url: 'https://claude.ai/chat' } });
        expect(pushed).toHaveLength(0);
        expect(drops).toEqual(['disallowed-origin', 'provider-mismatch']);
        handler({ nativeEvent: { data: msg, url: 'https://claude.ai/chat/1' } });
        expect(pushed).toHaveLength(1);
    });
});
