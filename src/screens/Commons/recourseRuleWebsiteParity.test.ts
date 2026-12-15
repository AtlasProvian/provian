import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

describe('M-18 website signed Recourse membership rule parity', () => {
    it('vendors the exact signed membership rule into provian-website and reads it dynamically', () => {
        const canonical = readFileSync(resolve(process.cwd(), 'config/policy/recourse-membership.signed.json'), 'utf8');
        const vendored = readFileSync(resolve(process.cwd(), 'provian-website/src/data/recourse-membership.signed.json'), 'utf8');
        expect(vendored).toBe(canonical);

        const page = readFileSync(resolve(process.cwd(), 'provian-website/src/app/recourse/page.tsx'), 'utf8');
        expect(page).toContain('@/data/recourse-membership.signed.json');
        expect(page).not.toContain('100 PVT');
    });
});
