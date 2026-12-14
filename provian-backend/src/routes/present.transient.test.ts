/**
 * POST /v1/present/verify answers a check it could not make with a 503, never with a refusal a
 * gate would record as its answer. The verifier is replaced so the route's mapping is what is tested.
 */
import { describe, it, expect, jest, beforeEach } from '@jest/globals';
import express from 'express';
import request from 'supertest';
import type { PresentationRefusal } from '../core/presentation/verify';

const verifyMock = jest.fn<(...args: unknown[]) => Promise<{ valid: false; reason: PresentationRefusal }>>();
jest.mock('../core/presentation/verify', () => {
  const actual = jest.requireActual<typeof import('../core/presentation/verify')>('../core/presentation/verify');
  return { ...actual, verifyPresentation: (...args: unknown[]) => verifyMock(...args) };
});

import { createPresentRouter } from './present';

function app() {
  const a = express();
  a.use(express.json());
  a.use('/v1/present', createPresentRouter({ env: {} }));
  return a;
}
const body = { presentation: { v: 1 }, audience: 'gate.example.com', challenge: 'chal-abcdefghijklmnop' };

describe('POST /v1/present/verify — a check that could not be made', () => {
  beforeEach(() => { verifyMock.mockReset(); });
  it('answers 503 retryable for onchain_check_unavailable', async () => {
    verifyMock.mockResolvedValue({ valid: false, reason: 'onchain_check_unavailable' });
    const res = await request(app()).post('/v1/present/verify').send(body);
    expect(verifyMock).toHaveBeenCalledTimes(1);
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ valid: false, error: 'onchain_check_unavailable', retryable: true });
  });
  it('RED control: a definite refusal stays a 200 valid:false with its reason', async () => {
    verifyMock.mockResolvedValue({ valid: false, reason: 'pe_fact_proof_onchain_invalid' });
    const res = await request(app()).post('/v1/present/verify').send(body);
    expect(verifyMock).toHaveBeenCalledTimes(1);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ valid: false, reason: 'pe_fact_proof_onchain_invalid' });
  });
});
