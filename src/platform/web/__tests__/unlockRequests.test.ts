import { expect, it } from 'vitest';
import { requestVaultAccess, settleUnlockRequest, subscribeUnlockRequests, type UnlockRequest } from '../unlockRequests';

it('keeps the active backup prompt intact when a background request joins the queue', async () => {
    const prompts: UnlockRequest[] = [];
    const stop = subscribeUnlockRequests(request => {
        if (request) prompts.push(request);
    });
    const backup = requestVaultAccess('Show words', 'reveal');
    const background = requestVaultAccess('Open', 'unlock');
    expect(prompts.map(p => p.mode)).toEqual(['reveal']);
    settleUnlockRequest(prompts[0].id);
    await backup;
    expect(prompts.map(p => p.mode)).toEqual(['reveal', 'unlock']);
    settleUnlockRequest(prompts[1].id);
    await background;
    stop();
});
