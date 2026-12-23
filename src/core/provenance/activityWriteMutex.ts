import { Mutex } from 'async-mutex';

// Restore and ordinary activity writes share the tier and the chain head.
// Keep the read, merge and commit together even when a flush is scheduled.
export const activityWriteMutex = new Mutex();
