// Full backup run, verify and fetch share one lock on the server: a 409 means another one is running. Instead of
// an error, follow the job that holds the lock.
import { api, ApiError } from '#lib/api.ts';

export function orRunning(start: () => Promise<{ job_id: string }>): () => Promise<{ job_id: string }> {
	return async () => {
		try {
			return await start();
		} catch (e) {
			if (e instanceof ApiError && e.status === 409) {
				const c = await api.backupFull.config().catch(() => null);
				if (c?.job_id) return { job_id: c.job_id };
			}
			throw e;
		}
	};
}
