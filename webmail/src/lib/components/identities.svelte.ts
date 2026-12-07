// Identities cache shared by compose windows and settings.
import { api } from '../api';
import type { Identity } from '../types';

class Identities {
	list = $state<Identity[]>([]);
	private loading: Promise<void> | null = null;
	load(force = false): Promise<void> {
		if (this.list.length && !force) return Promise.resolve();
		if (!this.loading || force)
			this.loading = api
				.identities()
				.then((l) => void (this.list = l))
				.catch(() => void (this.list = []))
				.finally(() => (this.loading = null));
		return this.loading;
	}
}
export const identities = new Identities();
