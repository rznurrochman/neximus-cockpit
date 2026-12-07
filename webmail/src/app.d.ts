// See https://svelte.dev/docs/kit/types#app.d.ts
declare global {
	namespace App {
		interface PageState {
			/** phone: a message is open (browser Back closes it) */
			reading?: boolean;
		}
	}
}
export {};
