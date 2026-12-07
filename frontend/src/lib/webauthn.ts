// WebAuthn helpers (phase 12 F4): the server sends options with binary fields as base64url (like
// PublicKeyCredential.toJSON()); the browser API wants ArrayBuffers, and the answer goes back as base64url again.

export function b64uToBuf(s: string): ArrayBuffer {
	const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
	const bin = atob(b64);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out.buffer;
}

export function bufToB64u(b: ArrayBuffer | ArrayBufferView): string {
	const bytes = b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
	let bin = '';
	for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export const webauthnSupported = () => typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials;

type Desc = { type: string; id: string; transports?: string[] };

/** navigator.credentials.create() from the server's creation options; returns the JSON the server expects. */
export async function createPasskey(o: Record<string, unknown>): Promise<unknown> {
	const user = o.user as { id: string; name: string; displayName: string };
	const publicKey = {
		...o,
		challenge: b64uToBuf(o.challenge as string),
		user: { ...user, id: b64uToBuf(user.id) },
		excludeCredentials: ((o.excludeCredentials as Desc[]) ?? []).map((c) => ({ ...c, id: b64uToBuf(c.id) }))
	} as unknown as PublicKeyCredentialCreationOptions;
	const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
	if (!cred) throw new Error('No passkey was created.');
	const r = cred.response as AuthenticatorAttestationResponse;
	return {
		id: cred.id,
		rawId: bufToB64u(cred.rawId),
		type: cred.type,
		response: {
			clientDataJSON: bufToB64u(r.clientDataJSON),
			attestationObject: bufToB64u(r.attestationObject),
			transports: typeof r.getTransports === 'function' ? r.getTransports() : []
		}
	};
}

/** navigator.credentials.get() from the server's request options; returns the JSON the server expects. */
export async function getPasskey(o: Record<string, unknown>): Promise<unknown> {
	const publicKey = {
		...o,
		challenge: b64uToBuf(o.challenge as string),
		allowCredentials: ((o.allowCredentials as Desc[]) ?? []).map((c) => ({ ...c, id: b64uToBuf(c.id) }))
	} as unknown as PublicKeyCredentialRequestOptions;
	const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
	if (!cred) throw new Error('No passkey was chosen.');
	const r = cred.response as AuthenticatorAssertionResponse;
	return {
		id: cred.id,
		rawId: bufToB64u(cred.rawId),
		type: cred.type,
		response: {
			clientDataJSON: bufToB64u(r.clientDataJSON),
			authenticatorData: bufToB64u(r.authenticatorData),
			signature: bufToB64u(r.signature),
			userHandle: r.userHandle ? bufToB64u(r.userHandle) : null
		}
	};
}

/** user cancelled / timed out (NotAllowedError): not worth an error toast */
export const isAbort = (e: unknown) => e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'AbortError');
