// Passkeys (WebAuthn) in the browser: the server speaks base64url, the browser
// wants ArrayBuffers. These helpers translate both ways.
import { api } from '$lib/api/client';

export interface PasskeyRow {
	id: string;
	name: string;
	/** The panel address (host name) this passkey works on. */
	rp_id: string;
	created_at: string;
	last_used_at: string | null;
}

/** Passkeys need a browser that has them and a secure host name (not an IP address). */
export function passkeysSupported(): boolean {
	if (typeof window === 'undefined' || !window.PublicKeyCredential || !navigator.credentials) {
		return false;
	}
	const host = window.location.hostname;
	const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
	return !isIp && (window.location.protocol === 'https:' || host === 'localhost');
}

function toBuffer(value: string): ArrayBuffer {
	const b64 = value.replace(/-/g, '+').replace(/_/g, '/');
	const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
	const raw = atob(padded);
	const bytes = new Uint8Array(raw.length);
	for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
	return bytes.buffer;
}

function toBase64Url(buffer: ArrayBuffer | null): string | null {
	if (!buffer) return null;
	const bytes = new Uint8Array(buffer);
	let raw = '';
	for (const b of bytes) raw += String.fromCharCode(b);
	return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** A default name for a new passkey, from the device it is made on. */
export function defaultPasskeyName(): string {
	const ua = navigator.userAgent;
	if (/iPhone/.test(ua)) return 'iPhone';
	if (/iPad/.test(ua)) return 'iPad';
	if (/Android/.test(ua)) return 'Android phone';
	if (/Mac/.test(ua)) return 'Mac';
	if (/Windows/.test(ua)) return 'Windows PC';
	if (/Linux/.test(ua)) return 'Linux PC';
	return 'This device';
}

/** The message to show when the browser refuses or the person cancels. */
export function passkeyErrorMessage(err: unknown): string {
	if (err instanceof DOMException) {
		if (err.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out.';
		if (err.name === 'InvalidStateError') return 'This device already has a passkey for your account.';
		if (err.name === 'SecurityError') return 'Passkeys only work on the secure host name of this panel.';
		return 'This device could not use a passkey here.';
	}
	return err instanceof Error ? err.message : 'Unknown error';
}

/** Create a passkey on this device for the signed-in account. */
export async function registerPasskey(
	name: string,
	currentPassword: string,
	totpCode = ''
): Promise<PasskeyRow> {
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	const started = await api.post<{ challenge_id: string; options: any }>(
		'/auth/passkeys/register/start',
		{ current_password: currentPassword, ...(totpCode ? { totp_code: totpCode } : {}) }
	);
	const pk = started.options.publicKey;
	const created = (await navigator.credentials.create({
		publicKey: {
			...pk,
			challenge: toBuffer(pk.challenge),
			user: { ...pk.user, id: toBuffer(pk.user.id) },
			excludeCredentials: (pk.excludeCredentials ?? []).map((c: { id: string }) => ({
				...c,
				id: toBuffer(c.id)
			}))
		}
	})) as PublicKeyCredential | null;
	if (!created) throw new Error('No passkey was created.');
	const response = created.response as AuthenticatorAttestationResponse;
	return api.post<PasskeyRow>('/auth/passkeys/register/finish', {
		challenge_id: started.challenge_id,
		name,
		credential: {
			id: created.id,
			rawId: toBase64Url(created.rawId),
			type: created.type,
			extensions: {},
			response: {
				attestationObject: toBase64Url(response.attestationObject),
				clientDataJSON: toBase64Url(response.clientDataJSON)
			}
		}
	});
}

async function loginPost<T>(path: string, body: unknown): Promise<T> {
	const res = await fetch(`/api/v1${path}`, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(body),
		credentials: 'same-origin'
	});
	if (!res.ok) {
		const err = await res.json().catch(() => ({ error: 'Unknown error' }));
		throw new Error(
			res.status === 401
				? 'That passkey is not registered with an account on this panel.'
				: res.status === 429
					? 'Too many attempts. Wait a minute and try again.'
					: err.error
		);
	}
	return res.json();
}

/** Sign in with a passkey held by this device. Returns the access token. */
export async function passkeySignIn(): Promise<string> {
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	const started = await loginPost<{ challenge_id: string; options: any }>('/auth/passkey/start', {});
	const pk = started.options.publicKey;
	const got = (await navigator.credentials.get({
		publicKey: {
			...pk,
			challenge: toBuffer(pk.challenge),
			allowCredentials: (pk.allowCredentials ?? []).map((c: { id: string }) => ({
				...c,
				id: toBuffer(c.id)
			}))
		}
	})) as PublicKeyCredential | null;
	if (!got) throw new Error('No passkey was chosen.');
	const session = await loginPost<{ access_token: string }>('/auth/passkey/finish', {
		challenge_id: started.challenge_id,
		credential: assertionJson(got)
	});
	return session.access_token;
}

/** A passkey's signed answer, as the server reads it. */
function assertionJson(got: PublicKeyCredential) {
	const response = got.response as AuthenticatorAssertionResponse;
	return {
		id: got.id,
		rawId: toBase64Url(got.rawId),
		type: got.type,
		extensions: {},
		response: {
			authenticatorData: toBase64Url(response.authenticatorData),
			clientDataJSON: toBase64Url(response.clientDataJSON),
			signature: toBase64Url(response.signature),
			userHandle: toBase64Url(response.userHandle)
		}
	};
}

/** A passkey answer for an AI Guard confirmation (`reauth.passkey`). */
export interface PasskeyProof {
	challenge_id: string;
	credential: ReturnType<typeof assertionJson>;
}

/**
 * The one step a passkey confirmation is for. The server keeps it with the
 * challenge and takes the answer only for that same step.
 */
export type ReauthScope =
	| { kind: 'approve'; action_id: number }
	| { kind: 'redeem'; token: string }
	| { kind: 'guard_off' }
	| { kind: 'canary'; domain: string }
	| { kind: 'fleet_create' }
	| { kind: 'fleet_raise'; peer_id: number };

/** Two scopes name the same step. */
export function sameScope(a: ReauthScope | null, b: ReauthScope | null): boolean {
	return a !== null && b !== null && JSON.stringify(a) === JSON.stringify(b);
}

/**
 * This browser can use passkeys here, this page is one of the panel's own
 * addresses for passkeys, and the signed-in account has one for it.
 */
export async function hasPasskeyHere(): Promise<boolean> {
	if (!passkeysSupported()) return false;
	try {
		const host = window.location.hostname.toLowerCase().replace(/\.+$/, '');
		const [where, keys] = await Promise.all([
			api.get<{ allowed: boolean }>(`/admin/guard/reauth/passkey/allowed?origin=${encodeURIComponent(window.location.origin)}`),
			passkeyApi.list()
		]);
		return where.allowed && keys.some((p) => p.rp_id === host);
	} catch {
		return false;
	}
}

/** The confirmation was stopped (dialog closed, another step chosen). */
export class PasskeyCancelled extends Error {
	constructor() {
		super('The passkey confirmation was stopped.');
		this.name = 'PasskeyCancelled';
	}
}

/**
 * Confirm one AI Guard step (`scope`) with one of the signed-in account's
 * passkeys (the device checks fingerprint, face or PIN). Send the result as
 * `reauth: { passkey }` with that same step, from this session, within two
 * minutes; it works once. `signal` stops the browser's passkey prompt; a
 * stopped confirmation throws {@link PasskeyCancelled}.
 */
export async function passkeyConfirm(scope: ReauthScope, signal?: AbortSignal): Promise<PasskeyProof> {
	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	let started: { challenge_id: string; options: any };
	try {
		started = await api.post('/admin/guard/reauth/passkey/start', { scope }, { signal });
	} catch (err) {
		if (signal?.aborted) throw new PasskeyCancelled();
		throw err;
	}
	if (signal?.aborted) throw new PasskeyCancelled();
	const pk = started.options.publicKey;
	let got: PublicKeyCredential | null;
	try {
		got = (await navigator.credentials.get({
			signal,
			publicKey: {
				...pk,
				challenge: toBuffer(pk.challenge),
				allowCredentials: (pk.allowCredentials ?? []).map((c: { id: string }) => ({
					...c,
					id: toBuffer(c.id)
				}))
			}
		})) as PublicKeyCredential | null;
	} catch (err) {
		if (signal?.aborted) throw new PasskeyCancelled();
		throw err;
	}
	if (signal?.aborted) throw new PasskeyCancelled();
	if (!got) throw new Error('No passkey was chosen.');
	return { challenge_id: started.challenge_id, credential: assertionJson(got) };
}

export const passkeyApi = {
	list: () => api.get<PasskeyRow[]>('/auth/passkeys'),
	remove: (id: string) => api.del<void>(`/auth/passkeys/${id}`)
};
