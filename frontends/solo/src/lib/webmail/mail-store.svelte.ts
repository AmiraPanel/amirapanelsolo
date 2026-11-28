/**
 * Session-wide webmail state (profile, settings, folders, compose, live
 * status), created by the `(mail)` layout and shared through context.
 */
import { getContext, setContext } from 'svelte';
import {
	DEFAULT_SETTINGS,
	webmailApi,
	type FullMessage,
	type MailAddress,
	type SpecialUse,
	type WebmailFolder,
	type WebmailMe,
	type WebmailSettings
} from '$lib/api/webmail';
import type { LiveStatus } from './events';

export type ComposeMode = 'new' | 'reply' | 'reply_all' | 'forward' | 'draft';

export interface ComposeInit {
	mode: ComposeMode;
	/** The message replied to / forwarded / the draft being resumed. */
	original?: FullMessage;
	to?: MailAddress[];
	subject?: string;
	/** Optional initial body (plain text) for mailto: links. */
	body?: string;
}

export class MailStore {
	me = $state<WebmailMe | null>(null);
	/** Panel user who opened this session with one-click webmail, if any. */
	openedBy = $state<string | null>(null);
	settings = $state<WebmailSettings>({ ...DEFAULT_SETTINGS });
	settingsLoaded = $state(false);
	folders = $state<WebmailFolder[]>([]);
	foldersLoaded = $state(false);
	foldersError = $state('');
	liveStatus = $state<LiveStatus>('connecting');
	/** Bumped when a folder's content changed elsewhere (SSE, send, move). */
	change = $state<{ folder: string | null; tick: number }>({ folder: null, tick: 0 });
	compose = $state<ComposeInit | null>(null);
	/** Increments per open so the compose dialog remounts with fresh state. */
	composeKey = $state(0);
	shortcutsOpen = $state(false);

	get email(): string {
		return this.me?.email ?? '';
	}

	get inbox(): WebmailFolder | undefined {
		return this.folders.find((f) => f.special_use === 'inbox') ?? this.folders.find((f) => f.path.toUpperCase() === 'INBOX');
	}

	get inboxPath(): string {
		return this.inbox?.path ?? 'INBOX';
	}

	special(use: SpecialUse): WebmailFolder | undefined {
		if (use === 'inbox') return this.inbox;
		return this.folders.find((f) => f.special_use === use);
	}

	folder(path: string | null | undefined): WebmailFolder | undefined {
		return path ? this.folders.find((f) => f.path === path) : undefined;
	}

	async loadFolders(): Promise<void> {
		try {
			this.folders = await webmailApi.folders();
			this.foldersError = '';
		} catch (err) {
			this.foldersError = err instanceof Error ? err.message : 'Could not load folders';
		} finally {
			this.foldersLoaded = true;
		}
	}

	async refreshMe(): Promise<void> {
		try {
			this.me = await webmailApi.me();
		} catch {
			// keep the last known profile
		}
	}

	adjustUnread(path: string, delta: number) {
		const f = this.folders.find((x) => x.path === path);
		if (f) f.unread = Math.max(0, f.unread + delta);
	}

	setUnread(path: string, unread: number) {
		const f = this.folders.find((x) => x.path === path);
		if (f) f.unread = Math.max(0, unread);
	}

	/** Tell open views that `folder` (or every folder, when null) changed. */
	notifyChanged(folder: string | null) {
		this.change = { folder, tick: this.change.tick + 1 };
	}

	openCompose(init: ComposeInit = { mode: 'new' }) {
		this.compose = init;
		this.composeKey++;
	}

	closeCompose() {
		this.compose = null;
	}

	/** Unread in INBOX, for the tab title. */
	get inboxUnread(): number {
		return this.inbox?.unread ?? 0;
	}
}

const KEY = Symbol('amira-webmail');

export function provideMailStore(store: MailStore): MailStore {
	setContext(KEY, store);
	return store;
}

export function useMailStore(): MailStore {
	const s = getContext<MailStore | undefined>(KEY);
	if (!s) throw new Error('useMailStore() outside the webmail (mail) layout');
	return s;
}
