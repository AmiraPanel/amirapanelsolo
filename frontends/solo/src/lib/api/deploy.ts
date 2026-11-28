// Deploy page: one-archive deploys of a ZIP, tar.gz or project
// folder to a site. Backend: routes/deploy_upload.rs, services/deploy_upload.rs
// (same API as Amira Pro).
import { api } from './client';
import { zip, type Zippable } from 'fflate';

export type DeployType = 'auto' | 'static' | 'static-build' | 'nodejs' | 'python' | 'php';

export interface DeployResult {
	status: string;
	detected: DeployType;
	spa: boolean;
	notes: string[];
	deploy: { url?: string; document_root?: string; app_name?: string; port?: number; [k: string]: unknown };
}

/** Folders never worth uploading: dependencies are installed on the server. */
const SKIP_DIRS = new Set(['node_modules', '.git', '__MACOSX', '.svn', '.hg', '.idea', '.vscode', '.cache', '.turbo', '.next']);
const SKIP_FILES = new Set(['.DS_Store', 'Thumbs.db', 'desktop.ini']);

/** Largest upload the server accepts (routes/deploy_upload.rs MAX_UPLOAD). */
export const MAX_DEPLOY_BYTES = 256 * 1024 * 1024;

export function shouldSkip(path: string): boolean {
	const parts = path.split('/');
	const file = parts[parts.length - 1];
	return SKIP_FILES.has(file) || parts.slice(0, -1).some((p) => SKIP_DIRS.has(p));
}

/** Zip a folder chosen with <input webkitdirectory> (or dropped), skipping junk. */
export async function zipFolder(files: File[]): Promise<{ blob: Blob; kept: number; skipped: number }> {
	const tree: Zippable = {};
	let kept = 0;
	let skipped = 0;
	for (const f of files) {
		const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name;
		if (shouldSkip(rel)) {
			skipped++;
			continue;
		}
		tree[rel] = new Uint8Array(await f.arrayBuffer());
		kept++;
	}
	const data = await new Promise<Uint8Array>((resolve, reject) =>
		zip(tree, { level: 6 }, (err, out) => (err ? reject(err) : resolve(out)))
	);
	return { blob: new Blob([new Uint8Array(data)], { type: 'application/zip' }), kept, skipped };
}

/**
 * Upload an archive to POST /domains/{id}/deploy/upload with progress.
 * XHR (not fetch) so large uploads can show a progress bar.
 */
export function uploadDeploy(
	domainId: string,
	archive: Blob,
	opts: { type: DeployType; clean: boolean; filename: string; entryPoint?: string },
	onProgress: (fraction: number) => void
): Promise<DeployResult> {
	const form = new FormData();
	form.append('archive', archive, opts.filename);
	form.append('type', opts.type);
	form.append('clean', opts.clean ? 'true' : 'false');
	if (opts.entryPoint?.trim()) form.append('entry_point', opts.entryPoint.trim());

	const send = () =>
		new Promise<{ status: number; body: string }>((resolve, reject) => {
			const xhr = new XMLHttpRequest();
			xhr.open('POST', `/api/v1/domains/${encodeURIComponent(domainId)}/deploy/upload`);
			const token = api.getAccessToken();
			if (token) xhr.setRequestHeader('Authorization', `Bearer ${token}`);
			xhr.upload.onprogress = (e) => {
				if (e.lengthComputable) onProgress(e.loaded / e.total);
			};
			xhr.onload = () => resolve({ status: xhr.status, body: xhr.responseText });
			xhr.onerror = () => reject(new Error('Network error while uploading'));
			xhr.send(form);
		});

	return (async () => {
		let r = await send();
		if (r.status === 401 && (await api.restoreSession())) r = await send();
		let parsed: unknown = null;
		try {
			parsed = JSON.parse(r.body);
		} catch {
			// non-JSON error page
		}
		if (r.status < 200 || r.status >= 300) {
			const msg = (parsed as { error?: string } | null)?.error;
			throw new Error(
				msg ||
					(r.status === 413
						? 'The upload is too large (max 256 MB)'
						: r.status === 504
							? 'The server took too long to answer. The deploy may still finish — check the deploy history in a few minutes.'
							: `Deploy failed (HTTP ${r.status})`)
			);
		}
		return parsed as DeployResult;
	})();
}

/** One deploy of a site (newest first from the history endpoint). */
export interface SiteDeploy {
	id: string;
	source: 'upload' | 'git';
	trigger: 'upload' | 'push' | 'manual';
	commit_hash: string | null;
	commit_message: string | null;
	status: 'running' | 'success' | 'failed';
	detected: string | null;
	notes: string[] | null;
	error: string | null;
	started_at: string;
	finished_at: string | null;
}

export const deployApi = {
	history: (domainId: string) => api.get<SiteDeploy[]>(`/domains/${domainId}/deploys`)
};
