// Built-in database client (MySQL + PostgreSQL): browse, edit, run SQL,
// import/export. Replaces phpMyAdmin. Backend: amira-solo
// routes/db_client.rs, services/db_client.rs (ported from Amira Pro).
import { api } from './client';

export type DbEngine = 'mysql' | 'postgresql';

export interface ClientDatabase {
	id: string;
	name: string;
	db_type: DbEngine;
	size_mb: number | null;
	owner: string;
}

export interface TableInfo {
	/** PostgreSQL schema ('' for MySQL). */
	schema: string;
	name: string;
	kind: 'table' | 'view';
	rows_estimate: number | null;
	size_bytes: number | null;
}

export interface ColumnDef {
	name: string;
	type: string;
	nullable: boolean;
	default: string | null;
	primary_key: boolean;
	extra: string | null;
}

export interface Structure {
	columns: ColumnDef[];
	primary_key: string[];
	indexes: { name: string; definition: string }[];
	foreign_keys: { name: string; definition: string }[];
}

/** Cells are text (or null) whatever the column type. */
export type Cell = string | null;

export interface RowsPage {
	columns: ColumnDef[];
	primary_key: string[];
	rows: Cell[][];
	total: number;
	total_is_estimate: boolean;
	page: number;
	page_size: number;
}

export type FilterOp = 'contains' | 'equals' | 'not_equals' | 'starts_with' | 'gt' | 'lt' | 'is_null' | 'not_null';

export interface RowsQuery {
	schema?: string;
	page?: number;
	page_size?: number;
	sort?: string;
	desc?: boolean;
	filter_column?: string;
	filter_op?: FilterOp;
	filter_value?: string;
}

export interface ResultSet {
	statement: string;
	columns: { name: string; type: string }[];
	rows: Cell[][];
	row_count: number;
	truncated: boolean;
	affected: number | null;
	elapsed_ms: number;
	error: string | null;
}

export interface ImportOutcome {
	ok: boolean;
	output: string;
	elapsed_ms: number;
}

const base = (id: string) => `/db-client/databases/${id}`;
const tablePath = (id: string, table: string) => `${base(id)}/tables/${encodeURIComponent(table)}`;

function qs(params: Record<string, string | number | boolean | undefined>): string {
	const p = new URLSearchParams();
	for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') p.set(k, String(v));
	const s = p.toString();
	return s ? `?${s}` : '';
}

/** Largest import file the panel accepts (services::db_client::MAX_IMPORT_BYTES). */
export const MAX_IMPORT_MB = 256;

export const dbClientApi = {
	databases: () => api.get<ClientDatabase[]>('/db-client/databases'),
	tables: (id: string) => api.get<TableInfo[]>(`${base(id)}/tables`),
	structure: (id: string, table: string, schema?: string) =>
		api.get<Structure>(`${tablePath(id, table)}/structure${qs({ schema })}`),
	rows: (id: string, table: string, q: RowsQuery) =>
		api.get<RowsPage>(`${tablePath(id, table)}/rows${qs({ ...q })}`),
	changeRow: (
		id: string,
		table: string,
		action: 'insert' | 'update' | 'delete',
		body: { schema?: string; key?: Record<string, Cell>; values?: Record<string, Cell> }
	) => api.post<{ affected: number }>(`${tablePath(id, table)}/rows/${action}`, body),
	query: (id: string, sql: string, readOnly: boolean) =>
		api.post<{ results: ResultSet[] }>(`${base(id)}/query`, { sql, read_only: readOnly }),

	/** Download the `.sql` dump (fetch + blob: the API needs the bearer token). */
	async exportSql(id: string, name: string): Promise<void> {
		const get = () =>
			fetch(`/api/v1${base(id)}/export`, {
				headers: { Authorization: `Bearer ${api.getAccessToken() ?? ''}` },
				credentials: 'same-origin'
			});
		let res = await get();
		if (res.status === 401 && (await api.restoreSession())) res = await get();
		if (!res.ok) {
			const err = await res.json().catch(() => ({ error: `Export failed (${res.status})` }));
			throw new Error(err.error ?? 'Export failed');
		}
		const blob = await res.blob();
		const a = document.createElement('a');
		a.href = URL.createObjectURL(blob);
		const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
		a.download = `${name}-${stamp}.sql`;
		a.click();
		URL.revokeObjectURL(a.href);
	},

	/** Upload a `.sql` / `.sql.gz` file; `onProgress` gets 0–100 while uploading. */
	async importSql(id: string, file: File, onProgress?: (pct: number) => void): Promise<ImportOutcome> {
		try {
			return await this.uploadOnce(id, file, onProgress);
		} catch (e) {
			// Access token expired during a long session: refresh once and retry.
			if (e instanceof Error && e.message === 'unauthorized' && (await api.restoreSession())) {
				return this.uploadOnce(id, file, onProgress);
			}
			throw e;
		}
	},

	uploadOnce(id: string, file: File, onProgress?: (pct: number) => void): Promise<ImportOutcome> {
		return new Promise((resolve, reject) => {
			const xhr = new XMLHttpRequest();
			xhr.open('POST', `/api/v1${base(id)}/import`);
			xhr.setRequestHeader('Authorization', `Bearer ${api.getAccessToken() ?? ''}`);
			xhr.upload.onprogress = (e) => {
				if (e.lengthComputable && onProgress) onProgress(Math.round((e.loaded / e.total) * 100));
			};
			xhr.onload = () => {
				let body: unknown = null;
				try {
					body = JSON.parse(xhr.responseText);
				} catch {
					// fall through
				}
				if (xhr.status === 401) reject(new Error('unauthorized'));
				else if (xhr.status >= 200 && xhr.status < 300) resolve(body as ImportOutcome);
				else reject(new Error((body as { error?: string } | null)?.error ?? `Import failed (${xhr.status})`));
			};
			xhr.onerror = () => reject(new Error('Upload failed — check your connection'));
			const form = new FormData();
			form.append('file', file);
			xhr.send(form);
		});
	}
};

/** Human size for table sizes. */
export function formatBytes(n: number | null): string {
	if (n === null || n === undefined) return '—';
	if (n < 1024) return `${n} B`;
	const units = ['KB', 'MB', 'GB', 'TB'];
	let v = n / 1024;
	let i = 0;
	while (v >= 1024 && i < units.length - 1) {
		v /= 1024;
		i++;
	}
	return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}
