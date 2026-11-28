import { api } from './client';
import type {
	ManagedDatabase,
	CreateDatabaseRequest,
	UpdateDatabaseRequest,
	DatabaseUser,
	DatabaseUserGrant,
	CreateDbUserRequest,
	UpdateDbUserRequest,
	GrantUserRequest,
	DatabaseWizardRequest,
	UserGrant
} from '$lib/types';

export const databasesApi = {
	// ── Database CRUD ─────────────────────────────────────────────
	list: () => api.get<ManagedDatabase[]>('/databases'),

	get: (dbId: string) => api.get<ManagedDatabase>(`/databases/${dbId}`),

	create: (data: CreateDatabaseRequest) => api.post<ManagedDatabase>('/databases', data),

	update: (dbId: string, data: UpdateDatabaseRequest) =>
		api.put<ManagedDatabase>(`/databases/${dbId}`, data),

	delete: (dbId: string) => api.del<{ deleted: boolean }>(`/databases/${dbId}`),

	refreshSize: (dbId: string) => api.post<ManagedDatabase>(`/databases/${dbId}/refresh-size`),

	/** Switch PostGIS (maps) on or off for a PostgreSQL database. */
	setPostgis: (dbId: string, enabled: boolean) =>
		api.post<ManagedDatabase>(`/databases/${dbId}/postgis`, { enabled }),

	// ── Wizard ────────────────────────────────────────────────────
	wizardCreate: (data: DatabaseWizardRequest) =>
		api.post<{ database: ManagedDatabase; user: DatabaseUser; grant: DatabaseUserGrant }>(
			'/databases/wizard',
			data
		),

	// ── Database grants (users per DB) ────────────────────────────
	listDbGrants: (dbId: string) => api.get<UserGrant[]>(`/databases/${dbId}/users`),

	grantUser: (dbId: string, data: GrantUserRequest) =>
		api.post<DatabaseUserGrant>(`/databases/${dbId}/users`, data),

	revokeUser: (dbId: string, grantId: string) =>
		api.del<{ revoked: boolean }>(`/databases/${dbId}/users/${grantId}`),

	// ── Standalone database users ─────────────────────────────────
	listDbUsers: () => api.get<DatabaseUser[]>('/database-users'),

	createDbUser: (data: CreateDbUserRequest) => api.post<DatabaseUser>('/database-users', data),

	updateDbUser: (userId: string, data: UpdateDbUserRequest) =>
		api.put<DatabaseUser>(`/database-users/${userId}`, data),

	deleteDbUser: (userId: string) => api.del<{ deleted: boolean }>(`/database-users/${userId}`)
};
