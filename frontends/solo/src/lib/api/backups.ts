import { api } from './client';
import type {
	Backup,
	BackupSchedule,
	CreateBackupRequest,
	CreateScheduleRequest,
	UpdateScheduleRequest
} from '$lib/types';

export const backupsApi = {
	list: () => api.get<Backup[]>('/backups'),

	create: (data: CreateBackupRequest) => api.post<Backup>('/backups', data),

	get: (id: string) => api.get<Backup>(`/backups/${id}`),

	delete: (id: string) => api.del<{ deleted: boolean }>(`/backups/${id}`),

	download: async (id: string) => {
		const response = await api.fetchAuthenticated('GET', `/backups/${id}/download`);
		if (!response.ok) {
			const err = await response.json().catch(() => ({ error: 'Download failed' }));
			throw new Error(err.error);
		}
		const blob = await response.blob();
		const url = URL.createObjectURL(blob);
		const a = document.createElement('a');
		a.href = url;
		a.download = `backup-${id}.tar.gz`;
		document.body.appendChild(a);
		a.click();
		document.body.removeChild(a);
		URL.revokeObjectURL(url);
	},

	restore: (id: string) => api.post<{ restored: boolean }>(`/backups/${id}/restore`),

	getChain: (id: string) => api.get<Backup[]>(`/backups/${id}/chain`),

	// Schedules
	listSchedules: () => api.get<BackupSchedule[]>('/backups/schedules'),

	createSchedule: (data: CreateScheduleRequest) =>
		api.post<BackupSchedule>('/backups/schedules', data),

	updateSchedule: (id: string, data: UpdateScheduleRequest) =>
		api.put<BackupSchedule>(`/backups/schedules/${id}`, data),

	deleteSchedule: (id: string) =>
		api.del<{ deleted: boolean }>(`/backups/schedules/${id}`)
};
