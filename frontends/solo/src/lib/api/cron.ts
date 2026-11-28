import { api } from './client';
import type { CronJob, CreateCronJobRequest, UpdateCronJobRequest } from '$lib/types';

export const cronApi = {
	list: () => api.get<CronJob[]>('/cron'),
	get: (id: string) => api.get<CronJob>(`/cron/${id}`),
	create: (data: CreateCronJobRequest) => api.post<CronJob>('/cron', data),
	update: (id: string, data: UpdateCronJobRequest) => api.put<CronJob>(`/cron/${id}`, data),
	delete: (id: string) => api.del<{ deleted: boolean }>(`/cron/${id}`)
};
