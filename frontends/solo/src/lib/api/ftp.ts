import { api } from './client';
import type { FtpAccount, CreateFtpAccountRequest, UpdateFtpAccountRequest } from '$lib/types';

export const ftpApi = {
	list: () => api.get<FtpAccount[]>('/ftp'),
	get: (id: string) => api.get<FtpAccount>(`/ftp/${id}`),
	create: (data: CreateFtpAccountRequest) => api.post<FtpAccount>('/ftp', data),
	update: (id: string, data: UpdateFtpAccountRequest) => api.put<FtpAccount>(`/ftp/${id}`, data),
	delete: (id: string) => api.del<{ deleted: boolean }>(`/ftp/${id}`)
};
