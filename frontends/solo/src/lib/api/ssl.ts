import { api } from './client';
import type { SslStatus, SslDashboardEntry, UploadCertRequest } from '$lib/types';

export const sslApi = {
	getStatus: (domainId: string) => api.get<SslStatus>(`/domains/${domainId}/ssl`),

	request: (domainId: string, opts?: { auto_renew?: boolean }) =>
		api.post<SslStatus>(`/domains/${domainId}/ssl/request`, opts ?? {}),

	upload: (domainId: string, data: UploadCertRequest) =>
		api.post<SslStatus>(`/domains/${domainId}/ssl/upload`, data),

	renew: (domainId: string) => api.post<SslStatus>(`/domains/${domainId}/ssl/renew`, {}),

	remove: (domainId: string) => api.del<{ removed: boolean }>(`/domains/${domainId}/ssl`),

	dashboard: () => api.get<SslDashboardEntry[]>('/admin/ssl/dashboard')
};
