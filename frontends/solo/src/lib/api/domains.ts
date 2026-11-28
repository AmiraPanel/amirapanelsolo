import { api } from './client';
import type { Domain, CreateDomainRequest, UpdateDomainRequest } from '$lib/types';

export const domainsApi = {
	listAll: () => api.get<Domain[]>('/admin/domains'),
	listMine: () => api.get<Domain[]>('/domains'),
	get: (id: string) => api.get<Domain>(`/domains/${id}`),
	create: (data: CreateDomainRequest) => api.post<Domain>('/domains', data),
	update: (id: string, data: UpdateDomainRequest) => api.put<Domain>(`/domains/${id}`, data),
	/** Rewrite and test the site's Nginx configuration and bring it back online. */
	repair: (id: string) => api.post<Domain>(`/domains/${id}/repair`, {}),
	delete: (id: string, cloudflare?: { cleanup: boolean; records?: string[] }) =>
		api.del<{ deleted: boolean; cloudflare?: string[] }>(
			`/domains/${id}${
				cloudflare?.cleanup
					? `?cloudflare_cleanup=true${
							cloudflare.records ? `&cf_records=${cloudflare.records.join(',')}` : ''
						}`
					: ''
			}`
		)
};
