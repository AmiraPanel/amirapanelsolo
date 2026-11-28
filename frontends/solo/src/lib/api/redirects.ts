import { api } from './client';
import type { UrlRedirect, CreateRedirectRequest, UpdateRedirectRequest } from '$lib/types';

export const redirectsApi = {
	list: (domainId: string) =>
		api.get<UrlRedirect[]>(`/domains/${domainId}/redirects`),
	get: (domainId: string, id: string) =>
		api.get<UrlRedirect>(`/domains/${domainId}/redirects/${id}`),
	create: (domainId: string, data: CreateRedirectRequest) =>
		api.post<UrlRedirect>(`/domains/${domainId}/redirects`, data),
	update: (domainId: string, id: string, data: UpdateRedirectRequest) =>
		api.put<UrlRedirect>(`/domains/${domainId}/redirects/${id}`, data),
	delete: (domainId: string, id: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/redirects/${id}`)
};
