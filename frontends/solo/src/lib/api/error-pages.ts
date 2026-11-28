import { api } from './client';
import type { CustomErrorPage, CreateErrorPageRequest, UpdateErrorPageRequest } from '$lib/types';

export const errorPagesApi = {
	list: (domainId: string) =>
		api.get<CustomErrorPage[]>(`/domains/${domainId}/error-pages`),
	get: (domainId: string, id: string) =>
		api.get<CustomErrorPage>(`/domains/${domainId}/error-pages/${id}`),
	create: (domainId: string, data: CreateErrorPageRequest) =>
		api.post<CustomErrorPage>(`/domains/${domainId}/error-pages`, data),
	update: (domainId: string, id: string, data: UpdateErrorPageRequest) =>
		api.put<CustomErrorPage>(`/domains/${domainId}/error-pages/${id}`, data),
	delete: (domainId: string, id: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/error-pages/${id}`)
};
