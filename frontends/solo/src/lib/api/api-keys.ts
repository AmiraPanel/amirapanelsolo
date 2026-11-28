import { api } from './client';
import type { ApiKey, ApiKeyCreated, CreateApiKeyRequest, UpdateApiKeyRequest } from '$lib/types';

export const apiKeysApi = {
	list: () => api.get<ApiKey[]>('/api-keys'),
	get: (id: string) => api.get<ApiKey>(`/api-keys/${id}`),
	create: (data: CreateApiKeyRequest) => api.post<ApiKeyCreated>('/api-keys', data),
	update: (id: string, data: UpdateApiKeyRequest) => api.put<ApiKey>(`/api-keys/${id}`, data),
	revoke: (id: string) => api.post<ApiKey>(`/api-keys/${id}/revoke`),
	delete: (id: string) => api.del<{ deleted: boolean }>(`/api-keys/${id}`)
};
