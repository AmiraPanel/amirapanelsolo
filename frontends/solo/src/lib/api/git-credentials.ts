import { api } from './client';
import type {
	GitCredential,
	CreateGitCredentialRequest,
	UpdateGitCredentialRequest
} from '$lib/types';

export const gitCredentialsApi = {
	list: () => api.get<GitCredential[]>('/git-credentials'),

	get: (id: string) => api.get<GitCredential>(`/git-credentials/${id}`),

	create: (req: CreateGitCredentialRequest) =>
		api.post<GitCredential>('/git-credentials', req),

	update: (id: string, req: UpdateGitCredentialRequest) =>
		api.put<GitCredential>(`/git-credentials/${id}`, req),

	delete: (id: string) => api.del<{ deleted: boolean }>(`/git-credentials/${id}`),

	test: (id: string) => api.post<GitCredential>(`/git-credentials/${id}/test`)
};
