import { api } from './client';
import type { SshKey, CreateSshKeyRequest } from '$lib/types';

export const sshKeysApi = {
	list: () => api.get<SshKey[]>('/ssh-keys'),
	add: (data: CreateSshKeyRequest) => api.post<SshKey>('/ssh-keys', data),
	delete: (id: string) => api.del<{ deleted: boolean }>(`/ssh-keys/${id}`)
};
