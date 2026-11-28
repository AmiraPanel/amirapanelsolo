import { api } from './client';
import type {
	DirectoryPrivacy,
	DirectoryPrivacyUser,
	CreateDirectoryPrivacyRequest,
	UpdateDirectoryPrivacyRequest,
	AddDirectoryUserRequest
} from '$lib/types';

export const directoryPrivacyApi = {
	list: (domainId: string) =>
		api.get<DirectoryPrivacy[]>(`/domains/${domainId}/directory-privacy`),
	get: (domainId: string, id: string) =>
		api.get<DirectoryPrivacy>(`/domains/${domainId}/directory-privacy/${id}`),
	create: (domainId: string, data: CreateDirectoryPrivacyRequest) =>
		api.post<DirectoryPrivacy>(`/domains/${domainId}/directory-privacy`, data),
	update: (domainId: string, id: string, data: UpdateDirectoryPrivacyRequest) =>
		api.put<DirectoryPrivacy>(`/domains/${domainId}/directory-privacy/${id}`, data),
	delete: (domainId: string, id: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/directory-privacy/${id}`),
	listUsers: (domainId: string, dirId: string) =>
		api.get<DirectoryPrivacyUser[]>(`/domains/${domainId}/directory-privacy/${dirId}/users`),
	addUser: (domainId: string, dirId: string, data: AddDirectoryUserRequest) =>
		api.post<DirectoryPrivacyUser>(
			`/domains/${domainId}/directory-privacy/${dirId}/users`,
			data
		),
	removeUser: (domainId: string, dirId: string, userId: string) =>
		api.del<{ deleted: boolean }>(
			`/domains/${domainId}/directory-privacy/${dirId}/users/${userId}`
		)
};
