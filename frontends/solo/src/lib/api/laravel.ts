import { api } from './client';
import type {
	LaravelInstall,
	InstallLaravelRequest,
	ArtisanCommandResponse
} from '$lib/types';

export const laravelApi = {
	listInstalls: (domainId: string) =>
		api.get<LaravelInstall[]>(`/domains/${domainId}/laravel`),

	getInstall: (domainId: string, lvId: string) =>
		api.get<LaravelInstall>(`/domains/${domainId}/laravel/${lvId}`),

	install: (domainId: string, req: InstallLaravelRequest) =>
		api.post<LaravelInstall>(`/domains/${domainId}/laravel/install`, req),

	deleteInstall: (domainId: string, lvId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/laravel/${lvId}`),

	runArtisan: (domainId: string, lvId: string, command: string) =>
		api.post<ArtisanCommandResponse>(`/domains/${domainId}/laravel/${lvId}/artisan`, {
			command
		})
};
