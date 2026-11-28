import { api } from './client';
import type { PhpToolsCheckResponse, PhpToolCommandResponse } from '$lib/types';

export const phpToolsApi = {
	check: (domainId: string) =>
		api.get<PhpToolsCheckResponse>(`/domains/${domainId}/php/tools/check`),

	runComposer: (domainId: string, command: string) =>
		api.post<PhpToolCommandResponse>(`/domains/${domainId}/php/tools/composer`, { command }),

	runArtisan: (domainId: string, command: string) =>
		api.post<PhpToolCommandResponse>(`/domains/${domainId}/php/tools/artisan`, { command }),

	updateDocRoot: (domainId: string, document_root: string) =>
		api.put<PhpToolCommandResponse>(`/domains/${domainId}/php/tools/docroot`, {
			document_root
		})
};
