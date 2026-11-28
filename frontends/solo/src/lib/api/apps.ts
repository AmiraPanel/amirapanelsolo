import { api } from './client';
import type {
	App,
	CreateAppRequest,
	UpdateAppRequest,
	SetupGitDeployRequest,
	WebhookInfo,
	DeployEvent
} from '$lib/types';

export const appsApi = {
	listAll: () => api.get<App[]>('/apps'),

	listByDomain: (domainId: string) => api.get<App[]>(`/domains/${domainId}/apps`),

	get: (domainId: string, appId: string) =>
		api.get<App>(`/domains/${domainId}/apps/${appId}`),

	create: (domainId: string, req: CreateAppRequest) =>
		api.post<App>(`/domains/${domainId}/apps`, req),

	update: (domainId: string, appId: string, req: UpdateAppRequest) =>
		api.put<App>(`/domains/${domainId}/apps/${appId}`, req),

	delete: (domainId: string, appId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/apps/${appId}`),

	start: (domainId: string, appId: string) =>
		api.post<App>(`/domains/${domainId}/apps/${appId}/start`),

	stop: (domainId: string, appId: string) =>
		api.post<App>(`/domains/${domainId}/apps/${appId}/stop`),

	restart: (domainId: string, appId: string) =>
		api.post<App>(`/domains/${domainId}/apps/${appId}/restart`),

	getLogs: (domainId: string, appId: string, lines = 100) =>
		api.get<{ logs: string }>(`/domains/${domainId}/apps/${appId}/logs?lines=${lines}`),

	// Git Deploy
	getGitDeploy: (domainId: string, appId: string) =>
		api.get<{ git_deploy: WebhookInfo | null }>(`/domains/${domainId}/apps/${appId}/git`),

	setupGitDeploy: (domainId: string, appId: string, req: SetupGitDeployRequest) =>
		api.put<WebhookInfo>(`/domains/${domainId}/apps/${appId}/git`, req),

	removeGitDeploy: (domainId: string, appId: string) =>
		api.del<{ removed: boolean }>(`/domains/${domainId}/apps/${appId}/git`),

	triggerDeploy: (domainId: string, appId: string, commitHash?: string) =>
		api.post<DeployEvent>(
			`/domains/${domainId}/apps/${appId}/deploy`,
			commitHash ? { commit_hash: commitHash } : {}
		),

	listDeploys: (domainId: string, appId: string) =>
		api.get<DeployEvent[]>(`/domains/${domainId}/apps/${appId}/deploys`)
};
