import { api } from './client';
import type {
	DockerContainer,
	CreateDockerContainerRequest,
	CreateDockerfileContainerRequest,
	UpdateDockerContainerRequest,
	DockerContainerStats,
	DockerVolume,
	DockerDeployEvent,
	DockerWebhookInfo
} from '$lib/types';

export interface DockerDiskUsage {
	kind: string;
	total: string;
	active: string;
	size: string;
	reclaimable: string;
}

export interface DockerEngineInfo {
	server_version: string | null;
	api_version: string | null;
	containerd_version: string | null;
	os: string | null;
	package: string | null;
	package_installed: string | null;
	package_candidate: string | null;
	auto_updates: boolean;
	disk: DockerDiskUsage[];
}

export type DockerPruneKind = 'dangling_images' | 'unused_images' | 'build_cache' | 'networks' | 'all';

export interface DockerPruneReport {
	steps: { what: string; reclaimed: string | null; error: string | null }[];
}

export const dockerApi = {
	list: () => api.get<DockerContainer[]>('/docker'),

	/** Docker engine version, disk usage and update status. */
	engine: () => api.get<DockerEngineInfo>('/docker/engine'),

	/** Remove unused images / build cache / networks (never containers or volumes). */
	enginePrune: (kind: DockerPruneKind) =>
		api.post<DockerPruneReport>('/docker/engine/prune', { kind }),

	get: (id: string) => api.get<DockerContainer>(`/docker/${id}`),

	create: (req: CreateDockerContainerRequest) => api.post<DockerContainer>('/docker', req),

	createFromDockerfile: (req: CreateDockerfileContainerRequest) =>
		api.post<DockerContainer>('/docker/dockerfile', req),

	update: (id: string, req: UpdateDockerContainerRequest) =>
		api.put<DockerContainer>(`/docker/${id}`, req),

	/**
	 * Delete a container. With `removeVolumes`, the backend also removes the
	 * container's *named* volumes that no other container still uses; the
	 * response reports what it actually did via `volumes_removed`.
	 */
	delete: (id: string, opts?: { removeVolumes?: boolean }) =>
		api.del<{ deleted: boolean; volumes_removed?: boolean }>(
			opts?.removeVolumes ? `/docker/${id}?remove_volumes=true` : `/docker/${id}`
		),

	listVolumes: () => api.get<DockerVolume[]>('/docker/volumes'),

	/** Accepts either the namespaced `name` or the user-facing `short_name`. */
	deleteVolume: (name: string) =>
		api.del<{ deleted: boolean }>(`/docker/volumes/${encodeURIComponent(name)}`),

	start: (id: string) => api.post<DockerContainer>(`/docker/${id}/start`),

	stop: (id: string) => api.post<DockerContainer>(`/docker/${id}/stop`),

	restart: (id: string) => api.post<DockerContainer>(`/docker/${id}/restart`),

	rebuild: (id: string) => api.post<DockerContainer>(`/docker/${id}/rebuild`),

	getLogs: (id: string, lines = 100) =>
		api.get<{ logs: string }>(`/docker/${id}/logs?lines=${lines}`),

	getStats: (id: string) => api.get<DockerContainerStats>(`/docker/${id}/stats`),

	triggerDeploy: (id: string) => api.post<DockerDeployEvent>(`/docker/${id}/deploy`),

	listDeploys: (id: string) => api.get<DockerDeployEvent[]>(`/docker/${id}/deploys`),

	getDeployEvent: (id: string, eventId: string) =>
		api.get<DockerDeployEvent>(`/docker/${id}/deploys/${eventId}`),

	getGitDeploy: (id: string) =>
		api.get<DockerWebhookInfo | null>(`/docker/${id}/git-deploy`),

	setupGitDeploy: (id: string, deployOnPush: boolean) =>
		api.post<DockerWebhookInfo>(`/docker/${id}/git-deploy`, {
			deploy_on_push: deployOnPush
		})
};
