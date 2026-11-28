import { api } from './client';
import type {
	LoadBalancerWithBackends,
	LbBackend,
	CreateLoadBalancerRequest,
	UpdateLoadBalancerRequest,
	CreateLbBackendRequest,
	UpdateLbBackendRequest
} from '$lib/types';

export const loadBalancerApi = {
	list: (domainId: string) =>
		api.get<LoadBalancerWithBackends[]>(`/domains/${domainId}/load-balancer`),

	get: (domainId: string, lbId: string) =>
		api.get<LoadBalancerWithBackends>(`/domains/${domainId}/load-balancer/${lbId}`),

	create: (domainId: string, req: CreateLoadBalancerRequest) =>
		api.post<LoadBalancerWithBackends>(`/domains/${domainId}/load-balancer`, req),

	update: (domainId: string, lbId: string, req: UpdateLoadBalancerRequest) =>
		api.put<LoadBalancerWithBackends>(`/domains/${domainId}/load-balancer/${lbId}`, req),

	delete: (domainId: string, lbId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/load-balancer/${lbId}`),

	addBackend: (domainId: string, lbId: string, req: CreateLbBackendRequest) =>
		api.post<LbBackend>(`/domains/${domainId}/load-balancer/${lbId}/backends`, req),

	updateBackend: (
		domainId: string,
		lbId: string,
		backendId: string,
		req: UpdateLbBackendRequest
	) =>
		api.put<LbBackend>(
			`/domains/${domainId}/load-balancer/${lbId}/backends/${backendId}`,
			req
		),

	removeBackend: (domainId: string, lbId: string, backendId: string) =>
		api.del<{ deleted: boolean }>(
			`/domains/${domainId}/load-balancer/${lbId}/backends/${backendId}`
		),

	checkHealth: (domainId: string, lbId: string) =>
		api.get<LbBackend[]>(`/domains/${domainId}/load-balancer/${lbId}/health`)
};
