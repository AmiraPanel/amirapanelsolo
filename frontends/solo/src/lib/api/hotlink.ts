import { api } from './client';
import type { HotlinkProtection, UpdateHotlinkRequest } from '$lib/types';

export const hotlinkApi = {
	get: (domainId: string) =>
		api.get<HotlinkProtection>(`/domains/${domainId}/hotlink`),
	update: (domainId: string, data: UpdateHotlinkRequest) =>
		api.put<HotlinkProtection>(`/domains/${domainId}/hotlink`, data)
};
