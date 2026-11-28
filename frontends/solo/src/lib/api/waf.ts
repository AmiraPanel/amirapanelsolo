import { api } from './client';
import type {
	WafEventResponse,
	WafException,
	WafExceptionRequest,
	WafPreparedException
} from '$lib/types';

/** WAF events (explained) and per-site WAF exceptions. */
export const wafApi = {
	events: (page = 1, perPage = 25, domain?: string) =>
		api.get<WafEventResponse>(
			`/admin/security/waf/events?page=${page}&per_page=${perPage}${domain ? `&domain=${encodeURIComponent(domain)}` : ''}`
		),
	listExceptions: () => api.get<WafException[]>('/admin/security/waf/exceptions'),
	previewException: (req: WafExceptionRequest) =>
		api.post<WafPreparedException>('/admin/security/waf/exceptions/preview', req),
	createException: (req: WafExceptionRequest) =>
		api.post<WafException>('/admin/security/waf/exceptions', req),
	deleteException: (id: string) =>
		api.del<{ deleted: boolean }>(`/admin/security/waf/exceptions/${id}`)
};

export type WafApi = typeof wafApi;
