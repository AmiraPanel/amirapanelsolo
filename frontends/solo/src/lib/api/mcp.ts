import { api } from './client';
import type { McpDeployLog, McpStats, McpSessionsResponse } from '$lib/types/mcp';

export const mcpApi = {
	listLogs: (params?: {
		limit?: number;
		offset?: number;
		tool_name?: string;
		success?: boolean;
		account_id?: string;
	}) => {
		const searchParams = new URLSearchParams();
		if (params?.limit) searchParams.set('limit', String(params.limit));
		if (params?.offset) searchParams.set('offset', String(params.offset));
		if (params?.tool_name) searchParams.set('tool_name', params.tool_name);
		if (params?.success !== undefined) searchParams.set('success', String(params.success));
		if (params?.account_id) searchParams.set('account_id', params.account_id);
		const qs = searchParams.toString();
		return api.get<McpDeployLog[]>(`/admin/mcp/logs${qs ? `?${qs}` : ''}`);
	},

	getStats: () => api.get<McpStats>('/admin/mcp/stats'),
	/** The tools this server's license offers (what tools/list returns). */
	listTools: () => api.get<{ name: string; description: string }[]>('/admin/mcp/tools'),

	listSessions: () => api.get<McpSessionsResponse>('/admin/mcp/sessions'),

	revokeAccountSessions: (accountId: string) =>
		api.del<{ removed: number }>(`/admin/mcp/sessions/${accountId}`)
};
