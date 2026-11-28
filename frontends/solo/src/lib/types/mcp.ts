export interface McpDeployLog {
	id: number;
	account_id: string;
	api_key_id: string | null;
	tool_name: string;
	domain: string | null;
	arguments: Record<string, unknown> | null;
	result: Record<string, unknown> | null;
	success: boolean;
	duration_ms: number | null;
	error_message: string | null;
	created_at: string;
}

export interface McpStats {
	total_calls: number;
	successful_calls: number;
	failed_calls: number;
	unique_accounts: number;
	by_tool: McpToolStat[];
}

export interface McpToolStat {
	tool_name: string;
	call_count: number;
	success_count: number;
	avg_duration_ms: number | null;
}

export interface McpActiveSession {
	session_id_masked: string;
	account_id: string;
	username: string;
	created_at_iso: string;
	age_seconds: number;
	expires_in_seconds: number;
}

export interface McpSessionsResponse {
	sessions: McpActiveSession[];
	total: number;
	max_per_account: number;
}

export interface McpToolDef {
	name: string;
	description: string;
	category: 'read' | 'deploy' | 'infra' | 'wordpress';
}
