/** OpenClaw Plugin API interface types for Amira integration. */

export interface OpenClawPluginApi {
  /** Register an MCP server that the agent can use for tool calls. */
  addMcpServer(name: string, config: McpServerConfig): void;

  /** Register a skill file that provides LLM context for tool usage. */
  registerSkill(config: SkillConfig): void;

  /** Read a plugin config value set by the user. */
  getConfig<T = string>(key: string): T | undefined;

  /** Log a message to OpenClaw's plugin log. */
  log(level: 'info' | 'warn' | 'error', message: string): void;
}

export interface McpServerConfig {
  /** Full URL to the MCP Streamable HTTP endpoint. */
  url: string;
  /** HTTP headers sent with every MCP request (e.g. Authorization). */
  headers?: Record<string, string>;
  /** Connection timeout in milliseconds (default: 10000). */
  timeout?: number;
}

export interface SkillConfig {
  /** Unique skill identifier. */
  name: string;
  /** Path to SKILL.md file relative to plugin root. */
  skillFile: string;
  /** Human-readable description shown in skill list. */
  description?: string;
}

export interface AmiraHealthResponse {
  status: 'ok' | 'degraded';
  version?: string;
  product?: string;
}

export interface AmiraDetectResult {
  found: boolean;
  url: string | null;
  version: string | null;
}
