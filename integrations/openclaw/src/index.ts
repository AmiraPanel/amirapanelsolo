import { detectLocalAmira, buildMcpConfig } from './config.js';
import type { OpenClawPluginApi } from './types.js';
import { join } from 'node:path';

/**
 * @amira/openclaw-skill — OpenClaw plugin entry point.
 *
 * Registers Amira Solo as an MCP server and loads the SKILL.md
 * so the LLM knows how to use the panel's hosting tools.
 */
export default async function register(api: OpenClawPluginApi): Promise<void> {
  const configUrl = api.getConfig<string>('amiraUrl');
  const apiKey = api.getConfig<string>('apiKey');

  if (!apiKey) {
    api.log('error', 'Amira API key not configured. Set it in plugin settings (starts with amira_key_).');
    return;
  }

  // Resolve Amira URL: use config or auto-detect on localhost.
  let amiraUrl = configUrl?.replace(/\/+$/, '') || '';

  if (!amiraUrl) {
    api.log('info', 'No Amira URL configured — auto-detecting on localhost...');
    const detected = await detectLocalAmira();

    if (detected.found && detected.url) {
      amiraUrl = detected.url;
      api.log('info', `Found Amira Solo ${detected.version ?? '(unknown version)'} at ${amiraUrl}`);
    } else {
      api.log('error', 'Could not detect Amira Solo on localhost. Set amiraUrl in plugin config.');
      return;
    }
  }

  // Register the MCP server so OpenClaw's agent can discover and call Amira tools.
  // The API key is only ever sent over https:// (or http:// to this machine).
  let mcpConfig: ReturnType<typeof buildMcpConfig>;
  try {
    mcpConfig = buildMcpConfig(amiraUrl, apiKey);
  } catch (e) {
    api.log('error', e instanceof Error ? e.message : String(e));
    return;
  }
  api.addMcpServer('amira', mcpConfig);
  api.log('info', `Registered Amira MCP server at ${mcpConfig.url}`);

  // Register the skill file so the LLM gets context about available tools.
  const skillFile = join(__dirname, '..', 'SKILL.md');

  api.registerSkill({
    name: 'amira-server-management',
    skillFile,
    description: 'Manage VPS hosting — domains, SSL, deployments, WordPress, databases, email, DNS, Docker, security, backups, and more.',
  });

  api.log('info', 'Amira skill registered — the Amira Solo MCP tools are available to the agent.');
}
