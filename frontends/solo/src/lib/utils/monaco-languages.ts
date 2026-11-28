const EXTENSION_MAP: Record<string, string> = {
	// Web
	js: 'javascript',
	jsx: 'javascript',
	ts: 'typescript',
	tsx: 'typescript',
	html: 'html',
	htm: 'html',
	svelte: 'html',
	css: 'css',
	scss: 'scss',
	less: 'less',
	// Backend
	php: 'php',
	py: 'python',
	rb: 'ruby',
	rs: 'rust',
	go: 'go',
	java: 'java',
	// Config
	json: 'json',
	yaml: 'yaml',
	yml: 'yaml',
	toml: 'plaintext',
	xml: 'xml',
	svg: 'xml',
	// Shell/System
	sh: 'shell',
	bash: 'shell',
	zsh: 'shell',
	conf: 'ini',
	ini: 'ini',
	env: 'ini',
	// Markup
	md: 'markdown',
	txt: 'plaintext',
	sql: 'sql',
	// Docker/Infra
	dockerfile: 'dockerfile'
};

export function getLanguageFromFilename(filename: string): string {
	const ext = filename.split('.').pop()?.toLowerCase() ?? '';
	const basename = filename.toLowerCase();
	if (basename === 'dockerfile') return 'dockerfile';
	if (basename === 'makefile') return 'makefile';
	if (basename === '.htaccess' || basename === '.env') return 'ini';
	if (basename === '.bashrc' || basename === '.bash_profile' || basename === '.profile') return 'shell';
	if (basename === '.gitignore' || basename === '.dockerignore' || basename === '.editorconfig')
		return 'ini';
	if (basename === '.prettierrc') return 'json';
	return EXTENSION_MAP[ext] ?? 'plaintext';
}

const BINARY_EXTENSIONS = new Set([
	'png',
	'jpg',
	'jpeg',
	'gif',
	'webp',
	'ico',
	'zip',
	'tar',
	'gz',
	'rar',
	'7z',
	'pdf',
	'doc',
	'docx',
	'xls',
	'xlsx',
	'mp3',
	'mp4',
	'avi',
	'mov',
	'wav',
	'woff',
	'woff2',
	'ttf',
	'eot',
	'exe',
	'bin',
	'so',
	'dll'
]);

export function isBinaryFile(filename: string): boolean {
	const ext = filename.split('.').pop()?.toLowerCase() ?? '';
	return BINARY_EXTENSIONS.has(ext);
}
