<script lang="ts">
	import { onMount } from 'svelte';
	import type * as Monaco from 'monaco-editor';

	let {
		value = $bindable(''),
		language = 'plaintext',
		readonly = false,
		onSave,
		onRun,
		completions,
		height
	}: {
		value: string;
		language?: string;
		readonly?: boolean;
		onSave?: () => void;
		/** Ctrl/Cmd+Enter (e.g. run the SQL). */
		onRun?: () => void;
		/** Extra completion words (e.g. table and column names for SQL). */
		completions?: () => { label: string; detail?: string; kind: 'table' | 'column' }[];
		height?: string;
	} = $props();

	let container: HTMLDivElement;
	let editor: Monaco.editor.IStandaloneCodeEditor | undefined;
	let monaco: typeof Monaco;
	let observer: MutationObserver | undefined;
	let completionDisposable: Monaco.IDisposable | undefined;

	// Sync external value changes into editor (e.g. when a new file is loaded)
	$effect(() => {
		const v = value;
		if (editor && editor.getValue() !== v) {
			editor.setValue(v);
		}
	});

	// Sync language changes
	$effect(() => {
		const lang = language;
		if (editor && monaco) {
			const model = editor.getModel();
			if (model) {
				monaco.editor.setModelLanguage(model, lang);
			}
		}
	});

	onMount(() => {
		let disposed = false;

		(async () => {
			monaco = await import('monaco-editor');

			if (disposed) return;

			// Configure workers using Vite's URL import
			self.MonacoEnvironment = {
				getWorker(_workerId: string, label: string) {
					switch (label) {
						case 'json':
							return new Worker(
								new URL('monaco-editor/esm/vs/language/json/json.worker.js', import.meta.url),
								{ type: 'module' }
							);
						case 'css':
						case 'scss':
						case 'less':
							return new Worker(
								new URL('monaco-editor/esm/vs/language/css/css.worker.js', import.meta.url),
								{ type: 'module' }
							);
						case 'html':
						case 'handlebars':
						case 'razor':
							return new Worker(
								new URL('monaco-editor/esm/vs/language/html/html.worker.js', import.meta.url),
								{ type: 'module' }
							);
						case 'typescript':
						case 'javascript':
							return new Worker(
								new URL(
									'monaco-editor/esm/vs/language/typescript/ts.worker.js',
									import.meta.url
								),
								{ type: 'module' }
							);
						default:
							return new Worker(
								new URL('monaco-editor/esm/vs/editor/editor.worker.js', import.meta.url),
								{ type: 'module' }
							);
					}
				}
			};

			const isDark = document.documentElement.classList.contains('dark');

			editor = monaco.editor.create(container, {
				value,
				language,
				theme: isDark ? 'vs-dark' : 'vs',
				readOnly: readonly,
				minimap: { enabled: false },
				wordWrap: 'on',
				fontSize: 13,
				lineNumbers: 'on',
				scrollBeyondLastLine: false,
				automaticLayout: true,
				tabSize: 4,
				insertSpaces: false,
				renderWhitespace: 'selection',
				bracketPairColorization: { enabled: true },
				padding: { top: 8 }
			});

			// Listen for content changes
			editor.onDidChangeModelContent(() => {
				if (editor) {
					value = editor.getValue();
				}
			});

			// Bind Ctrl+S to save
			if (onSave) {
				editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.KeyS, () => {
					onSave();
				});
			}

			if (onRun) {
				editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, () => onRun?.());
			}
			if (completions) {
				const model = editor.getModel();
				completionDisposable = monaco.languages.registerCompletionItemProvider(language, {
					provideCompletionItems(m, position) {
						// Only for this editor's model (providers are global per language).
						if (m !== model) return { suggestions: [] };
						const word = m.getWordUntilPosition(position);
						const range = {
							startLineNumber: position.lineNumber,
							endLineNumber: position.lineNumber,
							startColumn: word.startColumn,
							endColumn: word.endColumn
						};
						return {
							suggestions: (completions?.() ?? []).map((c) => ({
								label: c.label,
								detail: c.detail,
								insertText: c.label,
								kind:
									c.kind === 'table'
										? monaco.languages.CompletionItemKind.Struct
										: monaco.languages.CompletionItemKind.Field,
								range
							}))
						};
					}
				});
			}

			// Watch dark/light theme changes
			observer = new MutationObserver(() => {
				const dark = document.documentElement.classList.contains('dark');
				monaco.editor.setTheme(dark ? 'vs-dark' : 'vs');
			});
			observer.observe(document.documentElement, {
				attributes: true,
				attributeFilter: ['class']
			});
		})();

		return () => {
			disposed = true;
			observer?.disconnect();
			completionDisposable?.dispose();
			editor?.dispose();
		};
	});
</script>

<div bind:this={container} class="h-full w-full" style={height ? `height: ${height}` : undefined}></div>
