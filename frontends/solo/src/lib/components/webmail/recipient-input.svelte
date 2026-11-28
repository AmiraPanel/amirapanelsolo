<script lang="ts">
	import { X } from '@lucide/svelte';
	import { webmailApi, type Contact, type MailAddress } from '$lib/api/webmail';
	import { formatAddress, isValidEmail, parseAddressList } from '$lib/webmail/utils';
	import { cn } from '$lib/utils';

	let {
		id,
		label,
		value = $bindable([]),
		onchange,
		inputEl = $bindable(null),
		trailing
	}: {
		id: string;
		label: string;
		value?: MailAddress[];
		onchange?: () => void;
		inputEl?: HTMLInputElement | null;
		trailing?: import('svelte').Snippet;
	} = $props();

	let text = $state('');
	let suggestions = $state<Contact[]>([]);
	let open = $state(false);
	let active = $state(-1);
	let timer: ReturnType<typeof setTimeout> | null = null;
	let ctrl: AbortController | null = null;

	const listId = $derived(`${id}-suggestions`);

	function commitText(raw = text): boolean {
		const parsed = parseAddressList(raw).filter((a) => a.address);
		if (parsed.length === 0) {
			text = '';
			return false;
		}
		const have = new Set(value.map((v) => v.address.toLowerCase()));
		const add = parsed.filter((a) => !have.has(a.address.toLowerCase()));
		if (add.length) {
			value = [...value, ...add];
			onchange?.();
		}
		text = '';
		closeSuggestions();
		return true;
	}

	/** Turn typed-but-uncommitted text into recipients now. The blur commit
	 * is deferred (so a suggestion click wins), which made a direct Send
	 * click see no recipients. */
	export function flush() {
		if (text.trim()) commitText();
	}

	function pick(c: Contact) {
		if (!value.some((v) => v.address.toLowerCase() === c.email.toLowerCase())) {
			value = [...value, { name: c.name || null, address: c.email }];
			onchange?.();
		}
		text = '';
		closeSuggestions();
		inputEl?.focus();
	}

	function remove(i: number) {
		value = value.filter((_, j) => j !== i);
		onchange?.();
		inputEl?.focus();
	}

	function edit(i: number) {
		const a = value[i];
		if (!a) return;
		value = value.filter((_, j) => j !== i);
		text = formatAddress(a);
		onchange?.();
		inputEl?.focus();
	}

	function closeSuggestions() {
		open = false;
		active = -1;
		suggestions = [];
		ctrl?.abort();
		if (timer) clearTimeout(timer);
	}

	function onInput() {
		if (/[,;\n]/.test(text)) {
			commitText();
			return;
		}
		const q = text.trim();
		if (timer) clearTimeout(timer);
		if (q.length < 1) {
			closeSuggestions();
			return;
		}
		timer = setTimeout(async () => {
			ctrl?.abort();
			ctrl = new AbortController();
			try {
				const res = await webmailApi.contacts(q, ctrl.signal);
				const have = new Set(value.map((v) => v.address.toLowerCase()));
				suggestions = (res ?? []).filter((c) => c.email && !have.has(c.email.toLowerCase())).slice(0, 8);
				open = suggestions.length > 0;
				active = open ? 0 : -1;
			} catch {
				// aborted or failed: no suggestions
			}
		}, 180);
	}

	function onKeydown(e: KeyboardEvent) {
		if (open && suggestions.length) {
			if (e.key === 'ArrowDown') {
				e.preventDefault();
				active = (active + 1) % suggestions.length;
				return;
			}
			if (e.key === 'ArrowUp') {
				e.preventDefault();
				active = (active - 1 + suggestions.length) % suggestions.length;
				return;
			}
			if ((e.key === 'Enter' || e.key === 'Tab') && active >= 0) {
				e.preventDefault();
				pick(suggestions[active]!);
				return;
			}
			if (e.key === 'Escape') {
				e.preventDefault();
				e.stopPropagation();
				closeSuggestions();
				return;
			}
		}
		if (e.key === 'Enter' && text.trim()) {
			e.preventDefault();
			commitText();
		} else if (e.key === 'Backspace' && !text && value.length) {
			e.preventDefault();
			edit(value.length - 1);
		}
	}

	function onPaste(e: ClipboardEvent) {
		const t = e.clipboardData?.getData('text') ?? '';
		if (/[,;\n]/.test(t)) {
			e.preventDefault();
			commitText(text + t);
		}
	}
</script>

<div class="relative flex min-h-10 items-start gap-2 border-b px-3 py-1.5">
	<label for={id} class="w-12 shrink-0 pt-1.5 text-sm text-muted-foreground">{label}</label>
	<div class="flex min-w-0 flex-1 flex-wrap items-center gap-1">
		{#each value as a, i (a.address + i)}
			{@const valid = isValidEmail(a.address)}
			<span
				class={cn(
					'inline-flex max-w-full items-center gap-1 rounded-full border py-0.5 pl-2.5 pr-1 text-xs',
					valid ? 'bg-secondary text-secondary-foreground' : 'border-destructive/50 bg-destructive/10 text-destructive'
				)}
				title={valid ? formatAddress(a) : `${a.address} is not a valid email address`}
				data-testid="wm-recipient-chip"
			>
				<button type="button" class="truncate" ondblclick={() => edit(i)} aria-label="Edit {formatAddress(a)}">
					{a.name || a.address}
				</button>
				<button
					type="button"
					class="rounded-full p-0.5 hover:bg-foreground/10"
					onclick={() => remove(i)}
					aria-label="Remove {a.address}"
				>
					<X class="h-3 w-3" />
				</button>
			</span>
		{/each}
		<input
			{id}
			bind:this={inputEl}
			bind:value={text}
			type="text"
			class="h-7 min-w-[8rem] flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
			autocomplete="off"
			spellcheck="false"
			role="combobox"
			aria-expanded={open}
			aria-controls={listId}
			aria-autocomplete="list"
			aria-activedescendant={open && active >= 0 ? `${listId}-${active}` : undefined}
			oninput={onInput}
			onkeydown={onKeydown}
			onpaste={onPaste}
			onblur={() => {
				setTimeout(() => {
					if (text.trim()) commitText();
					closeSuggestions();
				}, 120);
			}}
		/>
	</div>
	{@render trailing?.()}

	{#if open}
		<ul
			id={listId}
			role="listbox"
			aria-label="Suggestions"
			class="absolute left-14 right-3 top-full z-50 mt-1 max-h-64 overflow-auto rounded-md border bg-popover p-1 text-popover-foreground shadow-md"
		>
			{#each suggestions as c, i (c.email)}
				<li
					id="{listId}-{i}"
					role="option"
					aria-selected={i === active}
					class={cn('flex cursor-pointer flex-col rounded px-2 py-1.5 text-sm', i === active && 'bg-accent text-accent-foreground')}
					onmousedown={(e) => {
						e.preventDefault();
						pick(c);
					}}
					onmouseenter={() => (active = i)}
				>
					<span class="truncate font-medium">{c.name || c.email}</span>
					{#if c.name}<span class="truncate text-xs text-muted-foreground">{c.email}</span>{/if}
				</li>
			{/each}
		</ul>
	{/if}
</div>
