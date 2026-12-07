<script lang="ts">
	// Recipient field: chips + autocomplete from /contacts/suggest. Enter / Tab / comma commits, Backspace removes.
	import { X } from '@lucide/svelte';
	import { api } from '../api';
	import { t } from '../i18n.svelte';
	import { EMAIL_RE, parseAddrs, addrFull } from '../format';
	import type { Addr, Suggestion } from '../types';

	let { value = $bindable([]), label, id, onchange }: { value: Addr[]; label: string; id: string; onchange?: () => void } = $props();
	let text = $state('');
	let sugg = $state<Suggestion[]>([]);
	let active = $state(0);
	let input: HTMLInputElement | undefined = $state();
	let timer: ReturnType<typeof setTimeout> | null = null;
	let seq = 0;

	function commit(raw = text) {
		const { ok, bad } = parseAddrs(raw);
		const add = ok.filter((a) => !value.some((v) => v.email.toLowerCase() === a.email.toLowerCase()));
		value = [...value, ...add, ...bad.map((b) => ({ name: null, email: b }))];
		text = '';
		sugg = [];
		onchange?.();
	}
	function pick(s: Suggestion) {
		if (!value.some((v) => v.email.toLowerCase() === s.email.toLowerCase())) value = [...value, { name: s.name, email: s.email }];
		text = '';
		sugg = [];
		input?.focus();
		onchange?.();
	}
	function removeAt(i: number) {
		value = value.filter((_, j) => j !== i);
		onchange?.();
	}
	function oninput() {
		if (/[,;]\s*$/.test(text)) return commit(text.replace(/[,;]\s*$/, ''));
		if (timer) clearTimeout(timer);
		const q = text.trim();
		if (q.length < 2) {
			sugg = [];
			return;
		}
		const my = ++seq;
		timer = setTimeout(async () => {
			try {
				const r = await api.suggest(q);
				if (my === seq) {
					sugg = r.filter((s) => !value.some((v) => v.email.toLowerCase() === s.email.toLowerCase()));
					active = 0;
				}
			} catch {
				sugg = [];
			}
		}, 150);
	}
	function onkeydown(e: KeyboardEvent) {
		if (sugg.length && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
			e.preventDefault();
			active = (active + (e.key === 'ArrowDown' ? 1 : sugg.length - 1)) % sugg.length;
		} else if (e.key === 'Enter' || (e.key === 'Tab' && text.trim())) {
			if (sugg.length) {
				e.preventDefault();
				pick(sugg[active]);
			} else if (text.trim()) {
				e.preventDefault();
				commit();
			}
		} else if (e.key === 'Escape' && sugg.length) {
			e.stopPropagation();
			sugg = [];
		} else if (e.key === 'Backspace' && !text && value.length) removeAt(value.length - 1);
	}
	function onpaste(e: ClipboardEvent) {
		const s = e.clipboardData?.getData('text') ?? '';
		if (/[,;\n]/.test(s)) {
			e.preventDefault();
			commit(s);
		}
	}
</script>

<div class="relative flex min-h-10 items-start gap-2 border-b border-zinc-200 px-3 py-1.5 dark:border-zinc-800">
	<label for={id} class="w-10 shrink-0 pt-1 text-[13px] text-zinc-500">{label}</label>
	<div class="flex min-w-0 flex-1 flex-wrap items-center gap-1">
		{#each value as a, i (a.email + i)}
			{@const bad = !EMAIL_RE.test(a.email)}
			<span class="inline-flex max-w-full items-center gap-1 rounded-full py-0.5 pr-1 pl-2.5 text-[12.5px] {bad ? 'bg-red-500/15 text-red-700 dark:text-red-300' : 'bg-zinc-200/80 text-zinc-800 dark:bg-zinc-800 dark:text-zinc-200'}" title={addrFull(a)}>
				<span class="truncate">{a.name || a.email}</span>
				<button type="button" class="rounded-full p-0.5 hover:bg-black/10 dark:hover:bg-white/10" onclick={() => removeAt(i)} aria-label={t('Remove {who}', { who: a.email })}><X size={11} /></button>
			</span>
		{/each}
		<input
			bind:this={input}
			{id}
			class="h-7 min-w-32 flex-1 bg-transparent text-[13.5px] outline-none"
			type="text"
			autocomplete="off"
			role="combobox"
			aria-expanded={sugg.length > 0}
			aria-controls={id + '-list'}
			aria-autocomplete="list"
			bind:value={text}
			{oninput}
			{onkeydown}
			{onpaste}
			onblur={() => setTimeout(() => (text.trim() ? commit() : (sugg = [])), 150)}
		/>
	</div>
	{#if sugg.length}
		<ul id={id + '-list'} class="menu top-full left-12 w-80 max-w-[calc(100%-3rem)]" role="listbox">
			{#each sugg as s, i (s.email)}
				<li role="option" aria-selected={i === active}>
					<button type="button" class="menu-item {i === active ? 'bg-zinc-100 dark:bg-zinc-800' : ''}" onmousedown={(e) => e.preventDefault()} onclick={() => pick(s)}>
						<span class="min-w-0 flex-1">
							<span class="block truncate font-medium">{s.name || s.email}</span>
							{#if s.name}<span class="block truncate text-xs text-zinc-500">{s.email}</span>{/if}
						</span>
						{#if s.source === 'contact'}<span class="pill pill-blue">{t('Contact')}</span>{/if}
					</button>
				</li>
			{/each}
		</ul>
	{/if}
</div>
