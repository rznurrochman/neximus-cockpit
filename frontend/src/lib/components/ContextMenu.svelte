<script lang="ts" module>
	import type { Component } from 'svelte';

	export type MenuItem =
		| {
				label: string;
				icon?: Component<{ size?: number; class?: string }>;
				/** right-aligned hint, e.g. a key or a count */
				hint?: string;
				danger?: boolean;
				disabled?: boolean;
				run: () => unknown;
		  }
		| 'separator';
</script>

<script lang="ts">
	import { tick } from 'svelte';

	/** A menu at the pointer (right-click / long-press): `menu.show(x, y, items)`. Closes on Escape, outside click, scroll. */
	let open = $state(false);
	let items = $state<MenuItem[]>([]);
	let pos = $state({ x: 0, y: 0 });
	let el: HTMLDivElement | undefined = $state();
	let restore: HTMLElement | null = null;

	export async function show(x: number, y: number, list: MenuItem[]) {
		// no separators at the ends or twice in a row
		items = list.filter((it, i, a) => it !== 'separator' || (i > 0 && i < a.length - 1 && a[i - 1] !== 'separator'));
		if (!items.length) return;
		restore = document.activeElement as HTMLElement | null;
		pos = { x, y };
		open = true;
		await tick();
		if (!el) return;
		// keep it on screen (flip to the left/up near the edges)
		const r = el.getBoundingClientRect();
		const vw = window.innerWidth;
		const vh = window.innerHeight;
		pos = { x: x + r.width > vw - 8 ? Math.max(8, x - r.width) : x, y: y + r.height > vh - 8 ? Math.max(8, vh - r.height - 8) : y };
		buttons()[0]?.focus();
	}

	export function close() {
		if (!open) return;
		open = false;
		restore?.focus?.();
		restore = null;
	}

	function buttons(): HTMLButtonElement[] {
		return el ? Array.from(el.querySelectorAll<HTMLButtonElement>('button:not(:disabled)')) : [];
	}

	function onkey(e: KeyboardEvent) {
		if (!open) return;
		const b = buttons();
		const i = b.indexOf(document.activeElement as HTMLButtonElement);
		if (e.key === 'Escape') {
			e.preventDefault();
			close();
		} else if (e.key === 'ArrowDown') {
			e.preventDefault();
			b[(i + 1) % b.length]?.focus();
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			b[(i - 1 + b.length) % b.length]?.focus();
		} else if (e.key === 'Home') {
			e.preventDefault();
			b[0]?.focus();
		} else if (e.key === 'End') {
			e.preventDefault();
			b[b.length - 1]?.focus();
		} else if (e.key === 'Tab') {
			close();
		}
	}

	function outside(e: PointerEvent) {
		if (open && el && !el.contains(e.target as Node)) close();
	}

	function pick(it: Exclude<MenuItem, 'separator'>) {
		close();
		it.run();
	}
</script>

<svelte:window onkeydown={onkey} onpointerdown={outside} onresize={close} onscroll={close} onblur={close} />

{#if open}
	<div
		bind:this={el}
		role="menu"
		tabindex="-1"
		class="ctxmenu fixed z-[70] min-w-48 max-w-72 rounded-lg border border-zinc-200 bg-white py-1 text-[13px] shadow-lg dark:border-zinc-700 dark:bg-zinc-900"
		style="left: {pos.x}px; top: {pos.y}px"
		oncontextmenu={(e) => e.preventDefault()}
	>
		{#each items as it, i (i)}
			{#if it === 'separator'}
				<div class="my-1 border-t border-zinc-200 dark:border-zinc-800" role="separator"></div>
			{:else}
				{@const Icon = it.icon}
				<button
					type="button"
					role="menuitem"
					class="flex w-full items-center gap-2 px-3 py-1.5 text-left outline-none hover:bg-zinc-100 focus:bg-zinc-100 disabled:opacity-40 dark:hover:bg-zinc-800 dark:focus:bg-zinc-800 {it.danger ? 'text-[var(--red)]' : ''}"
					disabled={it.disabled}
					onclick={() => pick(it)}
				>
					{#if Icon}<Icon size={14} class="shrink-0 {it.danger ? '' : 'text-zinc-400'}" />{:else}<span class="w-[14px] shrink-0"></span>{/if}
					<span class="truncate">{it.label}</span>
					{#if it.hint}<span class="ml-auto pl-3 text-xs muted">{it.hint}</span>{/if}
				</button>
			{/if}
		{/each}
	</div>
{/if}
