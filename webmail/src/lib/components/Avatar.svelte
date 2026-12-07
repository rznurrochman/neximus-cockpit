<script lang="ts">
	import type { Addr } from '../types';
	import { initials, avatarColor } from '../format';
	let { addr, size = 36 }: { addr: Addr | null | undefined; size?: 28 | 32 | 36 | 40 | 48 } = $props();
	const cls: Record<number, string> = { 28: 'h-7 w-7 text-[10px]', 32: 'h-8 w-8 text-[11px]', 36: 'h-9 w-9 text-xs', 40: 'h-10 w-10 text-[13px]', 48: 'h-12 w-12 text-sm' };
</script>

<span class="grid shrink-0 place-items-center rounded-full font-semibold text-white select-none {cls[size]} {avatarColor(addr?.email ?? '?')}" aria-hidden="true">{initials(addr)}</span>
