<script lang="ts">
	// Edits a list of short strings (IPs/networks, ids) as one entry per line.
	let { value = $bindable<string[]>([]), placeholder = '', rows = 4, id }: { value?: string[]; placeholder?: string; rows?: number; id?: string } = $props();
	let text = $state(value.join('\n'));
	$effect(() => {
		const next = text
			.split(/[\s,;]+/)
			.map((s) => s.trim())
			.filter(Boolean);
		if (next.join('\n') !== value.join('\n')) value = next;
	});
</script>

<textarea {id} class="textarea mono text-[12px]" {rows} {placeholder} bind:value={text} spellcheck="false"></textarea>
