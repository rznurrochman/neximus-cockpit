<script lang="ts">
	// Disaster recovery: how to rebuild this server on a fresh VPS from an off-site destination with
	// scripts/restore-server.sh. The commands never contain secrets: keys and the passphrase are placeholders.
	import { t } from '#lib/i18n.svelte.ts';
	import type { FullBackupConfig, BackupDestination } from '#lib/types.ts';
	import CopyButton from '../CopyButton.svelte';
	import { LifeBuoy, TriangleAlert } from '@lucide/svelte';

	let { config, hostname = '' }: { config: FullBackupConfig; hostname?: string } = $props();

	const dests = $derived((config.destinations ?? []).filter((d) => d.enabled));
	let pick = $state<string>('');
	const dest = $derived<BackupDestination | null>(dests.find((d) => String(d.id) === pick) ?? dests[0] ?? null);

	const q = (s: string) => (/^[A-Za-z0-9_./:@=-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`);
	const command = $derived.by(() => {
		const lines = ['# on the new server (Ubuntu 22.04 / 24.04), as root, inside the unpacked Cockpit release'];
		if (dest?.kind === 's3' && dest.s3) {
			lines.push("export S3_ACCESS_KEY='<ACCESS_KEY_ID>' S3_SECRET_KEY='<SECRET_ACCESS_KEY>'");
			lines.push('./scripts/restore-server.sh --from s3 \\', `  --endpoint ${q(dest.s3.endpoint)} \\`, `  --bucket ${q(dest.s3.bucket)} \\`);
			if (dest.s3.region && dest.s3.region !== 'auto') lines.push(`  --region ${q(dest.s3.region)} \\`);
			if (dest.s3.prefix) lines.push(`  --prefix ${q(dest.s3.prefix)} \\`);
			if (dest.s3.path_style) lines.push('  --path-style \\');
		} else if (dest?.kind === 'sftp' && dest.sftp) {
			lines.push('./scripts/restore-server.sh --from sftp \\', `  --host ${q(dest.sftp.host)} --port ${dest.sftp.port} --user ${q(dest.sftp.user)} \\`, `  --path ${q(dest.sftp.path)} \\`, '  --key <path/to/private_key> \\');
		} else {
			lines.push('./scripts/restore-server.sh --from dir --path /path/to/copy \\');
		}
		if (hostname) lines.push(`  --hostname ${q(hostname)} \\`);
		lines.push('  --set latest');
		return lines.join('\n');
	});
</script>

<div class="space-y-3 p-4">
	<div class="flex items-start gap-3">
		<LifeBuoy size={20} class="mt-0.5 shrink-0 text-zinc-400" />
		<div class="space-y-1 text-[13px]">
			<p>{t('If this server is lost, a fresh VPS can be rebuilt from an off-site backup set with one script:')}</p>
			<ol class="ml-4 list-decimal space-y-0.5 muted">
				<li>{t('Copy the Cockpit release to the new server and unpack it.')}</li>
				<li>{t('Run the command below. It installs Cockpit, downloads and decrypts the set (it asks for the passphrase), restores configuration, databases, websites, mail and Docker, then prints a health report.')}</li>
				<li>{t('Point DNS to the new server when the report is clean.')}</li>
			</ol>
			<p class="muted">{t('Add --list to see the sets on the destination, --dry-run to see what would happen, or --only sites,databases to restore part of it (config, databases, sites, mail, docker). The firewall is only restored with --with-firewall. The script refuses to run on a server that already runs Cockpit unless --force is given.')}</p>
		</div>
	</div>
	{#if dests.length > 1}
		<select class="select w-64" bind:value={pick}>
			{#each dests as d (d.id)}<option value={String(d.id)}>{d.label}</option>{/each}
		</select>
	{/if}
	{#if !dests.length}
		<div class="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[13px] text-amber-800 dark:text-amber-300">
			<TriangleAlert size={15} class="shrink-0" />{t('No off-site destination is enabled: only a local set (copied by hand) can be used.')}
		</div>
	{/if}
	<div class="relative">
		<pre class="mono overflow-x-auto rounded-md bg-zinc-950 p-3 pr-10 text-[12px] text-zinc-200">{command}</pre>
		<div class="absolute top-2 right-2"><CopyButton text={command} /></div>
	</div>
	<p class="hint">{t('Placeholders in <…> are yours to fill in; secrets are never shown here.')}{#if config.encryption} {t('Keep the encryption passphrase at hand.')}{/if}{#if dest?.kind === 'sftp'} {t('SFTP needs the private key of this server (/var/lib/cockpit/backup-ssh/id_ed25519): keep a copy of it outside the server too.')}{/if}</p>
</div>
