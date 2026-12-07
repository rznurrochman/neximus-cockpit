<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import { page } from '$app/state';
</script>

<div class="flex min-h-[60dvh] flex-col items-center justify-center text-center">
	<div class="font-mono text-6xl font-bold text-orange-500/60">{page.status}</div>
	<p class="mt-2 text-[13px] muted">{page.error?.message ?? t('Something went wrong.')}</p>
	<a href="/" class="btn btn-primary mt-5">{t("Back to the dashboard")}</a>
</div>
