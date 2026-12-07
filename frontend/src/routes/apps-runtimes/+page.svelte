<script lang="ts">
	import { t } from '#lib/i18n.svelte.ts';
	import PageHeader from '#lib/components/PageHeader.svelte';
	import RuntimesCard from '#lib/components/site/RuntimesCard.svelte';
</script>

<svelte:head><title>{t('Runtimes · Cockpit')}</title></svelte:head>

<PageHeader title={t('Runtimes')} subtitle={t('Node.js and Python for app sites (Node.js, Python, Go)')} />
<RuntimesCard />
