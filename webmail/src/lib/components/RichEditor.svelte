<script lang="ts">
	// Minimal rich-text editor: contenteditable + execCommand (bold, italic, underline, lists, link, quote, clear).
	// Pasted HTML is cleaned (no scripts/styles/frames/event handlers, remote images dropped).
	import { Bold, Italic, Underline, List, ListOrdered, Link, Quote, RemoveFormatting } from '@lucide/svelte';
	import { t } from '../i18n.svelte';
	import { ui } from '../ui.svelte';

	let { html = $bindable(''), placeholder = '', onchange }: { html: string; placeholder?: string; onchange?: () => void } = $props();
	let el: HTMLDivElement | undefined = $state();
	let initialised = false;

	$effect(() => {
		if (el && !initialised) {
			el.innerHTML = html;
			initialised = true;
		}
	});

	export function setHtml(h: string) {
		if (el) el.innerHTML = h;
		html = h;
	}
	export function focus() {
		el?.focus();
	}
	/** Put the caret at the start of the first paragraph (above signature / quoted text). */
	export function focusStart() {
		if (!el) return;
		el.focus();
		const first = el.firstElementChild ?? el;
		const r = document.createRange();
		r.setStart(first, 0);
		r.collapse(true);
		const sel = window.getSelection();
		sel?.removeAllRanges();
		sel?.addRange(r);
	}

	// Until the user types, a click on empty editor space or keyboard focus lands in the first paragraph instead of
	// at the end of the signature / quote.
	let typed = false;
	let pointer = false;
	function onmousedown(e: MouseEvent) {
		pointer = true;
		if (!typed && e.target === el) {
			e.preventDefault();
			focusStart();
		}
	}
	function onfocus() {
		if (!typed && !pointer) setTimeout(focusStart, 0);
		pointer = false;
	}
	export function element() {
		return el;
	}

	function sync() {
		typed = true;
		html = el?.innerHTML ?? '';
		onchange?.();
	}

	function cmd(name: string, value?: string) {
		el?.focus();
		document.execCommand(name, false, value);
		sync();
	}

	async function link() {
		const sel = window.getSelection();
		const range = sel && sel.rangeCount ? sel.getRangeAt(0).cloneRange() : null;
		const url = await ui.prompt({ title: t('Insert link'), placeholder: 'https://', value: 'https://' });
		if (!url || !/^(https?:|mailto:)/i.test(url)) return;
		el?.focus();
		if (range) {
			sel?.removeAllRanges();
			sel?.addRange(range);
		}
		if (range && range.collapsed) document.execCommand('insertHTML', false, `<a href="${url.replace(/"/g, '%22')}">${url.replace(/</g, '&lt;')}</a>`);
		else document.execCommand('createLink', false, url);
		sync();
	}

	function clean(h: string): string {
		const d = new DOMParser().parseFromString(h, 'text/html');
		d.querySelectorAll('script,style,iframe,object,embed,form,input,button,meta,link,svg,math').forEach((n) => n.remove());
		d.querySelectorAll('*').forEach((n) => {
			for (const a of [...n.attributes]) {
				const name = a.name.toLowerCase();
				if (name.startsWith('on') || name === 'class' || name === 'id' || (name === 'href' && /^\s*javascript:/i.test(a.value))) n.removeAttribute(a.name);
				if (name === 'src' && !/^data:image\//i.test(a.value)) n.removeAttribute(a.name);
			}
		});
		return d.body.innerHTML;
	}

	function paste(e: ClipboardEvent) {
		const h = e.clipboardData?.getData('text/html');
		if (!h) return; // plain text: let the browser insert it
		e.preventDefault();
		document.execCommand('insertHTML', false, clean(h));
		sync();
	}

	function keydown(e: KeyboardEvent) {
		if (!(e.ctrlKey || e.metaKey)) return;
		const k = e.key.toLowerCase();
		if (k === 'b' || k === 'i' || k === 'u') {
			e.preventDefault();
			cmd(k === 'b' ? 'bold' : k === 'i' ? 'italic' : 'underline');
		} else if (k === 'k') {
			e.preventDefault();
			link();
		}
	}

	const tools = [
		{ icon: Bold, label: 'Bold', run: () => cmd('bold') },
		{ icon: Italic, label: 'Italic', run: () => cmd('italic') },
		{ icon: Underline, label: 'Underline', run: () => cmd('underline') },
		{ icon: List, label: 'Bulleted list', run: () => cmd('insertUnorderedList') },
		{ icon: ListOrdered, label: 'Numbered list', run: () => cmd('insertOrderedList') },
		{ icon: Link, label: 'Link', run: link },
		{ icon: Quote, label: 'Quote', run: () => cmd('formatBlock', 'blockquote') },
		{ icon: RemoveFormatting, label: 'Clear formatting', run: () => (cmd('removeFormat'), cmd('formatBlock', 'div')) }
	];
</script>

<div class="flex min-h-0 flex-1 flex-col">
	<div class="no-scrollbar flex shrink-0 gap-0.5 overflow-x-auto border-b border-zinc-200 px-2 py-1 dark:border-zinc-800" role="toolbar" aria-label={t('Formatting')}>
		{#each tools as tool (tool.label)}
			<button type="button" class="icon-btn h-7 w-7" onmousedown={(e) => e.preventDefault()} onclick={tool.run} title={t(tool.label)} aria-label={t(tool.label)}>
				<tool.icon size={15} />
			</button>
		{/each}
	</div>
	<div
		bind:this={el}
		class="editor min-h-0 flex-1 overflow-y-auto px-4 py-3 text-[14px] leading-relaxed"
		contenteditable="true"
		role="textbox"
		aria-multiline="true"
		aria-label={t('Message body')}
		tabindex="0"
		data-placeholder={placeholder}
		oninput={sync}
		{onmousedown}
		{onfocus}
		onpaste={paste}
		onkeydown={keydown}
	></div>
</div>
