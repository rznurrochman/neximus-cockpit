// Applied before first paint (external file: the webmail CSP forbids inline scripts).
(function () {
	try {
		var t = localStorage.getItem('webmail.theme') || 'system';
		var dark = t === 'dark' || (t === 'system' && matchMedia('(prefers-color-scheme: dark)').matches);
		document.documentElement.classList.toggle('dark', dark);
		var d = localStorage.getItem('webmail.density');
		if (d === 'compact') document.documentElement.classList.add('compact');
	} catch (e) {}
})();
