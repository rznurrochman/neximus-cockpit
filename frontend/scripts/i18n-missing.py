#!/usr/bin/env python3
"""List UI strings (keys of t('...')) that have no Indonesian translation in src/lib/i18n/id.ts.

    python3 scripts/i18n-missing.py          # from frontend/
Keys that are the same in both languages (Docker, nginx, PHP...) may stay missing on purpose."""
import glob, json, re, os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src')
PAT = re.compile(r"""\bt\(\s*(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")""")

def unesc(s):
    return s.encode('utf-8').decode('unicode_escape').encode('latin-1').decode('utf-8') if '\\' in s else s

keys = []
for f in sorted(glob.glob(ROOT + '/**/*.svelte', recursive=True) + glob.glob(ROOT + '/**/*.ts', recursive=True)):
    if f.endswith(os.path.join('i18n', 'id.ts')):
        continue
    for m in PAT.finditer(open(f, encoding='utf-8').read()):
        k = unesc(m.group(1) if m.group(1) is not None else m.group(2))
        if k not in keys:
            keys.append(k)
for m in re.finditer(r"label: '([^']+)'", open(ROOT + '/lib/nav.ts', encoding='utf-8').read()):
    if m.group(1) not in keys:
        keys.append(m.group(1))

dict_src = open(ROOT + '/lib/i18n/id.ts', encoding='utf-8').read()
have = set(json.loads('{' + m + '}').popitem()[0] for m in re.findall(r'^\t("(?:\\.|[^"\\])*": "(?:\\.|[^"\\])*")', dict_src, re.M))
missing = [k for k in keys if k not in have and re.search(r'[A-Za-z]{2,}', k)]
print(f'{len(keys)} keys, {len(missing)} without Indonesian text:')
for k in missing:
    print('  ' + json.dumps(k, ensure_ascii=False))
