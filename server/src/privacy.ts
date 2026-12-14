// The privacy policy at /privacy, rendered from public/privacy.md (a copy of
// the repo's PRIVACY.md). The policy uses only headings, paragraphs, bullet and
// numbered lists, **bold**, `code` and bare links, so this is all it handles.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const esc = (s: string): string => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function inline(s: string): string {
  return esc(s)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
    .replace(/\b(https?:\/\/[^\s<)]+[^\s<).,])/g, '<a href="$1">$1</a>')
    .replace(/\b([\w.+-]+@[\w-]+\.[\w.]+[a-z])/g, '<a href="mailto:$1">$1</a>');
}

export function renderMarkdown(md: string): string {
  const out: string[] = [];
  let para: string[] = [];
  let list: { tag: 'ul' | 'ol'; items: string[] } | null = null;
  const flushPara = () => {
    if (para.length) out.push(`<p>${inline(para.join(' '))}</p>`);
    para = [];
  };
  const flushList = () => {
    if (list) out.push(`<${list.tag}>${list.items.map((i) => `<li>${inline(i)}</li>`).join('')}</${list.tag}>`);
    list = null;
  };
  for (const line of md.split(/\r?\n/)) {
    const heading = /^(#{1,3}) (.*)$/.exec(line);
    const bullet = /^- (.*)$/.exec(line);
    const numbered = /^\d+\. (.*)$/.exec(line);
    const cont = /^\s+(\S.*)$/.exec(line);
    if (heading) {
      flushPara();
      flushList();
      out.push(`<h${heading[1]!.length}>${inline(heading[2]!)}</h${heading[1]!.length}>`);
    } else if (bullet || numbered) {
      flushPara();
      const tag = bullet ? 'ul' : 'ol';
      if (list && list.tag !== tag) flushList();
      list ??= { tag, items: [] };
      list.items.push((bullet ?? numbered)![1]!);
    } else if (cont && list) {
      list.items[list.items.length - 1] += ' ' + cont[1];
    } else if (line.trim() === '') {
      flushPara();
      flushList();
    } else {
      flushList();
      para.push(line.trim());
    }
  }
  flushPara();
  flushList();
  return out.join('\n');
}

export function privacyPage(): string {
  let body = '<p>The privacy policy is temporarily unavailable. Email support@highbough.org.</p>';
  try {
    body = renderMarkdown(readFileSync(join(import.meta.dirname, '..', 'public', 'privacy.md'), 'utf8'));
  } catch {
    // Keep the fallback text.
  }
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cipher Watch privacy policy</title>
<link rel="canonical" href="https://cipherwatch.highbough.org/privacy">
<link rel="icon" href="/icon.png">
<style>
body{font:16px/1.6 system-ui,Segoe UI,sans-serif;margin:0;color:#1d2330;background:#fff}
main,header{max-width:44rem;margin:0 auto;padding:1rem 1.25rem}
header a{color:inherit;font-weight:600;text-decoration:none}
h1{font-size:1.8rem}h2{font-size:1.25rem;margin-top:2rem}
code{background:#f0f2f6;padding:.1em .3em;border-radius:3px}
a{color:#0a5bd3}
</style>
</head>
<body>
<header><a href="/">&larr; Cipher Watch</a></header>
<main>
<!--email_off-->${body}<!--/email_off-->
</main>
</body>
</html>`;
}
