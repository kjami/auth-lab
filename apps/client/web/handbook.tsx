import { marked } from 'marked';
import { useEffect, useRef, useState } from 'react';

export function HandbookPage({ slug }: { slug?: string }) {
  const [pages, setPages] = useState<Array<{ slug: string; title: string }>>([]);
  const body = useRef<HTMLDivElement>(null);
  useEffect(() => { void fetch('/api/handbook').then((r) => r.json()).then(setPages); }, []);
  useEffect(() => {
    if (!slug) return;
    let stale = false;
    void (async () => {
      const response = await fetch(`/api/handbook/${encodeURIComponent(slug)}`);
      if (stale || !body.current) return;
      if (!response.ok) { body.current.textContent = 'There is no page with that name.'; return; }
      // These pages come from this repository, not from users, so rendering them as HTML is safe.
      body.current.innerHTML = await marked.parse(await response.text());
      for (const table of body.current.querySelectorAll('table')) { const box = document.createElement('div'); box.className = 'scroll'; table.replaceWith(box); box.append(table); }
      const diagrams = [...body.current.querySelectorAll<HTMLElement>('code.language-mermaid')].map((code) => {
        const box = document.createElement('div');
        box.textContent = code.textContent;
        code.parentElement!.replaceWith(box);
        return box;
      });
      if (!diagrams.length) return;
      const { default: mermaid } = await import('mermaid');
      mermaid.initialize({ startOnLoad: false, theme: matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'neutral' });
      await mermaid.run({ nodes: diagrams });
    })();
    return () => { stale = true; };
  }, [slug]);
  if (!slug) return <><h1>Handbook</h1><ul>{pages.map((page) => <li key={page.slug}><a href={`#/handbook/${page.slug}`}>{page.title}</a></li>)}</ul></>;
  return <><p><a href="#/handbook">All pages</a></p><div ref={body}>Loading…</div></>;
}
