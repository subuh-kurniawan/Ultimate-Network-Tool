#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
UltiNetMon Pro — Static Docs HTML Generator
Converts markdown documentation files into beautifully styled, bilingual HTML pages.
Defaults to Bahasa Indonesia.
Zero external dependencies (pure Python 3 stdlib).
"""

import os
import re
import html

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title} — UltiNetMon Pro Docs</title>
  <meta name="description" content="{description}">
  <link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220%22%22><text y=%2222%22 font-size=%2222%22>🛡️</text></svg>">
  <style>
    :root {{
      --bg-primary: #0b1120;
      --bg-secondary: #0f172a;
      --bg-card: #1e293b;
      --bg-hover: #334155;
      --text-main: #f8fafc;
      --text-muted: #94a3b8;
      --accent-emerald: #10b981;
      --accent-cyan: #06b6d4;
      --accent-blue: #3b82f6;
      --accent-purple: #8b5cf6;
      --accent-rose: #f43f5e;
      --accent-amber: #f59e0b;
      --border-color: #334155;
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }}

    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html {{ scroll-behavior: smooth; }}
    body {{
      background-color: var(--bg-primary);
      color: var(--text-main);
      font-family: var(--font-sans);
      line-height: 1.7;
      overflow-x: hidden;
    }}

    /* Header & Navigation */
    header {{
      position: sticky;
      top: 0;
      z-index: 100;
      background: rgba(15, 23, 42, 0.9);
      backdrop-filter: blur(12px);
      border-bottom: 1px solid var(--border-color);
      padding: 0.85rem 1.5rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }}

    .brand {{
      display: flex;
      align-items: center;
      gap: 0.75rem;
      text-decoration: none;
      color: var(--text-main);
      font-weight: 700;
      font-size: 1.25rem;
    }}

    .brand-badge {{
      font-size: 0.7rem;
      background: linear-gradient(135deg, var(--accent-emerald), var(--accent-cyan));
      color: #0b1120;
      padding: 0.2rem 0.5rem;
      border-radius: 9999px;
      font-weight: 800;
      letter-spacing: 0.5px;
    }}

    nav {{
      display: flex;
      align-items: center;
      gap: 1.25rem;
    }}

    nav a {{
      color: var(--text-muted);
      text-decoration: none;
      font-size: 0.9rem;
      font-weight: 500;
      transition: color 0.2s ease;
    }}

    nav a:hover, nav a.active {{
      color: var(--accent-cyan);
    }}

    .nav-actions {{
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }}

    .lang-btn {{
      background: var(--bg-card);
      border: 1px solid var(--border-color);
      color: var(--text-main);
      padding: 0.4rem 0.85rem;
      border-radius: 8px;
      cursor: pointer;
      font-size: 0.85rem;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 0.4rem;
      transition: all 0.2s;
    }}

    .lang-btn:hover {{
      border-color: var(--accent-cyan);
      background: var(--bg-hover);
    }}

    .github-link {{
      background: #24292f;
      color: #fff;
      padding: 0.4rem 0.85rem;
      border-radius: 8px;
      text-decoration: none;
      font-size: 0.85rem;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      border: 1px solid #444d56;
      transition: background 0.2s;
    }}

    .github-link:hover {{ background: #32383f; }}

    /* Main Container */
    .container {{
      max-width: 1040px;
      margin: 0 auto;
      padding: 3rem 1.5rem 6rem;
    }}

    .breadcrumb {{
      display: flex;
      align-items: center;
      gap: 0.5rem;
      font-size: 0.85rem;
      color: var(--text-muted);
      margin-bottom: 2rem;
    }}

    .breadcrumb a {{
      color: var(--accent-cyan);
      text-decoration: none;
    }}

    .breadcrumb a:hover {{ text-decoration: underline; }}

    /* Content Typography */
    .doc-content h1 {{
      font-size: 2.35rem;
      font-weight: 800;
      margin-bottom: 1.5rem;
      background: linear-gradient(to right, #ffffff, #94a3b8);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      border-bottom: 1px solid var(--border-color);
      padding-bottom: 1rem;
    }}

    .doc-content h2 {{
      font-size: 1.65rem;
      font-weight: 700;
      margin-top: 2.75rem;
      margin-bottom: 1rem;
      color: #f1f5f9;
      display: flex;
      align-items: center;
      gap: 0.5rem;
      border-bottom: 1px solid rgba(51, 65, 85, 0.4);
      padding-bottom: 0.5rem;
    }}

    .doc-content h3 {{
      font-size: 1.25rem;
      font-weight: 600;
      margin-top: 2rem;
      margin-bottom: 0.75rem;
      color: var(--accent-cyan);
    }}

    .doc-content h4 {{
      font-size: 1.05rem;
      font-weight: 600;
      margin-top: 1.5rem;
      margin-bottom: 0.5rem;
      color: #e2e8f0;
    }}

    .doc-content p {{
      color: #cbd5e1;
      margin-bottom: 1.25rem;
      font-size: 1rem;
    }}

    .doc-content ul, .doc-content ol {{
      margin-bottom: 1.5rem;
      padding-left: 1.75rem;
      color: #cbd5e1;
    }}

    .doc-content li {{
      margin-bottom: 0.5rem;
    }}

    .doc-content a {{
      color: var(--accent-cyan);
      text-decoration: none;
    }}

    .doc-content a:hover {{
      text-decoration: underline;
    }}

    .doc-content hr {{
      border: 0;
      height: 1px;
      background: var(--border-color);
      margin: 3rem 0;
    }}

    .doc-content img {{
      max-width: 100%;
      height: auto;
      border-radius: 10px;
      border: 1px solid var(--border-color);
      box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.5);
      margin: 1.5rem 0 2rem;
      cursor: pointer;
      transition: transform 0.2s;
    }}

    .doc-content img:hover {{
      transform: scale(1.01);
    }}

    /* Pre & Code */
    pre {{
      background: #030712;
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 1.25rem;
      margin: 1.5rem 0;
      overflow-x: auto;
      font-family: var(--font-mono);
      font-size: 0.9rem;
      color: #38bdf8;
      line-height: 1.5;
    }}

    code {{
      font-family: var(--font-mono);
      font-size: 0.875em;
      background: rgba(30, 41, 59, 0.8);
      color: #38bdf8;
      padding: 0.2rem 0.4rem;
      border-radius: 6px;
      border: 1px solid rgba(51, 65, 85, 0.6);
    }}

    pre code {{
      background: transparent;
      padding: 0;
      border: none;
      color: inherit;
    }}

    /* Tables */
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 1.75rem 0;
      font-size: 0.92rem;
      background: var(--bg-secondary);
      border-radius: 8px;
      overflow: hidden;
      border: 1px solid var(--border-color);
    }}

    th, td {{
      padding: 0.85rem 1rem;
      text-align: left;
      border-bottom: 1px solid var(--border-color);
    }}

    th {{
      background: var(--bg-card);
      color: var(--text-main);
      font-weight: 600;
    }}

    tr:hover {{
      background: rgba(51, 65, 85, 0.3);
    }}

    /* Callout & Blockquote */
    blockquote {{
      border-left: 4px solid var(--accent-cyan);
      background: rgba(6, 182, 212, 0.08);
      padding: 1rem 1.25rem;
      border-radius: 0 8px 8px 0;
      margin: 1.5rem 0;
      color: #e2e8f0;
    }}

    /* Lightbox Modal */
    .lightbox {{
      display: none;
      position: fixed;
      top: 0; left: 0; width: 100%; height: 100%;
      background: rgba(0, 0, 0, 0.92);
      backdrop-filter: blur(8px);
      z-index: 1000;
      justify-content: center;
      align-items: center;
      padding: 2rem;
    }}

    .lightbox.active {{ display: flex; }}

    .lightbox-content {{
      max-width: 90vw;
      max-height: 85vh;
      border-radius: 8px;
      border: 1px solid var(--border-color);
      box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.8);
    }}

    .lightbox-close {{
      position: absolute;
      top: 1.5rem;
      right: 2rem;
      font-size: 2rem;
      color: #fff;
      cursor: pointer;
      background: none;
      border: none;
    }}

    /* Footer */
    footer {{
      border-top: 1px solid var(--border-color);
      background: var(--bg-secondary);
      padding: 2.5rem 1.5rem;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.85rem;
    }}

    footer a {{ color: var(--accent-cyan); text-decoration: none; }}
    footer a:hover {{ text-decoration: underline; }}
  </style>
</head>
<body>

  <!-- Header -->
  <header>
    <a href="index.html" class="brand">
      <span>🛡️ UltiNetMon Pro</span>
      <span class="brand-badge">SOC v2.8</span>
    </a>
    <nav>
      <a href="index.html#features" id="nav_features">Fitur</a>
      <a href="ARCHITECTURE.html" id="nav_arch">Arsitektur</a>
      <a href="FEATURES.html" id="nav_feats">Kapabilitas</a>
      <a href="CYBER_DEFENSE.html" id="nav_defense">Pertahanan Siber</a>
      <a href="DEPLOYMENT_GUIDE.html" id="nav_deploy">Penerapan</a>
      <a href="API_REFERENCE.html" id="nav_api">API</a>
      <a href="CREDITS.html" id="nav_credits">Kredit</a>
    </nav>
    <div class="nav-actions">
      <button class="lang-btn" id="langToggle">🌐 <span id="currentLang">🇮🇩 ID</span></button>
      <a href="https://github.com/subuh-kurniawan/Ultimate-Network-Tool" target="_blank" rel="noopener" class="github-link">
        <svg height="16" width="16" viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg>
        GitHub
      </a>
    </div>
  </header>

  <!-- Main Content -->
  <main class="container">
    <div class="breadcrumb">
      <a href="index.html">Beranda</a> &rsaquo; <span>{title}</span>
    </div>

    <article class="doc-content">
      {content}
    </article>
  </main>

  <!-- Lightbox Modal -->
  <div class="lightbox" id="lightboxModal" onclick="closeLightbox()">
    <button class="lightbox-close" onclick="closeLightbox()">&times;</button>
    <img src="" alt="Enlarged Screenshot" class="lightbox-content" id="lightboxImg" onclick="event.stopPropagation()">
  </div>

  <!-- Footer -->
  <footer>
    <p>UltiNetMon Pro (Ultimate Network Tool) &copy; 2026 Subuh Kurniawan. Didistribusikan di bawah Lisensi MIT.</p>
    <p style="margin-top: 0.5rem;">
      <a href="ARCHITECTURE.html">Arsitektur</a> &bull;
      <a href="FEATURES.html">Fitur</a> &bull;
      <a href="CYBER_DEFENSE.html">Pertahanan Siber</a> &bull;
      <a href="DEPLOYMENT_GUIDE.html">Penerapan</a> &bull;
      <a href="API_REFERENCE.html">Referensi API</a> &bull;
      <a href="CREDITS.html">Kredit</a>
    </p>
  </footer>

  <script>
    // Lightbox for all images
    document.querySelectorAll('.doc-content img').forEach(img => {{
      img.addEventListener('click', () => {{
        const modal = document.getElementById('lightboxModal');
        const modalImg = document.getElementById('lightboxImg');
        modalImg.src = img.src;
        modal.classList.add('active');
      }});
    }});

    function closeLightbox() {{
      const modal = document.getElementById('lightboxModal');
      modal.classList.remove('active');
    }}

    document.addEventListener('keydown', (e) => {{
      if (e.key === 'Escape') closeLightbox();
    }});

    // Language switcher jumping between #english and #bahasa-indonesia anchors
    const langToggleBtn = document.getElementById('langToggle');
    const currentLangSpan = document.getElementById('currentLang');
    
    function setLang(lang) {{
      currentLangSpan.textContent = lang === 'en' ? '🇬🇧 EN' : '🇮🇩 ID';
      const targetAnchor = lang === 'en' ? '#english' : '#bahasa-indonesia';
      const el = document.querySelector(targetAnchor);
      if (el) {{
        el.scrollIntoView({{ behavior: 'smooth' }});
      }}
      localStorage.setItem('ultinetmon_doc_lang', lang);
    }}

    langToggleBtn.addEventListener('click', () => {{
      const current = localStorage.getItem('ultinetmon_doc_lang') || 'id';
      setLang(current === 'id' ? 'en' : 'id');
    }});

    window.addEventListener('DOMContentLoaded', () => {{
      const saved = localStorage.getItem('ultinetmon_doc_lang') || 'id';
      currentLangSpan.textContent = saved === 'en' ? '🇬🇧 EN' : '🇮🇩 ID';
      if (saved === 'en') {{
        const el = document.querySelector('#english');
        if (el) el.scrollIntoView({{ behavior: 'smooth' }});
      }}
    }});
  </script>
</body>
</html>
"""

def md_to_html(md_text):
    """Simple robust markdown to semantic HTML converter."""
    # Convert CRLF to LF
    text = md_text.replace('\r\n', '\n')

    # Convert code blocks
    def replace_code_block(match):
        code = html.escape(match.group(2).strip())
        lang = match.group(1) or ""
        return f'<pre><code class="language-{lang}">{code}</code></pre>'
    
    text = re.sub(r'```(\w+)?\n(.*?)```', replace_code_block, text, flags=re.DOTALL)

    # Convert inline code
    text = re.sub(r'`([^`]+)`', lambda m: f'<code>{html.escape(m.group(1))}</code>', text)

    # Convert images: ![alt](url) -> <img src="url" alt="alt" loading="lazy">
    text = re.sub(r'!\[([^\]]*)\]\(([^)]+)\)', r'<img src="\2" alt="\1" loading="lazy">', text)

    # Convert links: [text](url) -> <a href="url">text</a>
    # Also adjust links ending in .md to .html for website browsing
    def replace_link(match):
        label = match.group(1)
        url = match.group(2)
        if url.endswith('.md') and not url.startswith('http'):
            url = url[:-3] + '.html'
        elif '.md#' in url and not url.startswith('http'):
            url = url.replace('.md#', '.html#')
        return f'<a href="{url}">{label}</a>'
    
    text = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', replace_link, text)

    # Convert headers
    text = re.sub(r'^#### (.*?)$', r'<h4>\1</h4>', text, flags=re.MULTILINE)
    text = re.sub(r'^### (.*?)$', r'<h3>\1</h3>', text, flags=re.MULTILINE)
    text = re.sub(r'^## (.*?)$', r'<h2>\1</h2>', text, flags=re.MULTILINE)
    text = re.sub(r'^# (.*?)$', r'<h1>\1</h1>', text, flags=re.MULTILINE)

    # Convert horizontal rules
    text = re.sub(r'^\s*---\s*$', r'<hr>', text, flags=re.MULTILINE)

    # Convert bold and italic
    text = re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', text)
    text = re.sub(r'\*(.*?)\*', r'<em>\1</em>', text)

    # Convert lists & paragraphs
    lines = text.split('\n')
    output = []
    in_list = False
    in_table = False

    for line in lines:
        stripped = line.strip()
        
        # Table rows
        if stripped.startswith('|') and stripped.endswith('|'):
            if not in_table:
                in_table = True
                output.append('<table>')
            # Check if divider row
            if re.match(r'^\|[\s:-]+\|$', stripped):
                continue
            cells = [c.strip() for c in stripped[1:-1].split('|')]
            row_html = "".join(f"<td>{c}</td>" for c in cells)
            output.append(f"<tr>{row_html}</tr>")
            continue
        else:
            if in_table:
                in_table = False
                output.append('</table>')

        # List items
        if stripped.startswith('* ') or stripped.startswith('- '):
            if not in_list:
                in_list = True
                output.append('<ul>')
            item_content = stripped[2:]
            output.append(f'<li>{item_content}</li>')
            continue
        elif in_list and stripped == '':
            in_list = False
            output.append('</ul>')
            continue
        elif in_list and not (stripped.startswith('* ') or stripped.startswith('- ')):
            in_list = False
            output.append('</ul>')

        # Blockquotes
        if stripped.startswith('> '):
            output.append(f'<blockquote>{stripped[2:]}</blockquote>')
            continue

        # Normal line / paragraph
        if stripped.startswith('<') and stripped.endswith('>'):
            output.append(stripped)
        elif stripped != '':
            output.append(f'<p>{stripped}</p>')
        else:
            output.append('')

    if in_list:
        output.append('</ul>')
    if in_table:
        output.append('</table>')

    return '\n'.join(output)

DOCS_DIR = os.path.expanduser('~/ultinetmon/docs')

PAGES = [
    {
        "source": "FEATURES.md",
        "output": "FEATURES.html",
        "title": "Fitur & Kapabilitas Lengkap",
        "description": "Panduan mendalam 10 subsistem: Kartografi Topologi, Pemburu Ancaman, Sniffer, Telemetri Cloud, dan AI Co-Pilot."
    },
    {
        "source": "CREDITS.md",
        "output": "CREDITS.html",
        "title": "Kredit & Atribusi Upstream",
        "description": "Penghargaan terbuka terhadap proyek Vedetta, LAN-Orangutan, L0p4Map, Project Deep Focus, Wireshark, NIST, dan Cloudflare/Google DoH."
    },
    {
        "source": "ARCHITECTURE.md",
        "output": "ARCHITECTURE.html",
        "title": "Arsitektur & Cetak Biru Sistem",
        "description": "Arsitektur sistem, engine Python 3 murni tanpa dependencies, concurrency pipeline, dan pemrosesan paket."
    },
    {
        "source": "CYBER_DEFENSE.md",
        "output": "CYBER_DEFENSE.html",
        "title": "Pertahanan Siber Aktif & Karantina Host",
        "description": "Audit keracunan ARP, verifikasi DNS-over-HTTPS, deteksi Rogue DHCP, dan skrip karantina host."
    },
    {
        "source": "DEPLOYMENT_GUIDE.md",
        "output": "DEPLOYMENT_GUIDE.html",
        "title": "Panduan Penerapan Lintas Platform",
        "description": "Instruksi penerapan macOS (Menubar & App), Windows (Headless VBScript), dan Linux (Systemd & Desktop)."
    },
    {
        "source": "API_REFERENCE.md",
        "output": "API_REFERENCE.html",
        "title": "Referensi Spesifikasi REST API",
        "description": "Spesifikasi endpoint REST API lengkap untuk scraping telemetri, scan otomatis, dan kontrol."
    }
]

def main():
    print("Building HTML Documentation Pages for GitHub Pages (Default: Bahasa Indonesia)...")
    for page in PAGES:
        src_path = os.path.join(DOCS_DIR, page["source"])
        out_path = os.path.join(DOCS_DIR, page["output"])
        
        if not os.path.exists(src_path):
            print(f"Warning: {src_path} not found. Skipping.")
            continue
            
        with open(src_path, "r", encoding="utf-8") as f:
            md_content = f.read()
            
        html_body = md_to_html(md_content)
        final_html = HTML_TEMPLATE.format(
            title=page["title"],
            description=page["description"],
            content=html_body
        )
        
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(final_html)
            
        print(f"✓ Generated: {out_path} ({len(final_html):,} bytes)")

    print("\nAll HTML documentation pages regenerated successfully with default Bahasa Indonesia!")

if __name__ == "__main__":
    main()
