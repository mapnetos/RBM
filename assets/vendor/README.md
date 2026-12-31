# Assets locais (operação offline em campo)

Arquivos de terceiros versionados localmente para que o NetAdmin RB Pro funcione sem acesso à internet:

- `tailwindcss.js` — Tailwind CSS Play CDN (MIT License) — https://cdn.tailwindcss.com
- `fontawesome/css/all.min.css` + `fontawesome/webfonts/*` — Font Awesome Free 6.4.0 (ícones CC BY 4.0; fontes SIL OFL 1.1; código MIT) — https://fontawesome.com

O servidor (`server.js`) entrega estes arquivos com MIME correto e `Cache-Control` de 24h.
