/**
 * @fileoverview Módulo de Filtro de Conteúdo (DNS Firewall) com listas open-source de alta confiança.
 * Sincroniza blocklists para cache local (data/content_filter/), gera scripts .rsc e aplica/remove
 * entradas /ip dns static na RouterBoard via API Binária (comentário RBM_CF).
 */

const fs = require('node:fs');
const path = require('node:path');

const CACHE_DIR_NAME = 'content_filter';
const COMMENT_PREFIX = 'RBM_CF';
const MAX_DOMAINS_CAP = 5000;

const SOURCES = [
    {
        id: 'stevenblack-unified',
        name: 'StevenBlack Unified (Ads + Malware + Tracking)',
        url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
        format: 'hosts',
        license: 'MIT',
        homepage: 'https://github.com/StevenBlack/hosts',
        description: 'Lista agregada e amplamente adotada pela comunidade, combinando anúncios, malware e rastreadores.'
    },
    {
        id: 'adaway',
        name: 'AdAway Official Hosts',
        url: 'https://adaway.org/hosts.txt',
        format: 'hosts',
        license: 'CC BY-NC-SA (ver projeto)',
        homepage: 'https://github.com/AdAway/adaway.github.io',
        description: 'Lista oficial do projeto open-source AdAway para bloqueio de anúncios em nível de DNS.'
    },
    {
        id: 'adguard-dns',
        name: 'AdGuard DNS Filter',
        url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
        format: 'adblock',
        license: 'CC BY-NC-SA 4.0',
        homepage: 'https://github.com/AdguardTeam/AdGuardSDNSFilter',
        description: 'Filtro DNS mantido pela AdGuard, com regras de anúncios, rastreadores e domínios maliciosos.'
    },
    {
        id: 'oisd-small',
        name: 'OISD Small (domains)',
        url: 'https://small.oisd.nl/domainswild',
        format: 'plain',
        license: 'Uso gratuito pessoal/não comercial (ver OISD)',
        homepage: 'https://oisd.nl',
        description: 'Lista enxuta e bastante popular na comunidade para bloqueio de anúncios sem excesso de falsos positivos.'
    }
];

function getCacheDir(rootDir) {
    return path.join(rootDir, 'data', CACHE_DIR_NAME);
}

function getMetaPath(rootDir) {
    return path.join(getCacheDir(rootDir), 'meta.json');
}

function readMeta(rootDir) {
    try {
        return JSON.parse(fs.readFileSync(getMetaPath(rootDir), 'utf-8')) || {};
    } catch (_) {
        return {};
    }
}

function writeMeta(rootDir, meta) {
    fs.mkdirSync(getCacheDir(rootDir), { recursive: true });
    const tmp = getMetaPath(rootDir) + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(meta, null, 2), 'utf-8');
    fs.renameSync(tmp, getMetaPath(rootDir));
}

function sourceCachePath(rootDir, sourceId) {
    const safeId = String(sourceId || '').replace(/[^a-zA-Z0-9_-]/g, '_');
    return path.join(getCacheDir(rootDir), `${safeId}.txt`);
}

function isValidDomain(domain) {
    const d = String(domain || '').trim().toLowerCase().replace(/\.$/, '');
    if (!d || d.length > 253) return false;
    if (d === 'localhost' || d.endsWith('.local') || d.endsWith('.lan') || d.endsWith('.arpa')) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(d)) return false;
    if (d.includes('..') || d.startsWith('.') || d.includes('_')) return false;
    return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d);
}

function extractDomainCandidate(raw, format) {
    let line = String(raw || '').trim();
    if (!line) return null;
    if (format === 'adblock') {
        if (line.startsWith('@@') || line.startsWith('!')) return null;
        line = line.replace(/^#.*$/, '').trim();
        if (line.startsWith('||')) {
            line = line.substring(2);
            line = line.split(/[\^$\/\*|]/)[0];
        } else if (line.startsWith('|') || line.startsWith('/') || line.startsWith('@')) {
            return null;
        } else {
            line = line.split(/\s+/)[0];
        }
    } else if (format === 'hosts') {
        line = line.split('#')[0].trim();
        if (!line) return null;
        const tokens = line.split(/\s+/);
        if (tokens.length >= 2 && ['0.0.0.0', '127.0.0.1', '::', '::1'].includes(tokens[0])) {
            line = tokens[1];
        } else if (tokens.length === 1) {
            line = tokens[0];
        } else {
            line = tokens[tokens.length - 1];
        }
    } else {
        line = line.split('#')[0].trim();
        if (!line || line.startsWith('!') || line.startsWith('@@')) return null;
        const token = line.split(/\s+/)[0];
        line = token.startsWith('*.') ? token.substring(2) : token;
        if (line.startsWith('||')) line = line.substring(2).split(/[\^$\/\*|]/)[0];
    }
    const domain = String(line || '').trim().toLowerCase().replace(/\.$/, '');
    if (!isValidDomain(domain)) return null;
    if (domain === 'localhost.localdomain' || domain === 'local' || domain === 'broadcasthost') return null;
    return domain;
}

function parseListText(text, format = 'hosts') {
    const domains = new Set();
    const lines = String(text || '').split(/\r?\n/);
    for (const raw of lines) {
        const d = extractDomainCandidate(raw, format);
        if (d) domains.add(d);
    }
    return Array.from(domains).sort();
}

function getSourcesStatus(rootDir) {
    const meta = readMeta(rootDir);
    return SOURCES.map(src => {
        const cachePath = sourceCachePath(rootDir, src.id);
        const info = meta[src.id] || {};
        const exists = fs.existsSync(cachePath);
        return {
            ...src,
            cached: exists,
            cachedCount: exists ? (Number(info.count) || 0) : 0,
            lastSync: exists ? (info.lastSync || null) : null,
            lastError: info.lastError || null
        };
    });
}

async function syncSources(rootDir, sourceIds = null) {
    const selected = Array.isArray(sourceIds) && sourceIds.length > 0
        ? SOURCES.filter(s => sourceIds.includes(s.id))
        : SOURCES.slice();
    const meta = readMeta(rootDir);
    const results = [];
    fs.mkdirSync(getCacheDir(rootDir), { recursive: true });

    for (const src of selected) {
        try {
            const res = await fetch(src.url, {
                headers: { 'User-Agent': 'NetAdmin-RB-Pro/5.0 ContentFilterSync' },
                signal: AbortSignal.timeout(45000)
            });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const text = await res.text();
            const domains = parseListText(text, src.format);
            if (domains.length === 0) throw new Error('Nenhum domínio válido encontrado na lista.');
            const cachePath = sourceCachePath(rootDir, src.id);
            fs.writeFileSync(cachePath, domains.join('\n') + '\n', 'utf-8');
            meta[src.id] = {
                count: domains.length,
                lastSync: new Date().toISOString(),
                lastError: null,
                url: src.url
            };
            results.push({ id: src.id, name: src.name, ok: true, count: domains.length, lastSync: meta[src.id].lastSync });
        } catch (err) {
            meta[src.id] = { ...(meta[src.id] || {}), lastError: err.message, lastAttempt: new Date().toISOString() };
            results.push({ id: src.id, name: src.name, ok: false, error: err.message });
        }
        writeMeta(rootDir, meta);
    }
    return { results, sources: getSourcesStatus(rootDir) };
}

function getCombinedDomains(rootDir, sourceIds = null, maxDomains = 500) {
    const selected = Array.isArray(sourceIds) && sourceIds.length > 0
        ? SOURCES.filter(s => sourceIds.includes(s.id))
        : SOURCES.slice();
    const limit = Math.max(1, Math.min(MAX_DOMAINS_CAP, parseInt(maxDomains, 10) || 500));
    const merged = new Set();
    const bySource = {};
    const missing = [];
    for (const src of selected) {
        const cachePath = sourceCachePath(rootDir, src.id);
        if (!fs.existsSync(cachePath)) {
            missing.push(src.id);
            continue;
        }
        const lines = fs.readFileSync(cachePath, 'utf-8').split(/\r?\n/);
        let count = 0;
        for (const line of lines) {
            const d = line.trim().toLowerCase();
            if (!d) continue;
            count++;
            if (merged.size < limit) merged.add(d);
        }
        bySource[src.id] = count;
    }
    return {
        domains: Array.from(merged),
        totalAvailable: merged.size,
        limit,
        missingSources: missing,
        bySource
    };
}

function generateFilterScript({ alias = 'RB', domains = [], enabled = true, sourcesUsed = [] }) {
    const header = [
        '# ==============================================================================',
        '# NETADMIN RB PRO - FILTRO DE CONTEUDO (DNS FIREWALL OPEN SOURCE)',
        `# Equipamento: ${alias}`,
        `# Modo: ${enabled ? 'ATIVAR / ATUALIZAR BLOQUEIO' : 'DESATIVAR / REMOVER BLOQUEIO'}`,
        `# Dominios: ${enabled ? domains.length : 0}`,
        `# Fontes: ${sourcesUsed.join(', ') || 'N/A'}`,
        `# Gerado em: ${new Date().toLocaleString('pt-BR')}`,
        '# =============================================================================='
    ];
    const lines = [...header];
    if (!enabled) {
        lines.push('# Remove todas as entradas DNS static criadas pelo NetAdmin RB Pro (comentario RBM_CF).');
        lines.push(`:do { /ip dns static remove [find comment~"${COMMENT_PREFIX}"] } on-error={}`);
        lines.push('');
        return lines.join('\n');
    }
    lines.push('# Recomendado: clientes usando a RB como DNS (via DHCP) e allow-remote-requests=yes.');
    lines.push('/ip dns set allow-remote-requests=yes');
    lines.push(`:do { /ip dns static remove [find comment~"${COMMENT_PREFIX}"] } on-error={}`);
    for (const d of domains) {
        if (!isValidDomain(d)) continue;
        lines.push(`/ip dns static add name="${d}" address=0.0.0.0 comment="${COMMENT_PREFIX}"`);
    }
    lines.push('');
    return lines.join('\n');
}

async function applyContentFilterOnRb(params = {}) {
    const { RouterOSApiClient } = require('./routeros_api_client');
    const { ip, port = 8728, username = 'admin', password = '', fallbackPasswords = [], mac = '', equipment = {}, enabled = true, sourceIds = [], maxDomains = 500, rootDir } = params;
    const alias = equipment.companyAlias || params.alias || 'RB';
    const { client, connectedHost } = await RouterOSApiClient.connectWithFallback({
        host: ip,
        port,
        username,
        passwords: [password, ...fallbackPasswords, ''],
        mac: mac || equipment.mac || '',
        fallbackHosts: ['192.168.88.1', '192.168.1.1']
    });
    try {
        const staticRes = await client.sendCommand(['/ip/dns/static/print']);
        const existing = (staticRes.records || []).filter(r => String(r.comment || '').includes(COMMENT_PREFIX));
        let removedCount = 0;
        for (const rec of existing) {
            if (rec['.id']) {
                try {
                    await client.sendCommand(['/ip/dns/static/remove', `=.id=${rec['.id']}`]);
                    removedCount++;
                } catch (_) { /* tenta continuar */ }
            }
        }

        let domains = [];
        let sourcesUsed = [];
        let missingSources = [];
        if (enabled) {
            const combined = getCombinedDomains(rootDir, sourceIds, maxDomains);
            domains = combined.domains;
            missingSources = combined.missingSources;
            sourcesUsed = (Array.isArray(sourceIds) && sourceIds.length > 0 ? sourceIds : SOURCES.map(s => s.id))
                .filter(id => !missingSources.includes(id));
            if (domains.length === 0) {
                throw new Error('Nenhum domínio disponível no cache. Sincronize as listas open-source no menu Filtro de Conteúdo antes de aplicar.');
            }
            await client.sendCommand(['/ip/dns/set', '=allow-remote-requests=yes']);
            const errors = [];
            let appliedCount = 0;
            for (const domain of domains) {
                try {
                    await client.sendCommand([
                        '/ip/dns/static/add',
                        `=name=${domain}`,
                        '=address=0.0.0.0',
                        `=comment=${COMMENT_PREFIX}`
                    ]);
                    appliedCount++;
                } catch (err) {
                    if (errors.length < 10) errors.push(`${domain}: ${err.message}`);
                }
            }
            const verifyRes = await client.sendCommand(['/ip/dns/static/print']);
            const verifiedCount = (verifyRes.records || []).filter(r => String(r.comment || '').includes(COMMENT_PREFIX)).length;
            return {
                ok: true,
                connectedHost,
                enabled: true,
                removedCount,
                appliedCount,
                verifiedCount,
                domainCount: domains.length,
                sourcesUsed,
                missingSources,
                errors,
                message: `Filtro de conteúdo aplicado em ${alias} (${connectedHost}): ${verifiedCount} domínio(s) bloqueado(s) via DNS static.`
            };
        }
        return {
            ok: true,
            connectedHost,
            enabled: false,
            removedCount,
            appliedCount: 0,
            verifiedCount: 0,
            domainCount: 0,
            message: `Filtro de conteúdo removido de ${alias} (${connectedHost}): ${removedCount} entrada(s) RBM_CF removida(s).`
        };
    } finally {
        try { client.close(); } catch (_) { /* ignore */ }
    }
}

module.exports = {
    SOURCES,
    COMMENT_PREFIX,
    MAX_DOMAINS_CAP,
    parseListText,
    isValidDomain,
    getSourcesStatus,
    syncSources,
    getCombinedDomains,
    generateFilterScript,
    applyContentFilterOnRb
};
