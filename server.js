/**
 * @fileoverview Servidor Local e Bridge de Automação MikroTik RouterOS (NetAdmin RB Pro v5.1.0 - 100% Produção Real).
 * Opera contra equipamentos MikroTik RouterBoard reais via API Binária (8728/8729) e REST (v7) e também
 * gera pacotes de provisionamento offline (.rsc + instruções) em data/scripts/ sem simulações ou dados fictícios.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const { DbStorage } = require('./backend/db_storage');

const PORT = process.env.PORT || 3000;
const ROOT_DIR = __dirname;

const storage = new DbStorage(ROOT_DIR);

/**
 * Carrega os módulos de rede sempre atualizados do disco.
 */
function loadBackendModules() {
    for (const modName of [
        'routeros_mactelnet_mndp',
        'routeros_api_client',
        'routeros_rest_client',
        'routeros_ssh_winbox',
        'routeros_auditor',
        'routeros_provisioner',
        'routeros_automation_engine',
        'routeros_vpn_helper',
        'vpn_cert_store',
        'content_filter'
    ]) {
        const modPath = require.resolve(`./backend/${modName}`);
        delete require.cache[modPath];
    }
    const { RouterOSApiClient } = require('./backend/routeros_api_client');
    const { RouterOSNetworkTools } = require('./backend/routeros_ssh_winbox');
    const { RouterOSRealAuditor } = require('./backend/routeros_auditor');
    const { RouterOSRealProvisioner } = require('./backend/routeros_provisioner');
    const { RouterOSAutomationEngine } = require('./backend/routeros_automation_engine');
    const macTelnetMndp = require('./backend/routeros_mactelnet_mndp');
    return {
        RouterOSApiClient,
        netTools: new RouterOSNetworkTools(ROOT_DIR),
        RouterOSRealAuditor,
        RouterOSRealProvisioner,
        RouterOSAutomationEngine,
        macTelnetMndp
    };
}

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.md': 'text/markdown; charset=utf-8',
    '.txt': 'text/plain; charset=utf-8',
    '.rsc': 'text/plain; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.ico': 'image/x-icon',
    '.woff2': 'font/woff2',
    '.woff': 'font/woff',
    '.ttf': 'font/ttf',
    '.eot': 'application/vnd.ms-fontobject'
};

function readBody(req) {
    return new Promise((resolve, reject) => {
        let data = '';
        req.on('data', chunk => { data += chunk; });
        req.on('end', () => resolve(data));
        req.on('error', reject);
    });
}

function sendJson(res, statusCode, payload) {
    res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(payload));
}

const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;

    if (pathname === '/api/health' && req.method === 'GET') {
        return sendJson(res, 200, {
            status: 'ok',
            sqliteActive: Boolean(storage.sqliteDb),
            sqlitePath: storage.sqliteDbPath,
            credentialsTxtPath: storage.credentialsTxtPath,
            timestamp: new Date().toISOString()
        });
    }

    if (pathname === '/api/db' && req.method === 'GET') {
        const data = storage.loadState();
        return sendJson(res, 200, data || {});
    }

    if (pathname === '/api/db' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const payload = JSON.parse(raw);
            if (payload && payload.state) {
                storage.saveState(payload.state);
            }
            return sendJson(res, 200, { ok: true });
        } catch (err) {
            return sendJson(res, 400, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/credentials-txt' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const record = JSON.parse(raw);
            const result = storage.saveCredentialsBeforeApply(record);
            return sendJson(res, 200, { ok: true, ...result });
        } catch (err) {
            return sendJson(res, 400, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/content-filter/sources' && req.method === 'GET') {
        try {
            const cf = require('./backend/content_filter');
            return sendJson(res, 200, { ok: true, sources: cf.getSourcesStatus(ROOT_DIR), maxDomainsCap: cf.MAX_DOMAINS_CAP });
        } catch (err) {
            return sendJson(res, 500, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/content-filter/sync' && req.method === 'POST') {
        try {
            const cf = require('./backend/content_filter');
            const raw = await readBody(req);
            const payload = raw ? JSON.parse(raw) : {};
            const result = await cf.syncSources(ROOT_DIR, Array.isArray(payload.sourceIds) ? payload.sourceIds : null);
            const failed = result.results.filter(r => !r.ok);
            return sendJson(res, 200, {
                ok: failed.length < result.results.length,
                results: result.results,
                sources: result.sources,
                error: failed.length === result.results.length ? `Falha ao sincronizar todas as listas: ${failed.map(f => f.error).join('; ')}` : null
            });
        } catch (err) {
            return sendJson(res, 500, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/content-filter/export' && req.method === 'POST') {
        try {
            const cf = require('./backend/content_filter');
            const raw = await readBody(req);
            const payload = JSON.parse(raw);
            const enabled = payload.enabled !== false;
            const combined = enabled ? cf.getCombinedDomains(ROOT_DIR, payload.sourceIds || [], payload.maxDomains || 500) : { domains: [], missingSources: [] };
            const sourceIds = Array.isArray(payload.sourceIds) && payload.sourceIds.length > 0 ? payload.sourceIds : cf.SOURCES.map(s => s.id);
            const sourcesUsed = enabled ? sourceIds.filter(id => !combined.missingSources.includes(id)) : [];
            const scriptContent = cf.generateFilterScript({
                alias: (payload.equipment && payload.equipment.companyAlias) || payload.alias || 'RB',
                domains: combined.domains,
                enabled,
                sourcesUsed
            });
            const saved = storage.saveContentFilterScript((payload.equipment && payload.equipment.companyAlias) || payload.alias || 'rb', scriptContent);
            return sendJson(res, 200, {
                ok: true,
                enabled,
                domainCount: combined.domains.length,
                missingSources: combined.missingSources || [],
                scriptFileName: saved.fileName,
                savedPath: saved.fullPath,
                scriptContent
            });
        } catch (err) {
            return sendJson(res, 400, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/content-filter/apply' && req.method === 'POST') {
        try {
            const cf = require('./backend/content_filter');
            const raw = await readBody(req);
            const payload = JSON.parse(raw);
            const result = await cf.applyContentFilterOnRb({ ...payload, rootDir: ROOT_DIR });
            return sendJson(res, 200, result);
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/vpn/certificates/upload' && req.method === 'POST') {
        try {
            const { saveVpnCertificate } = require('./backend/vpn_cert_store');
            const raw = await readBody(req);
            const payload = JSON.parse(raw);
            const result = saveVpnCertificate(ROOT_DIR, {
                alias: payload.alias,
                folder: payload.folder,
                fileName: payload.fileName,
                contentBase64: payload.contentBase64
            });
            return sendJson(res, 200, { ok: true, ...result });
        } catch (err) {
            return sendJson(res, 400, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/vpn/certificates/file' && req.method === 'GET') {
        try {
            const { readVpnCertificate } = require('./backend/vpn_cert_store');
            const folder = urlObj.searchParams.get('folder') || urlObj.searchParams.get('alias') || '';
            const fileName = urlObj.searchParams.get('fileName') || '';
            const cert = readVpnCertificate(ROOT_DIR, folder, fileName);
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Content-Disposition': `attachment; filename="${cert.fileName}"`,
                'Content-Length': cert.buffer.length,
                'Cache-Control': 'no-store'
            });
            res.end(cert.buffer);
        } catch (err) {
            return sendJson(res, 404, { ok: false, error: err.message });
        }
        return;
    }

    if (pathname === '/api/offline/export' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const payload = JSON.parse(raw);
            const result = storage.saveOfflinePackage(payload);
            return sendJson(res, 200, { ok: true, ...result });
        } catch (err) {
            return sendJson(res, 400, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/discover' && req.method === 'POST') {
        try {
            const { netTools } = loadBackendModules();
            const devices = await netTools.constructor.discoverLocalMikroTikDevices();
            return sendJson(res, 200, { ok: true, devices });
        } catch (err) {
            return sendJson(res, 500, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/diagnose' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const params = JSON.parse(raw);
            const { netTools } = loadBackendModules();
            const report = await netTools.constructor.diagnoseRealEquipment(params);
            return sendJson(res, 200, { ok: true, report });
        } catch (err) {
            return sendJson(res, 500, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/connect' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const { ip, mac, port, username, password, targetIpCidr, launchWinboxIfInstalled } = JSON.parse(raw);
            const { netTools } = loadBackendModules();
            const diag = await netTools.constructor.diagnoseRealEquipment({
                ip,
                mac: mac || '',
                username,
                password,
                apiPort: port || 8728,
                targetIpCidr: targetIpCidr || '192.168.88.1/24'
            });

            if (!diag.apiAuthSuccess) {
                return sendJson(res, 200, {
                    ok: false,
                    reachable: diag.reachable,
                    layer2Only: Boolean(diag.layer2Only),
                    resolvedIp: diag.ip,
                    activeMac: diag.mac,
                    apiAuthSuccess: false,
                    error: diag.authError || `Não foi possível autenticar na API RouterOS em ${ip || mac}:${port || 8728}. Verifique IP/MAC, cabo de rede e senha.`
                });
            }

            let winboxInfo = { launched: false };
            if (launchWinboxIfInstalled) {
                winboxInfo = netTools.launchNativeWinbox({
                    target: (diag.ip && diag.ip !== '0.0.0.0') ? diag.ip : (mac || diag.mac),
                    username,
                    password
                });
            }

            return sendJson(res, 200, {
                ok: true,
                reachable: true,
                apiAuthSuccess: true,
                resolvedIp: diag.ip,
                activeMac: diag.mac,
                bootstrappedViaMac: Boolean(diag.bootstrappedViaMac),
                deviceInfo: diag.deviceInfo,
                openPorts: diag.openPorts,
                winboxLaunched: winboxInfo.launched,
                winboxBinary: winboxInfo.binaryPath || null,
                mode: diag.authMethod
            });
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/mac-bootstrap' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const { mac, username, password, targetIpCidr, cliCommandsToRun } = JSON.parse(raw);
            const { macTelnetMndp } = loadBackendModules();
            const bootResult = await macTelnetMndp.bootstrapOrExecViaMac({
                mac,
                username: username || 'admin',
                password: password || '',
                fallbackPasswords: [password || '', ''],
                targetIpCidr: targetIpCidr || '192.168.88.1/24',
                cliCommandsToRun: Array.isArray(cliCommandsToRun) ? cliCommandsToRun : []
            });
            return sendJson(res, 200, { ok: true, ...bootResult });
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/winbox' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const { target, username, password } = JSON.parse(raw);
            const { netTools } = loadBackendModules();
            const result = netTools.launchNativeWinbox({ target, username, password });
            return sendJson(res, 200, { ok: true, ...result });
        } catch (err) {
            return sendJson(res, 400, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/exec' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const { ip, mac, port, username, password, command } = JSON.parse(raw);
            const { RouterOSApiClient } = loadBackendModules();
            const { client, connectedHost, bootstrappedViaMac } = await RouterOSApiClient.connectWithFallback({
                host: ip,
                port: port || 8728,
                username: username || 'admin',
                passwords: [password || '', ''],
                mac: mac || ''
            });
            const liveOutput = await client.executeInteractiveConsoleCommand(command);
            client.close();
            return sendJson(res, 200, { ok: true, liveOutput, connectedHost, bootstrappedViaMac });
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/audit' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const params = JSON.parse(raw);
            const { RouterOSRealAuditor } = loadBackendModules();
            const liveState = await RouterOSRealAuditor.readLiveConfiguration(params);
            return sendJson(res, 200, { ok: true, liveState });
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/provision-stage' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const params = JSON.parse(raw);
            const { RouterOSRealProvisioner, RouterOSRealAuditor } = loadBackendModules();

            // Sub-ações dinâmicas suportadas em /api/routeros/provision-stage (funciona mesmo sem reiniciar o processo node server.js antigo!)
            if (params.subAction === 'DELTA_PREVIEW') {
                let liveState = {};
                let liveReachable = false;
                try {
                    liveState = await RouterOSRealAuditor.readLiveConfiguration({
                        ip: params.ip,
                        mac: params.mac,
                        port: params.port || 8728,
                        username: params.username || 'admin',
                        password: params.password || '',
                        fallbackHosts: params.fallbackHosts || ['192.168.88.1', '192.168.1.1']
                    });
                    liveReachable = true;
                } catch (_) {
                    liveState = {};
                }
                const deltaItems = RouterOSRealProvisioner.computeIncrementalDelta(
                    params.equipment || {},
                    liveState,
                    params.allRoutines || []
                );
                return sendJson(res, 200, {
                    ok: true,
                    liveReachable,
                    liveIdentity: liveState.identity || null,
                    liveState,
                    deltaItems
                });
            }

            if (params.subAction === 'SELECTIVE_APPLY') {
                const result = await RouterOSRealProvisioner.executeSelectiveChangesOnRealRb(params);
                return sendJson(res, 200, result);
            }

            if (params.subAction === 'VERIFY_STAGE') {
                const result = await RouterOSRealProvisioner.verifyStageAppliedOnRealRb(params);
                return sendJson(res, 200, result);
            }

            if (params.alias && params.fullRscScript) {
                storage.saveGeneratedRscFile(params.alias, params.fullRscScript);
            }
            const result = await RouterOSRealProvisioner.executeStageOnRealRb(params);
            return sendJson(res, 200, result);
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/provision-delta-preview' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const params = JSON.parse(raw);
            const { RouterOSRealAuditor, RouterOSRealProvisioner } = loadBackendModules();
            let liveState = {};
            let liveReachable = false;
            try {
                liveState = await RouterOSRealAuditor.readLiveConfiguration({
                    ip: params.ip,
                    mac: params.mac,
                    port: params.port || 8728,
                    username: params.username || 'admin',
                    password: params.password || '',
                    fallbackHosts: params.fallbackHosts || ['192.168.88.1', '192.168.1.1']
                });
                liveReachable = true;
            } catch (_) {
                liveState = {};
            }
            const deltaItems = RouterOSRealProvisioner.computeIncrementalDelta(
                params.equipment || {},
                liveState,
                params.allRoutines || []
            );
            return sendJson(res, 200, {
                ok: true,
                liveReachable,
                liveIdentity: liveState.identity || null,
                deltaItems
            });
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/provision-selective' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const params = JSON.parse(raw);
            const { RouterOSRealProvisioner } = loadBackendModules();
            const result = await RouterOSRealProvisioner.executeSelectiveChangesOnRealRb(params);
            return sendJson(res, 200, result);
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/verify-stage' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const params = JSON.parse(raw);
            const { RouterOSRealProvisioner } = loadBackendModules();
            const result = await RouterOSRealProvisioner.verifyStageAppliedOnRealRb(params);
            return sendJson(res, 200, result);
        } catch (err) {
            return sendJson(res, 200, { ok: false, error: err.message });
        }
    }

    if (pathname === '/api/routeros/automation/run-routine' && req.method === 'POST') {
        try {
            const raw = await readBody(req);
            const params = JSON.parse(raw);
            const { RouterOSAutomationEngine } = loadBackendModules();
            const result = await RouterOSAutomationEngine.executeRoutineOnRealRb(params);
            return sendJson(res, 200, result);
        } catch (err) {
            return sendJson(res, 200, {
                ok: false,
                error: err.message,
                partialStepResults: err.partialStepResults || []
            });
        }
    }

    // Servir arquivos estáticos da aplicação (com proteção de path traversal e cache para assets locais)
    let decodedPath = pathname === '/' ? '/index.html' : pathname;
    try {
        decodedPath = decodeURIComponent(decodedPath);
    } catch (_) { /* mantém caminho original */ }
    const filePath = path.resolve(ROOT_DIR, '.' + path.sep + decodedPath.replace(/^[\/\\]+/, ''));
    const rootWithSep = path.resolve(ROOT_DIR) + path.sep;

    if (!filePath.startsWith(rootWithSep) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('404 - Recurso não encontrado');
        return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const headers = { 'Content-Type': contentType };
    if (decodedPath.startsWith('/assets/vendor/')) {
        headers['Cache-Control'] = 'public, max-age=86400';
    } else {
        headers['Cache-Control'] = 'no-cache';
    }
    res.writeHead(200, headers);
    fs.createReadStream(filePath).pipe(res);
});

server.listen(PORT, () => {
    console.log(`================================================================================`);
    console.log(` NetAdmin RB Pro v5.1.0 - Hardware Real + Offline + VPN Lansoft (OpenVPN/WireGuard)`);
    console.log(` Interface Web      : http://localhost:${PORT}`);
    console.log(` Banco SQLite ACID  : ${storage.sqliteDb ? storage.sqliteDbPath : 'JSON Transacional'}`);
    console.log(` Cofre de Senhas TXT: ${storage.credentialsTxtPath}`);
    console.log(` Scripts .RSC Salvos: ${storage.scriptsDir}`);
    console.log(`================================================================================`);
});
