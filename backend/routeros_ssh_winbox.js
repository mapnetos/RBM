/**
 * @fileoverview Módulo Backend 4: Descoberta de RBs na Rede Local (ARP + Portas 8728 API / 8291 WinBox),
 * Diagnóstico de Conectividade em Tempo Real e Abertura Direta do Executável WinBox (Sem .BAT).
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const os = require('node:os');
const { execFile, exec } = require('node:child_process');
const { RouterOSApiClient } = require('./routeros_api_client');
const { RouterOSRestClient } = require('./routeros_rest_client');
const {
    normalizeMac,
    isSameRouterBoardMac,
    discoverMndpNeighbors,
    bootstrapOrExecViaMac
} = require('./routeros_mactelnet_mndp');

// Prefixos MAC (OUI) oficiais da MikroTik (RouterBOARD.com)
const MIKROTIK_OUIS = [
    '00:0C:42', '4C:5E:0C', '48:8F:5A', '48:A9:8A', '64:D1:54', '74:4D:28',
    'B8:69:F4', 'C4:AD:34', 'CC:2D:E0', 'D4:CA:6D', 'DC:2C:6E',
    'E4:8D:8C', '18:FD:74', '2C:C8:1B', '08:55:31', '78:9A:18',
    'F4:1E:57', 'D4:01:C3'
];

class RouterOSNetworkTools {
    constructor(rootDir) {
        this.rootDir = rootDir;
    }

    /**
     * Testa se uma porta TCP específica está aberta e mede a latência em ms.
     */
    static probeTcpPort(host, port, timeoutMs = 900) {
        return new Promise((resolve) => {
            const start = Date.now();
            const socket = new net.Socket();
            let done = false;

            const finish = (open) => {
                if (!done) {
                    done = true;
                    socket.destroy();
                    resolve({
                        port,
                        open,
                        latencyMs: open ? (Date.now() - start) : null
                    });
                }
            };

            socket.setTimeout(timeoutMs);
            socket.once('connect', () => finish(true));
            socket.once('timeout', () => finish(false));
            socket.once('error', () => finish(false));
            socket.connect(port, host);
        });
    }

    /**
     * Executa diagnóstico completo em uma RB real (por IP ou por MAC Address, inclusive RB resetada 0.0.0.0):
     * - Sondagem de portas: 8728 (API), 8729 (API-SSL), 8291 (WinBox), 80 (WebFig/REST), 22 (SSH)
     * - Se o IP for 0.0.0.0 ou inacessível, busca via MNDP (UDP 5678) e realiza Bootstrap Camada 2 via MAC-Telnet (UDP 20561)
     * - Autenticação real na API RouterOS (8728/8729) ou REST v7 (80/443)
     * - Coleta de System Identity, Versão RouterOS, Modelo (Board Name), Arquitetura, Uptime e Serial
     */
    static async diagnoseRealEquipment({ ip, mac = '', username = 'admin', password = '', apiPort = 8728, targetIpCidr = '192.168.88.1/24' }) {
        const portsToCheck = [Number(apiPort) || 8728, 8729, 8291, 80, 22];
        const uniquePorts = [...new Set(portsToCheck)];
        const cleanMac = normalizeMac(mac);

        let effectiveIp = (ip || '').trim();
        let bootstrappedViaMac = false;
        let activeMac = cleanMac;
        let mndpInfo = null;

        const checkIpPorts = async (hostToTest) => {
            if (!hostToTest || hostToTest === '0.0.0.0' || hostToTest.toUpperCase().startsWith('SEM')) {
                return uniquePorts.map(p => ({ port: p, open: false, latencyMs: null }));
            }
            return Promise.all(uniquePorts.map(p => this.probeTcpPort(hostToTest, p, 1100)));
        };

        let portResults = await checkIpPorts(effectiveIp);
        let openPorts = portResults.filter(p => p.open).map(p => p.port);

        // Se nenhuma porta TCP respondeu no IP informado (ex: RB foi resetada e está com IP 0.0.0.0 ou em outra faixa)
        if (openPorts.length === 0) {
            const mndpDevices = await discoverMndpNeighbors(1400);
            if (cleanMac) {
                mndpInfo = mndpDevices.find(d => d.mac === cleanMac)
                    || mndpDevices.find(d => isSameRouterBoardMac(d.mac, cleanMac));
            } else if (mndpDevices.length === 1) {
                mndpInfo = mndpDevices[0];
            }

            if (mndpInfo && mndpInfo.mac) {
                activeMac = mndpInfo.mac;
            }

            // Se o MNDP encontrou um IP válido ativo na RB diferente do IP testado
            if (mndpInfo && !mndpInfo.zeroIp && mndpInfo.ipv4 && mndpInfo.ipv4 !== effectiveIp) {
                effectiveIp = mndpInfo.ipv4;
                portResults = await checkIpPorts(effectiveIp);
                openPorts = portResults.filter(p => p.open).map(p => p.port);
            }

            // Se a RB está resetada sem IP (0.0.0.0) ou sem resposta TCP 8728, faz Bootstrap Camada 2 via MAC-Telnet (UDP 20561)
            if (openPorts.length === 0 && activeMac) {
                try {
                    const desiredCidr = (effectiveIp && effectiveIp !== '0.0.0.0') ? `${effectiveIp}/24` : (targetIpCidr || '192.168.88.1/24');
                    const bootRes = await bootstrapOrExecViaMac({
                        mac: activeMac,
                        username,
                        password,
                        fallbackPasswords: [password, ''],
                        targetIpCidr: desiredCidr
                    });
                    bootstrappedViaMac = true;
                    activeMac = bootRes.activeMac || activeMac;
                    effectiveIp = bootRes.bootstrappedReachableIp || bootRes.bootstrappedPrimaryIp || '192.168.88.1';
                    await new Promise(r => setTimeout(r, 650));
                    portResults = await checkIpPorts(effectiveIp);
                    openPorts = portResults.filter(p => p.open).map(p => p.port);
                } catch (macErr) {
                    // Se ainda assim só respondeu MNDP em Camada 2, retorna diagnóstico parcial informando presença via MAC
                    if (mndpInfo) {
                        return {
                            ip: mndpInfo.ipv4 || '0.0.0.0',
                            mac: mndpInfo.mac,
                            reachable: true,
                            layer2Only: true,
                            openPorts: [5678, 20561],
                            portDetails: portResults,
                            apiAuthSuccess: false,
                            authMethod: 'MNDP_LAYER2_DISCOVERED',
                            authError: `RB detectada em Camada 2 via MAC (${mndpInfo.mac} na porta ${mndpInfo.interfaceName || 'local'}), mas o Bootstrap MAC-Telnet falhou: ${macErr.message}`,
                            deviceInfo: {
                                identity: mndpInfo.identity || 'MikroTik',
                                version: mndpInfo.version || 'Desconhecida',
                                boardName: mndpInfo.boardName || 'RouterBoard',
                                architecture: mndpInfo.platform || 'MikroTik',
                                uptime: `${mndpInfo.uptimeSeconds || 0}s`,
                                cpuLoad: 'N/D',
                                serialNumber: `Porta: ${mndpInfo.interfaceName || 'L2'}`
                            }
                        };
                    }
                }
            }
        }

        const portMap = {};
        portResults.forEach(p => { portMap[p.port] = p; });

        const anyPortOpen = openPorts.length > 0;
        let apiAuthSuccess = false;
        let authMethod = null;
        let authError = null;
        let deviceInfo = null;

        // 1. Tenta autenticar via API Binária Nativa (8728 ou 8729)
        if (portMap[apiPort]?.open || portMap[8728]?.open || portMap[8729]?.open) {
            const targetPort = portMap[apiPort]?.open ? apiPort : (portMap[8728]?.open ? 8728 : 8729);
            try {
                const { client } = await RouterOSApiClient.connectWithFallback({
                    host: effectiveIp,
                    port: targetPort,
                    username,
                    passwords: [password, ''],
                    mac: activeMac
                });
                apiAuthSuccess = true;
                authMethod = bootstrappedViaMac
                    ? `MAC_TELNET_BOOTSTRAP_+_API_${targetPort}`
                    : `ROUTEROS_BINARY_API_${targetPort}`;

                const idRes = await client.sendCommand(['/system/identity/print']);
                const resRes = await client.sendCommand(['/system/resource/print']);
                let rbRes = { records: [] };
                try {
                    rbRes = await client.sendCommand(['/system/routerboard/print']);
                } catch (_) { /* CHR ou x86 pode não ter routerboard */ }

                const identityObj = idRes.records[0] || {};
                const resourceObj = resRes.records[0] || {};
                const routerboardObj = rbRes.records[0] || {};

                deviceInfo = {
                    identity: identityObj.name || 'MikroTik',
                    version: resourceObj.version || 'Desconhecida',
                    boardName: resourceObj['board-name'] || routerboardObj.model || 'RouterBoard',
                    architecture: resourceObj['architecture-name'] || '',
                    uptime: resourceObj.uptime || '',
                    cpuLoad: resourceObj['cpu-load'] !== undefined ? `${resourceObj['cpu-load']}%` : '',
                    cpuLoadPercent: Number(resourceObj['cpu-load']) || 0,
                    cpuCount: resourceObj['cpu-count'] || '',
                    cpuFrequency: resourceObj['cpu-frequency'] ? `${resourceObj['cpu-frequency']} MHz` : '',
                    totalMemory: Number(resourceObj['total-memory']) || 0,
                    freeMemory: Number(resourceObj['free-memory']) || 0,
                    totalHdd: Number(resourceObj['total-hdd-space']) || 0,
                    freeHdd: Number(resourceObj['free-hdd-space']) || 0,
                    serialNumber: routerboardObj['serial-number'] || 'N/D'
                };
                client.close();
            } catch (err) {
                authError = err.message;
            }
        }

        // 2. Se a porta 8728 estiver fechada mas a porta 80/443 estiver aberta, tenta REST API do RouterOS v7
        if (!apiAuthSuccess && portMap[80]?.open) {
            const rest = new RouterOSRestClient({
                host: effectiveIp,
                port: 80,
                username,
                password,
                timeout: 3500
            });
            try {
                const { identity, resource } = await rest.testConnection();
                apiAuthSuccess = true;
                authMethod = 'ROUTEROS_REST_API_HTTP_80';
                deviceInfo = {
                    identity: identity?.name || 'MikroTik',
                    version: resource?.version || 'v7+',
                    boardName: resource?.['board-name'] || 'RouterOS v7',
                    architecture: resource?.['architecture-name'] || '',
                    uptime: resource?.uptime || '',
                    cpuLoad: resource?.['cpu-load'] !== undefined ? `${resource['cpu-load']}%` : '',
                    cpuLoadPercent: Number(resource?.['cpu-load']) || 0,
                    cpuCount: resource?.['cpu-count'] || '',
                    cpuFrequency: resource?.['cpu-frequency'] ? `${resource['cpu-frequency']} MHz` : '',
                    totalMemory: Number(resource?.['total-memory']) || 0,
                    freeMemory: Number(resource?.['free-memory']) || 0,
                    totalHdd: Number(resource?.['total-hdd-space']) || 0,
                    freeHdd: Number(resource?.['free-hdd-space']) || 0,
                    serialNumber: 'Via REST'
                };
            } catch (err) {
                if (!authError) authError = err.message;
            }
        }

        return {
            ip: effectiveIp || ip || '0.0.0.0',
            mac: activeMac || mac || '',
            bootstrappedViaMac,
            reachable: anyPortOpen,
            openPorts,
            portDetails: portResults,
            apiAuthSuccess,
            authMethod,
            authError,
            deviceInfo
        };
    }

    /**
     * Varre a rede em Camada 2 via protocolo MNDP (UDP 5678 - descobre inclusive RBs resetadas com IP 0.0.0.0!),
     * além da tabela ARP do sistema operacional e IPs padrão MikroTik (192.168.88.1, 192.168.1.1, 10.10.10.1).
     */
    static async discoverLocalMikroTikDevices() {
        const candidateIps = new Map();
        const discovered = [];

        // 1. Executa descoberta Camada 2 MNDP (UDP 5678) em paralelo com leitura da tabela ARP
        const [mndpNeighbors, arpOutput] = await Promise.all([
            discoverMndpNeighbors(1500),
            new Promise((resolve) => {
                exec('arp -a', { timeout: 2500 }, (err, stdout) => {
                    resolve(err ? '' : stdout);
                });
            })
        ]);

        // Registra todos os vizinhos MikroTik respondendo via MNDP (inclusive 0.0.0.0 resetados!)
        for (const mndp of mndpNeighbors) {
            if (mndp.zeroIp || !mndp.ipv4 || mndp.ipv4 === '0.0.0.0') {
                discovered.push({
                    ip: '0.0.0.0',
                    mac: mndp.mac,
                    zeroIp: true,
                    identity: mndp.identity || 'MikroTik',
                    boardName: mndp.boardName || 'RouterBoard',
                    version: mndp.version || '',
                    interfaceName: mndp.interfaceName || '',
                    source: `MNDP Camada 2 (RB Resetada Sem IP — Porta ${mndp.interfaceName || 'Local'})`,
                    isMikrotikConfirmed: true,
                    api8728Open: false,
                    winbox8291Open: true, // MAC-WinBox e MAC-Telnet ativos em Camada 2
                    http80Open: false,
                    latencyMs: 1
                });
            } else {
                candidateIps.set(mndp.ipv4, {
                    ip: mndp.ipv4,
                    mac: mndp.mac,
                    identity: mndp.identity,
                    boardName: mndp.boardName,
                    version: mndp.version,
                    interfaceName: mndp.interfaceName,
                    isMikrotikOui: true,
                    source: `MNDP Camada 2 (${mndp.boardName || 'MikroTik'} • ${mndp.interfaceName || 'LAN'})`
                });
            }
        }

        // IPs clássicos de fábrica e gerência MikroTik
        ['192.168.88.1', '192.168.1.1', '10.10.10.1', '192.168.0.1'].forEach(ip => {
            if (!candidateIps.has(ip)) {
                candidateIps.set(ip, { ip, mac: 'Desconhecido', source: 'Padrão MikroTik' });
            }
        });

        // Gateways / sub-redes das interfaces locais da máquina do técnico
        const interfaces = os.networkInterfaces();
        for (const ifaceName of Object.keys(interfaces)) {
            for (const addr of interfaces[ifaceName] || []) {
                if (addr.family === 'IPv4' && !addr.internal && !addr.address.startsWith('169.254.')) {
                    const parts = addr.address.split('.');
                    if (parts.length === 4) {
                        const gwCandidate = `${parts[0]}.${parts[1]}.${parts[2]}.1`;
                        if (!candidateIps.has(gwCandidate)) {
                            candidateIps.set(gwCandidate, { ip: gwCandidate, mac: 'Gateway Local', source: `Interface ${ifaceName}` });
                        }
                    }
                }
            }
        }

        const arpRegex = /(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2}[-:][0-9a-fA-F]{2})/g;
        let match;
        while ((match = arpRegex.exec(arpOutput)) !== null) {
            const ip = match[1];
            const mac = match[2].replace(/-/g, ':').toUpperCase();
            if (ip.endsWith('.255') || ip.startsWith('224.') || ip.startsWith('239.')) continue;

            const oui = mac.substring(0, 8);
            const isMikrotikOui = MIKROTIK_OUIS.includes(oui);
            const existing = candidateIps.get(ip);

            candidateIps.set(ip, {
                ...(existing || {}),
                ip,
                mac: (existing && existing.mac && existing.mac !== 'Desconhecido' && existing.mac !== 'Gateway Local') ? existing.mac : mac,
                isMikrotikOui: Boolean((existing && existing.isMikrotikOui) || isMikrotikOui),
                source: (existing && existing.source && existing.source.startsWith('MNDP'))
                    ? existing.source
                    : (isMikrotikOui ? 'ARP (Fabricante MikroTik)' : 'Tabela ARP Local')
            });
        }

        // Sonda portas 8728 (API), 8291 (WinBox) e 80 (WebFig) em paralelo nos candidatos
        const candidatesList = Array.from(candidateIps.values()).slice(0, 35);

        await Promise.all(candidatesList.map(async (item) => {
            const [p8728, p8291, p80] = await Promise.all([
                this.probeTcpPort(item.ip, 8728, 650),
                this.probeTcpPort(item.ip, 8291, 650),
                this.probeTcpPort(item.ip, 80, 650)
            ]);

            if (p8728.open || p8291.open || item.isMikrotikOui) {
                discovered.push({
                    ip: item.ip,
                    mac: item.mac,
                    zeroIp: false,
                    identity: item.identity || '',
                    boardName: item.boardName || '',
                    version: item.version || '',
                    interfaceName: item.interfaceName || '',
                    source: item.source,
                    isMikrotikConfirmed: Boolean(p8291.open || p8728.open || item.isMikrotikOui),
                    api8728Open: p8728.open,
                    winbox8291Open: p8291.open,
                    http80Open: p80.open,
                    latencyMs: p8728.latencyMs || p8291.latencyMs || p80.latencyMs || 1
                });
            }
        }));

        return discovered;
    }

    /**
     * Localiza e executa o aplicativo WinBox nativo diretamente pelo processo Node.js (sem .bat).
     * Aceita como alvo tanto o Endereço IP quanto o Endereço MAC (para conexão MAC-WinBox camada 2!).
     */
    launchNativeWinbox({ target, username = 'admin', password = '' }) {
        const userHome = os.homedir();
        const candidates = [
            path.join(this.rootDir, 'winbox64.exe'),
            path.join(this.rootDir, 'winbox.exe'),
            path.join(userHome, 'Desktop', 'winbox64.exe'),
            path.join(userHome, 'Desktop', 'winbox.exe'),
            path.join(userHome, 'Downloads', 'winbox64.exe'),
            path.join(userHome, 'Downloads', 'winbox.exe'),
            'C:\\Winbox\\winbox64.exe',
            'C:\\Winbox\\winbox.exe',
            'C:\\Program Files\\WinBox\\winbox64.exe'
        ];

        for (const binPath of candidates) {
            if (fs.existsSync(binPath)) {
                const args = [target, username || 'admin'];
                if (password !== undefined && password !== null) {
                    args.push(String(password));
                }
                execFile(binPath, args, { detached: true, stdio: 'ignore' }).unref();
                return { launched: true, binaryPath: binPath, target };
            }
        }

        return {
            launched: false,
            reason: 'Executável winbox64.exe/winbox.exe não encontrado localmente (coloque winbox64.exe na pasta RBM ou em C:\\Winbox para abertura de janela desktop direta). Console API Web ativo.'
        };
    }
}

module.exports = { RouterOSNetworkTools };

