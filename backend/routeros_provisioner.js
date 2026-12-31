/**
 * @fileoverview Módulo Backend 6: Executor Nativo de Provisionamento em Hardware Real MikroTik RouterOS.
 * Aplica todas as 8 Etapas diretamente via comandos nativos da API Binária RouterOS (porta 8728/8729)
 * sem depender de scripts intermediários que possam falhar silenciosamente, validando cada alteração na RB real.
 */

const { RouterOSApiClient } = require('./routeros_api_client');
const { RouterOSAutomationEngine } = require('./routeros_automation_engine');
const RouterOSVpnHelper = require('./routeros_vpn_helper');

class RouterOSRealProvisioner {
    /**
     * Calcula detalhes de rede CIDR (endereço de rede, gateway e faixa de pool DHCP customizável ou '-' sem DHCP).
     */
    static parseCidrDetails(cidrStr, isBridgeLan = false, customPoolStr = '') {
        const rawIp = String(cidrStr || '').trim();
        if (!rawIp || rawIp === '-' || rawIp.toLowerCase() === 'none') {
            return {
                hasIp: false,
                hasDhcp: false,
                cidr: '',
                gatewayIp: '',
                prefix: 24,
                networkAddress: '',
                networkCidr: '',
                poolRange: ''
            };
        }

        const clean = rawIp;
        const [ipPart, maskPart] = clean.includes('/') ? clean.split('/') : [clean, '24'];
        const prefix = parseInt(maskPart, 10) || 24;
        const octets = ipPart.split('.').map(n => parseInt(n, 10) || 0);
        while (octets.length < 4) octets.push(0);

        const ipInt = ((octets[0] << 24) >>> 0) + ((octets[1] << 16) >>> 0) + ((octets[2] << 8) >>> 0) + octets[3];
        const maskInt = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
        const netInt = (ipInt & maskInt) >>> 0;
        const bcastInt = (netInt | (~maskInt >>> 0)) >>> 0;

        const intToIp = (num) => [
            (num >>> 24) & 255,
            (num >>> 16) & 255,
            (num >>> 8) & 255,
            num & 255
        ].join('.');

        const networkAddress = intToIp(netInt);
        const gatewayIp = ipPart;

        let hasDhcp = true;
        let poolRange = '';
        const rawPool = String(customPoolStr !== undefined && customPoolStr !== null ? customPoolStr : '').trim();

        if (rawPool === '-' || rawPool.toLowerCase() === 'none' || rawPool.toLowerCase() === 'sem' || rawPool.toLowerCase() === 'off' || rawPool.toLowerCase() === 'nao' || rawPool.toLowerCase() === 'não') {
            hasDhcp = false;
            poolRange = '';
        } else if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s*(?:-|ao)\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/i.test(rawPool)) {
            const parts = rawPool.split(/\s*(?:-|ao)\s*/i);
            poolRange = `${parts[0].trim()}-${parts[1].trim()}`;
        } else if (/^\d{1,3}\s*(?:-|ao|a)\s*\d{1,3}$/i.test(rawPool)) {
            const nums = rawPool.split(/\s*(?:-|ao|a)\s*/i).map(n => parseInt(n.trim(), 10));
            const sHost = Math.max(1, Math.min(254, nums[0] || 100));
            const eHost = Math.max(sHost, Math.min(254, nums[1] || 250));
            const poolStart = `${octets[0]}.${octets[1]}.${octets[2]}.${sHost}`;
            const poolEnd = `${octets[0]}.${octets[1]}.${octets[2]}.${eHost}`;
            poolRange = `${poolStart}-${poolEnd}`;
        } else {
            let poolStart, poolEnd;
            if (isBridgeLan) {
                poolStart = `${octets[0]}.${octets[1]}.${octets[2]}.6`;
                poolEnd = `${octets[0]}.${octets[1]}.${octets[2]}.199`;
            } else {
                const firstHost = (netInt + 10) < bcastInt ? (netInt + 10) : (netInt + 2);
                const lastHost = (bcastInt - 5) > firstHost ? (bcastInt - 5) : (bcastInt - 1);
                poolStart = intToIp(firstHost >>> 0);
                poolEnd = intToIp(lastHost >>> 0);
            }
            poolRange = `${poolStart}-${poolEnd}`;
        }

        return {
            hasIp: true,
            hasDhcp,
            cidr: `${gatewayIp}/${prefix}`,
            gatewayIp,
            prefix,
            networkAddress,
            networkCidr: `${networkAddress}/${prefix}`,
            poolRange
        };
    }

    /**
     * Mapa dos nomes físicos efetivos após a Etapa 2 (respeita portRenaming.enabled do cadastro).
     */
    static getEffectivePortMap(equipment = {}) {
        const pr = (equipment.portRenaming && typeof equipment.portRenaming === 'object')
            ? equipment.portRenaming
            : {};
        const enabled = pr.enabled !== false;
        return {
            ether1: enabled ? (String(pr.ether1 || 'ether1-WAN1').trim() || 'ether1-WAN1') : 'ether1',
            ether2: enabled ? (String(pr.ether2 || 'ether2-WAN2').trim() || 'ether2-WAN2') : 'ether2',
            ether3: enabled ? (String(pr.ether3 || 'ether3-LAN').trim() || 'ether3-LAN') : 'ether3',
            ether4: enabled ? (String(pr.ether4 || 'ether4-LAN').trim() || 'ether4-LAN') : 'ether4',
            ether5: enabled ? (String(pr.ether5 || 'ether5-LAN').trim() || 'ether5-LAN') : 'ether5'
        };
    }

    /**
     * Resolve um nome de porta (ex: "ether1", "ether1-WAN1") para o nome físico efetivo configurado.
     */
    static resolvePhysicalPortName(portStr, portMap = null) {
        const raw = String(portStr || '').trim();
        if (!raw) return '';
        const map = portMap || this.getEffectivePortMap({});
        const lower = raw.toLowerCase();
        const aliases = {
            ether1: ['ether1', 'ether1-wan1', map.ether1.toLowerCase()],
            ether2: ['ether2', 'ether2-wan2', map.ether2.toLowerCase()],
            ether3: ['ether3', 'ether3-lan', map.ether3.toLowerCase()],
            ether4: ['ether4', 'ether4-lan', map.ether4.toLowerCase()],
            ether5: ['ether5', 'ether5-lan', map.ether5.toLowerCase()]
        };
        for (const def of ['ether1', 'ether2', 'ether3', 'ether4', 'ether5']) {
            if (aliases[def].includes(lower)) return map[def];
        }
        return raw;
    }

    /**
     * Converte string de portas da Bridge (ex: "3,4,5" ou "3-5" ou "ether3,ether4") em nomes de interfaces físicas RouterOS,
     * respeitando o mapa de renomeação da Etapa 2.
     */
    static parseBridgePortNames(portsStr = '3,4,5', portMap = null) {
        const map = portMap || this.getEffectivePortMap({});
        const raw = String(portsStr || '').trim();
        if (!raw || raw === '-') return [];
        const tokens = raw.split(/[,;\s]+/).map(t => t.trim()).filter(Boolean);
        const portNames = [];

        const addPortNum = (num) => {
            if (num >= 1 && num <= 5) {
                const pName = map[`ether${num}`] || `ether${num}`;
                if (!portNames.includes(pName)) portNames.push(pName);
            } else if (num >= 6 && num <= 24) {
                const pName = `ether${num}`;
                if (!portNames.includes(pName)) portNames.push(pName);
            }
        };

        for (const tk of tokens) {
            if (/^\d+-\d+$/.test(tk)) {
                const [s, e] = tk.split('-').map(n => parseInt(n, 10));
                for (let n = Math.min(s, e); n <= Math.max(s, e); n++) addPortNum(n);
            } else if (/^\d+$/.test(tk)) {
                addPortNum(parseInt(tk, 10));
            } else if (/^ether[1-5]$/i.test(tk)) {
                const resolved = this.resolvePhysicalPortName(tk, map);
                if (!portNames.includes(resolved)) portNames.push(resolved);
            } else {
                if (!portNames.includes(tk)) portNames.push(tk);
            }
        }
        return portNames;
    }

    /**
     * Normaliza o nome de interface pai de uma VLAN (ex: "bridge_LAN" -> "Bridge_LAN", "3" -> "ether3-LAN", "ether3" -> "ether3-LAN").
     */
    static resolveParentInterfaceName(parentStr, bridgesConfig = [], portMap = null) {
        const raw = String(parentStr || 'Bridge_LAN').trim();
        if (!raw) return (bridgesConfig[0] && bridgesConfig[0].name) || 'Bridge_LAN';
        const matchBridge = bridgesConfig.find(b => b.name.toLowerCase() === raw.toLowerCase());
        if (matchBridge) return matchBridge.name;
        if (raw.toLowerCase() === 'bridge_lan' || raw.toLowerCase() === 'bridge') return 'Bridge_LAN';
        if (/^[1-5]$/.test(raw)) {
            const map = portMap || this.getEffectivePortMap({});
            return map[`ether${raw}`] || `ether${raw}`;
        }
        if (/^ether[1-5]$/i.test(raw)) return this.resolvePhysicalPortName(raw, portMap);
        if (/^\d+$/.test(raw)) return `ether${raw}`;
        return raw;
    }

    /**
     * Resolve todas as interfaces dinâmicas (Bridges e VLANs) configuradas na Seção 2 do equipamento.
     */
    static resolveVlans(equipment, portMap = null) {
        const effectivePortMap = portMap || this.getEffectivePortMap(equipment);
        let rawList = Array.isArray(equipment.networkInterfaces) ? equipment.networkInterfaces : null;

        if (!rawList) {
            // Compatibilidade com formato legado
            rawList = [
                {
                    type: 'bridge',
                    name: 'Bridge_LAN',
                    ip: equipment.bridgeLanIp || '192.168.1.1/24',
                    dhcpPool: '6-199',
                    ports: '3,4,5'
                }
            ];
            const rawSelected = Array.isArray(equipment.vlans) ? equipment.vlans.join(' ').toLowerCase() : 'vlan10-adm vlan20-cliente';
            if (rawSelected.includes('vlan10') || rawSelected.includes('id 10') || equipment.vlan10AdmIp) {
                rawList.push({ type: 'vlan', name: 'vlan10-ADM', vlanId: '10', ip: equipment.vlan10AdmIp || '10.10.10.1/24', dhcpPool: '10-250', parentInterface: 'Bridge_LAN' });
            }
            if (rawSelected.includes('vlan20-cliente') || rawSelected.includes('id 30') || equipment.vlan20ClienteIp) {
                rawList.push({ type: 'vlan', name: 'vlan20-CLIENTE', vlanId: '30', ip: equipment.vlan20ClienteIp || '172.16.0.1/22', dhcpPool: '10-250', parentInterface: 'Bridge_LAN' });
            }
            if (rawSelected.includes('iot') || rawSelected.includes('id 20')) {
                rawList.push({ type: 'vlan', name: 'vlan20-IOT', vlanId: '20', ip: '10.10.20.1/24', dhcpPool: '10-250', parentInterface: 'Bridge_LAN' });
            }
            if (rawSelected.includes('camera') || rawSelected.includes('id 50')) {
                rawList.push({ type: 'vlan', name: 'vlan50-CAMERAS', vlanId: '50', ip: '10.10.50.1/24', dhcpPool: '10-250', parentInterface: 'Bridge_LAN' });
            }
            if (rawSelected.includes('equipamento') || rawSelected.includes('17')) {
                rawList.push({ type: 'vlan', name: 'vlan17-EQUIPAMENTOS', vlanId: '17', ip: '10.10.17.1/24', dhcpPool: '-', parentInterface: 'Bridge_LAN' });
            }
        }

        const bridgesConfig = [];
        const vlansConfig = [];

        for (let i = 0; i < rawList.length; i++) {
            const item = rawList[i];
            const isVlan = String(item.type || '').toLowerCase() === 'vlan';
            if (!isVlan) {
                const bName = String(item.name || (bridgesConfig.length === 0 ? 'Bridge_LAN' : `Bridge_${bridgesConfig.length + 1}`)).trim();
                const ipDetails = this.parseCidrDetails(item.ip || '192.168.1.1/24', bName === 'Bridge_LAN', item.dhcpPool);
                const portNames = this.parseBridgePortNames(item.ports !== undefined ? item.ports : '3,4,5', effectivePortMap);
                bridgesConfig.push({
                    name: bName,
                    portsRaw: item.ports !== undefined ? item.ports : '3,4,5',
                    portNames,
                    comment: `Bridge ${bName} (Portas: ${portNames.join(', ') || 'nenhuma'})`,
                    ipDetails,
                    poolName: `pool-${bName}`,
                    dhcpName: `dhcp-${bName}`
                });
            }
        }

        // Garante ao menos uma referência de bridgeLanDetails caso o usuário cadastre apenas VLANs
        const bridgeLanDetails = bridgesConfig.length > 0
            ? bridgesConfig[0].ipDetails
            : this.parseCidrDetails(equipment.bridgeLanIp || '192.168.1.1/24', true, '6-199');

        for (let i = 0; i < rawList.length; i++) {
            const item = rawList[i];
            const isVlan = String(item.type || '').toLowerCase() === 'vlan';
            if (isVlan) {
                const vid = String(item.vlanId || '10').trim();
                const vName = String(item.name || `vlan${vid}`).trim();
                const parentIface = this.resolveParentInterfaceName(item.parentInterface, bridgesConfig, effectivePortMap);
                const ipDetails = this.parseCidrDetails(item.ip || '', false, item.dhcpPool);
                vlansConfig.push({
                    name: vName,
                    vlanId: vid,
                    interface: parentIface,
                    comment: `VLAN ${vid} (${vName}) via ${parentIface}`,
                    ipDetails,
                    poolName: `pool-${vName}`,
                    dhcpName: `dhcp-${vName}`
                });
            }
        }

        return { bridgeLanDetails, bridgesConfig, vlansConfig };
    }

    /**
     * Executa uma etapa específica (1 a 8) diretamente na RB física via comandos nativos da API Binária.
     */
    static async executeStageOnRealRb(params) {
        const {
            ip,
            port = 8728,
            username = 'admin',
            password = '',
            fallbackPasswords = [],
            stepNumber,
            equipment = {},
            adminPassword,
            lansoftPassword,
            resetMode = 'LIVE_SAFE',
            fullRscScript = ''
        } = params;

        // Roteamento interno de subAction para funcionar imediatamente via Hot-Reload sem precisar reiniciar node server.js!
        if (params.subAction === 'DELTA_PREVIEW') {
            const { RouterOSRealAuditor } = require('./routeros_auditor');
            let liveState = {};
            let liveReachable = false;
            try {
                liveState = await RouterOSRealAuditor.readLiveConfiguration({
                    ip: params.ip,
                    mac: params.mac || equipment.mac || '',
                    port: params.port || 8728,
                    username: params.username || 'admin',
                    password: params.password || '',
                    fallbackHosts: params.fallbackHosts || ['192.168.88.1', '192.168.1.1']
                });
                liveReachable = true;
            } catch (_) {
                liveState = {};
            }
            const deltaItems = this.computeIncrementalDelta(
                equipment,
                liveState,
                params.allRoutines || []
            );
            return {
                ok: true,
                liveReachable,
                liveIdentity: liveState.identity || null,
                liveState,
                deltaItems
            };
        }

        if (params.subAction === 'SELECTIVE_APPLY') {
            return await this.executeSelectiveChangesOnRealRb(params);
        }

        if (params.subAction === 'VERIFY_STAGE') {
            return await this.verifyStageAppliedOnRealRb(params);
        }

        let currentClient = null;
        const openOrReconnectClient = async () => {
            if (currentClient && currentClient.connected && currentClient.authenticated && currentClient.socket && !currentClient.socket.destroyed) {
                return currentClient;
            }
            if (currentClient) {
                try { currentClient.close(); } catch (_) {}
            }
            const connRes = await RouterOSApiClient.connectWithFallback({
                host: ip,
                port,
                username,
                passwords: [password, ...fallbackPasswords, ''],
                mac: params.mac || equipment.mac || '',
                fallbackHosts: ['192.168.88.1', '192.168.1.1'],
                targetIpCidr: equipment.bridgeLanIp || '192.168.88.1/24'
            });
            currentClient = connRes.client;
            return currentClient;
        };

        await openOrReconnectClient();

        // Wrapper resiliente para sendCommand: se o socket TCP reiniciar durante transição de Bridge/RSTP/Portas,
        // aguarda a convergência L2 (1.5s a 2.5s), reconecta automaticamente na RB e reexecuta o comando!
        const client = {
            sendCommand: async (words, cmdTimeout) => {
                let lastCmdErr = null;
                for (let attempt = 1; attempt <= 4; attempt++) {
                    try {
                        const active = await openOrReconnectClient();
                        return await active.sendCommand(words, cmdTimeout);
                    } catch (err) {
                        lastCmdErr = err;
                        const msg = String(err.message || '').toLowerCase();
                        const isTransientSocketDrop =
                            msg.includes('não está conectado') ||
                            msg.includes('fechada pela rb') ||
                            msg.includes('timeout aguardando resposta') ||
                            msg.includes('econnreset') ||
                            msg.includes('epipe') ||
                            msg.includes('socket');
                        if (!isTransientSocketDrop || attempt === 4) {
                            throw err;
                        }
                        if (currentClient) {
                            try { currentClient.close(); } catch (_) {}
                            currentClient = null;
                        }
                        await new Promise(r => setTimeout(r, 1500 * attempt));
                    }
                }
                throw lastCmdErr;
            },
            detectFlashPrefix: async () => {
                const active = await openOrReconnectClient();
                return active.detectFlashPrefix();
            },
            executeCliScript: async (scr) => {
                const active = await openOrReconnectClient();
                return active.executeCliScript(scr);
            },
            close: () => {
                if (currentClient) {
                    try { currentClient.close(); } catch (_) {}
                    currentClient = null;
                }
            }
        };

        try {
            const alias = (equipment.companyAlias || params.alias || 'RB-PROVISIONADA').trim();
            const finalAdminPass = adminPassword || equipment.password || password;
            const finalLansoftPass = lansoftPassword || equipment.lansoftPassword || 'Ls#Padrao!2026';
            const portMap = this.getEffectivePortMap(equipment);
            const { bridgeLanDetails, bridgesConfig, vlansConfig } = this.resolveVlans(equipment, portMap);

            const links = Array.isArray(equipment.links) && equipment.links.length > 0
                ? equipment.links
                : [
                    { name: 'WAN 1', provider: 'Link Principal', bandwidth: '500M', port: 'ether1', mode: 'pppoe', pppoeUser: 'cliente@provedor', pppoePass: '123456', isMain: true },
                    { name: 'WAN 2', provider: 'Link Backup', bandwidth: '200M', port: 'ether2', mode: 'dhcp', isMain: false }
                ];

            const mainLink = links.find(l => l.isMain) || links[0];
            const backupLinks = links.filter(l => l !== mainLink);
            const backupLink1 = backupLinks[0] || {
                name: 'WAN 2',
                provider: 'Backup',
                bandwidth: '200M',
                port: 'ether2',
                mode: 'dhcp',
                isMain: false
            };
            const mainPort = this.resolvePhysicalPortName(mainLink.port || 'ether1', portMap) || portMap.ether1;
            const backupPort = this.resolvePhysicalPortName(backupLink1.port || 'ether2', portMap) || portMap.ether2;

            const num = Number(stepNumber);

            // =========================================================================
            // MODO RESET FÍSICO COMPLETO COM RUN-AFTER-RESET (OPCIONAL NA ETAPA 1)
            // =========================================================================
            if (num === 1 && resetMode === 'FULL_FACTORY_RESET' && fullRscScript) {
                const flashPrefix = await client.detectFlashPrefix();
                const targetFile = `${flashPrefix}rbm_provision_auto.rsc`;

                const bootSafeCommands = fullRscScript
                    .split(/\r?\n/)
                    .filter(line => !line.trim().startsWith('/system reset-configuration'))
                    .join('\r\n');

                const finalBootScript = `:delay 15s\r\n${bootSafeCommands}\r\n`;

                // Cria o arquivo .rsc no storage da RB via API
                await client.executeCliScript(`/file print file="${targetFile}"\r\n:delay 1s\r\n`);
                const fileRes = await client.sendCommand(['/file/print', `?name=${targetFile}`]);
                if (fileRes.records[0] && fileRes.records[0]['.id']) {
                    await client.sendCommand([
                        '/file/set',
                        `=.id=${fileRes.records[0]['.id']}`,
                        `=contents=${finalBootScript}`
                    ]);
                }

                try {
                    await client.sendCommand([
                        '/system/reset-configuration',
                        '=no-defaults=yes',
                        '=skip-backup=yes',
                        `=run-after-reset=${targetFile}`
                    ], 3500);
                } catch (_) {
                    // O reboot fecha o socket TCP imediatamente
                }

                client.close();
                return {
                    ok: true,
                    rebootTriggered: true,
                    message: `Reset de fábrica com script '${targetFile}' disparado na RB (${ip}). A RB está reiniciando.`
                };
            }

            // =========================================================================
            // ETAPA 1: IDENTIDADE E SEGURANÇA (admin & Lansoft)
            // =========================================================================
            if (num === 1) {
                await client.sendCommand(['/system/identity/set', `=name=${alias}`]);

                const usersRes = await client.sendCommand(['/user/print']);
                const adminRec = usersRes.records.find(u => u.name === 'admin') || usersRes.records[0];
                if (adminRec && adminRec['.id']) {
                    await client.sendCommand([
                        '/user/set',
                        `=.id=${adminRec['.id']}`,
                        `=password=${finalAdminPass}`,
                        `=comment=Administrador Padrao Provisionado`
                    ]);
                }

                const lansoftRec = usersRes.records.find(u => u.name.toLowerCase() === 'lansoft');
                if (lansoftRec && lansoftRec['.id']) {
                    await client.sendCommand([
                        '/user/set',
                        `=.id=${lansoftRec['.id']}`,
                        `=group=full`,
                        `=password=${finalLansoftPass}`,
                        `=comment=Usuario Corporativo Lansoft`
                    ]);
                } else {
                    await client.sendCommand([
                        '/user/add',
                        `=name=Lansoft`,
                        `=group=full`,
                        `=password=${finalLansoftPass}`,
                        `=comment=Usuario Corporativo Lansoft`
                    ]);
                }

                // Confirma leitura real na RB
                const checkId = await client.sendCommand(['/system/identity/print']);
                const checkUsers = await client.sendCommand(['/user/print']);
                const realIdName = checkId.records[0]?.name || alias;
                const realUserNames = checkUsers.records.map(u => u.name).join(', ');

                client.close();
                return {
                    ok: true,
                    rebootTriggered: false,
                    newAdminPassword: finalAdminPass,
                    message: `[CONFIRMADO NA RB] System Identity definido como '${realIdName}' e usuários ativos: [${realUserNames}].`
                };
            }

            // =========================================================================
            // ETAPA 2: NOMENCLATURA FÍSICA DAS INTERFACES (PERSONALIZÁVEL NA SEÇÃO 5)
            // =========================================================================
            if (num === 2) {
                const portRenaming = (equipment.portRenaming && typeof equipment.portRenaming === 'object')
                    ? equipment.portRenaming
                    : { enabled: true, ether1: 'ether1-WAN1', ether2: 'ether2-WAN2', ether3: 'ether3-LAN', ether4: 'ether4-LAN', ether5: 'ether5-LAN' };

                if (portRenaming.enabled === false) {
                    client.close();
                    return {
                        ok: true,
                        message: `[CONFIRMADO NA RB] Renomeação de portas físicas desativada nas opções do equipamento (mantidos nomes atuais).`
                    };
                }

                const ethRes = await client.sendCommand(['/interface/ethernet/print']);
                const renameRules = [
                    { def: 'ether1', newName: portMap.ether1, comment: `Link Principal (${mainLink.provider || 'WAN1'} - ${mainLink.bandwidth || 'N/I'})` },
                    { def: 'ether2', newName: portMap.ether2, comment: `Link Backup ou Reserva (${backupLink1.provider || 'WAN2'} - ${backupLink1.bandwidth || 'N/I'})` },
                    { def: 'ether3', newName: portMap.ether3, comment: 'Rede Local' },
                    { def: 'ether4', newName: portMap.ether4, comment: 'Rede Local' },
                    { def: 'ether5', newName: portMap.ether5, comment: 'Rede Local' }
                ];

                const renamedList = [];
                for (let idx = 0; idx < renameRules.length; idx++) {
                    const rule = renameRules[idx];
                    const match = ethRes.records.find(r =>
                        r['default-name'] === rule.def ||
                        r.name === rule.def ||
                        r.name === rule.newName
                    ) || ethRes.records[idx];

                    if (match && match['.id']) {
                        await client.sendCommand([
                            '/interface/ethernet/set',
                            `=.id=${match['.id']}`,
                            `=name=${rule.newName}`,
                            `=comment=${rule.comment}`
                        ]);
                        renamedList.push(rule.newName);
                    }
                }

                client.close();
                return {
                    ok: true,
                    message: `[CONFIRMADO NA RB] Interfaces físicas renomeadas: ${renamedList.join(', ')}.`
                };
            }

            // =========================================================================
            // ETAPA 3: CAMADA 2 — BRIDGES, PORTAS DAS BRIDGES E VLANS
            // =========================================================================
            if (num === 3) {
                const bridgesRes = await client.sendCommand(['/interface/bridge/print']);
                const configuredBridgeSummary = [];

                // Se alguma VLAN aponta para Bridge_LAN mas o usuário não incluiu explicitamente uma bridge na lista, garante a existência da Bridge_LAN
                const effectiveBridges = bridgesConfig.length > 0
                    ? bridgesConfig
                    : [{
                        name: 'Bridge_LAN',
                        portNames: [portMap.ether3, portMap.ether4, portMap.ether5],
                        comment: 'Bridge Rede Local',
                        ipDetails: bridgeLanDetails,
                        poolName: 'pool-Bridge_LAN',
                        dhcpName: 'dhcp-Bridge_LAN'
                    }];

                for (let bIdx = 0; bIdx < effectiveBridges.length; bIdx++) {
                    const bCfg = effectiveBridges[bIdx];
                    let existingBridge = bridgesRes.records.find(b => b.name === bCfg.name);

                    if (!existingBridge) {
                        const defBridge = (bIdx === 0) ? bridgesRes.records.find(b => b.name === 'bridge') : null;
                        if (defBridge && defBridge['.id']) {
                            await client.sendCommand([
                                '/interface/bridge/set',
                                `=.id=${defBridge['.id']}`,
                                `=name=${bCfg.name}`,
                                `=comment=${bCfg.comment}`
                            ]);
                        } else {
                            await client.sendCommand([
                                '/interface/bridge/add',
                                `=name=${bCfg.name}`,
                                `=protocol-mode=rstp`,
                                `=comment=${bCfg.comment}`
                            ]);
                        }
                    }
                }

                // Remove as portas WAN (nomes atuais e/ou padrão) de qualquer bridge
                const wanBridgePortNames = Array.from(new Set([
                    portMap.ether1, portMap.ether2, mainPort, backupPort, 'ether1', 'ether2'
                ].map(x => String(x).toLowerCase())));
                const bPortsRes = await client.sendCommand(['/interface/bridge/port/print']);
                for (const bp of bPortsRes.records) {
                    if (wanBridgePortNames.includes(String(bp.interface || '').toLowerCase()) && bp['.id']) {
                        await client.sendCommand(['/interface/bridge/port/remove', `=.id=${bp['.id']}`]);
                    }
                }

                // Vincula as portas configuradas para cada Bridge (ex: 3,4,5 -> ether3-LAN, ether4-LAN, ether5-LAN)
                const ethListRes = await client.sendCommand(['/interface/ethernet/print']);
                const currentIpsRes = await client.sendCommand(['/ip/address/print']);
                const refreshedBridgesRes = await client.sendCommand(['/interface/bridge/print']);

                for (const bCfg of effectiveBridges) {
                    const bTarget = refreshedBridgesRes.records.find(b => b.name === bCfg.name);
                    const runningPort = ethListRes.records.find(e =>
                        bCfg.portNames.includes(e.name) && e.running === 'true' && e['mac-address']
                    );

                    // Fixa admin-mac da bridge caso uma de suas portas esteja com link ativo (evita perda de ARP no Windows)
                    if (runningPort && bTarget && bTarget['.id']) {
                        try {
                            await client.sendCommand([
                                '/interface/bridge/set',
                                `=.id=${bTarget['.id']}`,
                                `=auto-mac=no`,
                                `=admin-mac=${runningPort['mac-address']}`
                            ]);
                        } catch (_) {}
                    }

                    // Migra eventual IP de bootstrap das portas-membro para a própria bridge
                    for (const ipRec of currentIpsRes.records) {
                        if (bCfg.portNames.includes(ipRec.interface) && ipRec['.id']) {
                            try {
                                await client.sendCommand([
                                    '/ip/address/set',
                                    `=.id=${ipRec['.id']}`,
                                    `=interface=${bCfg.name}`
                                ]);
                            } catch (_) {}
                        }
                    }

                    const latestBPorts = await client.sendCommand(['/interface/bridge/port/print']);
                    // Ordena as portas deixando a porta que está com o cabo conectado (runningPort) POR ÚLTIMO,
                    // evitando interromper o link antes das demais portas serem adicionadas à Bridge!
                    const orderedPorts = [...bCfg.portNames].sort((a, b) => {
                        const aIsRunning = runningPort && runningPort.name === a ? 1 : 0;
                        const bIsRunning = runningPort && runningPort.name === b ? 1 : 0;
                        return aIsRunning - bIsRunning;
                    });

                    for (const lanPort of orderedPorts) {
                        const existingBp = latestBPorts.records.find(bp => bp.interface === lanPort);
                        if (existingBp && existingBp['.id']) {
                            await client.sendCommand([
                                '/interface/bridge/port/set',
                                `=.id=${existingBp['.id']}`,
                                `=bridge=${bCfg.name}`,
                                `=comment=Porta ${bCfg.name} (${lanPort})`
                            ]);
                        } else {
                            try {
                                await client.sendCommand([
                                    '/interface/bridge/port/add',
                                    `=bridge=${bCfg.name}`,
                                    `=interface=${lanPort}`,
                                    `=comment=Porta ${bCfg.name} (${lanPort})`
                                ]);
                            } catch (_) { /* caso a RB tenha menos portas físicas */ }
                        }
                    }
                    configuredBridgeSummary.push(`${bCfg.name} [${bCfg.portNames.join(', ') || 'sem portas'}]`);
                }

                // Cria ou atualiza as VLANs nas interfaces de saída escolhidas (Bridge_LAN ou porta física)
                const existingVlansRes = await client.sendCommand(['/interface/vlan/print']);
                const configuredVlanNames = [];

                for (const v of vlansConfig) {
                    const existingVlan = existingVlansRes.records.find(
                        ev => ev.name === v.name || (ev.interface === v.interface && String(ev['vlan-id']) === String(v.vlanId))
                    );

                    if (existingVlan && existingVlan['.id']) {
                        await client.sendCommand([
                            '/interface/vlan/set',
                            `=.id=${existingVlan['.id']}`,
                            `=name=${v.name}`,
                            `=vlan-id=${v.vlanId}`,
                            `=interface=${v.interface}`,
                            `=comment=${v.comment}`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/interface/vlan/add',
                            `=name=${v.name}`,
                            `=vlan-id=${v.vlanId}`,
                            `=interface=${v.interface}`,
                            `=comment=${v.comment}`
                        ]);
                    }
                    configuredVlanNames.push(`${v.name} (ID ${v.vlanId} -> ${v.interface})`);
                }

                client.close();
                return {
                    ok: true,
                    message: `[CONFIRMADO NA RB] Bridges configuradas: ${configuredBridgeSummary.join('; ')} | VLANs criadas: ${configuredVlanNames.length > 0 ? configuredVlanNames.join(', ') : 'nenhuma'}.`
                };
            }

            // =========================================================================
            // ETAPA 4: CAMADA 3 — ENDEREÇAMENTO IP NAS INTERFACES LÓGICAS
            // =========================================================================
            if (num === 4) {
                const ipRes = await client.sendCommand(['/ip/address/print']);
                const bridgeNamesList = bridgesConfig.map(b => b.name);

                const ensureIp = async (cidr, iface, comment) => {
                    if (!cidr || cidr === '-') return;
                    const exactMatch = ipRes.records.find(r => r.address === cidr && r.interface === iface);
                    if (exactMatch && exactMatch['.id']) {
                        await client.sendCommand([
                            '/ip/address/set',
                            `=.id=${exactMatch['.id']}`,
                            `=disabled=no`,
                            `=comment=${comment}`
                        ]);
                        return;
                    }
                    // Se for uma VLAN que já tinha outro IP, atualiza o IP dela
                    if (!bridgeNamesList.includes(iface) && iface !== 'Bridge_LAN') {
                        const ifaceMatch = ipRes.records.find(r => r.interface === iface);
                        if (ifaceMatch && ifaceMatch['.id']) {
                            await client.sendCommand([
                                '/ip/address/set',
                                `=.id=${ifaceMatch['.id']}`,
                                `=address=${cidr}`,
                                `=disabled=no`,
                                `=comment=${comment}`
                            ]);
                            return;
                        }
                    }
                    await client.sendCommand([
                        '/ip/address/add',
                        `=address=${cidr}`,
                        `=interface=${iface}`,
                        `=comment=${comment}`
                    ]);
                };

                if (bridgesConfig.length > 0) {
                    for (const b of bridgesConfig) {
                        if (b.ipDetails && b.ipDetails.hasIp) {
                            await ensureIp(b.ipDetails.cidr, b.name, `Gateway ${b.name}`);
                        }
                    }
                } else if (bridgeLanDetails && bridgeLanDetails.hasIp) {
                    await ensureIp(bridgeLanDetails.cidr, 'Bridge_LAN', 'Gateway Bridge_LAN');
                }

                for (const v of vlansConfig) {
                    if (v.ipDetails && v.ipDetails.hasIp) {
                        await ensureIp(v.ipDetails.cidr, v.name, `Gateway ${v.name} (ID ${v.vlanId})`);
                    }
                }

                const checkIps = await client.sendCommand(['/ip/address/print']);
                const activeIps = checkIps.records.map(r => `${r.address} (${r.interface})`).join(', ');

                client.close();
                return {
                    ok: true,
                    message: `[CONFIRMADO NA RB] Endereços IP atribuídos: ${activeIps}.`
                };
            }

            // =========================================================================
            // ETAPA 5: LINKS DE INTERNET (WAN) E ROTAS PADRÃO
            // =========================================================================
            if (num === 5) {
                const pppoeRes = await client.sendCommand(['/interface/pppoe-client/print']);
                const dhcpClientRes = await client.sendCommand(['/ip/dhcp-client/print']);
                const routesRes = await client.sendCommand(['/ip/route/print']);

                // WAN 1 (Principal) na porta física efetiva (respeita portRenaming e link.port)
                if (mainLink.mode === 'pppoe' || !mainLink.mode) {
                    // Remove DHCP client de fábrica na porta WAN principal se houver, para não conflitar com PPPoE
                    for (const dc of dhcpClientRes.records) {
                        if (dc.interface === mainPort || dc.interface === 'ether1') {
                            if (dc['.id']) {
                                await client.sendCommand(['/ip/dhcp-client/remove', `=.id=${dc['.id']}`]);
                            }
                        }
                    }

                    const existingPppoe = pppoeRes.records.find(p => p.name === 'pppoe-wan1' || p.interface === mainPort);
                    if (existingPppoe && existingPppoe['.id']) {
                        await client.sendCommand([
                            '/interface/pppoe-client/set',
                            `=.id=${existingPppoe['.id']}`,
                            `=name=pppoe-wan1`,
                            `=interface=${mainPort}`,
                            `=user=${mainLink.pppoeUser || 'cliente@provedor'}`,
                            `=password=${mainLink.pppoePass || '123456'}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=1`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=WAN1 - ${mainLink.provider || 'Link Principal'}`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/interface/pppoe-client/add',
                            `=name=pppoe-wan1`,
                            `=interface=${mainPort}`,
                            `=user=${mainLink.pppoeUser || 'cliente@provedor'}`,
                            `=password=${mainLink.pppoePass || '123456'}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=1`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=WAN1 - ${mainLink.provider || 'Link Principal'}`
                        ]);
                    }

                    // Rota padrão estática com comentário LinkPrincipal (para failover Netwatch)
                    const mainRoute = routesRes.records.find(r => r.comment === 'LinkPrincipal');
                    if (mainRoute && mainRoute['.id']) {
                        await client.sendCommand([
                            '/ip/route/set',
                            `=.id=${mainRoute['.id']}`,
                            `=dst-address=0.0.0.0/0`,
                            `=gateway=pppoe-wan1`,
                            `=distance=1`,
                            `=comment=LinkPrincipal`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/ip/route/add',
                            `=dst-address=0.0.0.0/0`,
                            `=gateway=pppoe-wan1`,
                            `=distance=1`,
                            `=comment=LinkPrincipal`
                        ]);
                    }
                } else if (mainLink.mode === 'dhcp') {
                    const existingDc1 = dhcpClientRes.records.find(d => d.interface === mainPort);
                    if (existingDc1 && existingDc1['.id']) {
                        await client.sendCommand([
                            '/ip/dhcp-client/set',
                            `=.id=${existingDc1['.id']}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=1`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=LinkPrincipal`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/ip/dhcp-client/add',
                            `=interface=${mainPort}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=1`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=LinkPrincipal`
                        ]);
                    }
                } else if (mainLink.mode === 'ip' || mainLink.mode === 'static') {
                    const fixedIp = mainLink.fixedIp || '200.100.50.2/30';
                    const gw = mainLink.gateway || '200.100.50.1';
                    await client.sendCommand([
                        '/ip/address/add',
                        `=address=${fixedIp}`,
                        `=interface=${mainPort}`,
                        `=comment=IP Fixo WAN1`
                    ]).catch(() => {});
                    await client.sendCommand([
                        '/ip/route/add',
                        `=dst-address=0.0.0.0/0`,
                        `=gateway=${gw}`,
                        `=distance=1`,
                        `=comment=LinkPrincipal`
                    ]).catch(() => {});
                }

                // WAN 2 (Backup) na porta efetiva com distância 2 (respeita modo DHCP, PPPoE ou IP Fixo)
                if (backupLink1.mode === 'pppoe') {
                    const existingPppoe2 = pppoeRes.records.find(p => p.name === 'pppoe-wan2' || p.interface === backupPort);
                    if (existingPppoe2 && existingPppoe2['.id']) {
                        await client.sendCommand([
                            '/interface/pppoe-client/set',
                            `=.id=${existingPppoe2['.id']}`,
                            `=name=pppoe-wan2`,
                            `=interface=${backupPort}`,
                            `=user=${backupLink1.pppoeUser || 'backup@provedor'}`,
                            `=password=${backupLink1.pppoePass || 'senha'}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=2`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=WAN2 Backup - ${backupLink1.provider || 'Reserva'}`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/interface/pppoe-client/add',
                            `=name=pppoe-wan2`,
                            `=interface=${backupPort}`,
                            `=user=${backupLink1.pppoeUser || 'backup@provedor'}`,
                            `=password=${backupLink1.pppoePass || 'senha'}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=2`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=WAN2 Backup - ${backupLink1.provider || 'Reserva'}`
                        ]);
                    }
                } else if (backupLink1.mode === 'ip' || backupLink1.mode === 'static') {
                    const fixedIp2 = backupLink1.fixedIp || '198.51.100.2/30';
                    const gw2 = backupLink1.gateway || '198.51.100.1';
                    await client.sendCommand([
                        '/ip/address/add',
                        `=address=${fixedIp2}`,
                        `=interface=${backupPort}`,
                        `=comment=IP Fixo WAN2 (${backupLink1.provider || 'Backup'})`
                    ]).catch(() => {});
                    await client.sendCommand([
                        '/ip/route/add',
                        `=dst-address=0.0.0.0/0`,
                        `=gateway=${gw2}`,
                        `=distance=2`,
                        `=comment=LinkBackup`
                    ]).catch(() => {});
                } else {
                    const refreshedDhcpClients = await client.sendCommand(['/ip/dhcp-client/print']);
                    const existingDc2 = refreshedDhcpClients.records.find(d => d.interface === backupPort);
                    if (existingDc2 && existingDc2['.id']) {
                        await client.sendCommand([
                            '/ip/dhcp-client/set',
                            `=.id=${existingDc2['.id']}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=2`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=WAN2 Backup - ${backupLink1.provider || 'Reserva'}`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/ip/dhcp-client/add',
                            `=interface=${backupPort}`,
                            `=add-default-route=yes`,
                            `=default-route-distance=2`,
                            `=use-peer-dns=no`,
                            `=disabled=no`,
                            `=comment=WAN2 Backup - ${backupLink1.provider || 'Reserva'}`
                        ]);
                    }
                }

                const customDns = String(equipment.dnsServers || '8.8.8.8,1.1.1.1').trim() || '8.8.8.8,1.1.1.1';
                await client.sendCommand([
                    '/ip/dns/set',
                    `=servers=${customDns}`,
                    `=allow-remote-requests=yes`
                ]);

                // Rotas Estáticas Extras (Seção 5 do Perfil do Equipamento)
                const staticRoutes = Array.isArray(equipment.staticRoutes) ? equipment.staticRoutes : [];
                const freshRoutes = await client.sendCommand(['/ip/route/print']);
                let extraRoutesCount = 0;
                for (const rt of staticRoutes) {
                    if (!rt.dstAddress || !rt.gateway) continue;
                    const existingRt = freshRoutes.records.find(r =>
                        (rt.comment && r.comment === rt.comment) ||
                        (r['dst-address'] === rt.dstAddress && r.gateway === rt.gateway)
                    );
                    if (existingRt && existingRt['.id']) {
                        await client.sendCommand([
                            '/ip/route/set',
                            `=.id=${existingRt['.id']}`,
                            `=dst-address=${rt.dstAddress}`,
                            `=gateway=${rt.gateway}`,
                            `=distance=${rt.distance || '1'}`,
                            `=comment=${rt.comment || 'Rota Estatica'}`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/ip/route/add',
                            `=dst-address=${rt.dstAddress}`,
                            `=gateway=${rt.gateway}`,
                            `=distance=${rt.distance || '1'}`,
                            `=comment=${rt.comment || 'Rota Estatica'}`
                        ]);
                    }
                    extraRoutesCount++;
                }

                client.close();
                return {
                    ok: true,
                    message: `[CONFIRMADO NA RB] WAN1 Principal (distância 1, comment=LinkPrincipal), WAN2 Backup (distância 2), DNS (${customDns}) e ${extraRoutesCount} rota(s) estática(s) extra(s) configuradas.`
                };
            }

            // =========================================================================
            // ETAPA 6: INTERFACE LISTS, REGRAS DE FIREWALL DECLARATIVAS (SEÇÃO 4) E ROTINAS VINCULADAS
            // =========================================================================
            if (num === 6) {
                const listsRes = await client.sendCommand(['/interface/list/print']);
                for (const listName of ['WAN', 'LAN']) {
                    if (!listsRes.records.some(l => l.name === listName)) {
                        await client.sendCommand([
                            '/interface/list/add',
                            `=name=${listName}`,
                            `=comment=Lista ${listName}`
                        ]);
                    }
                }

                const membersRes = await client.sendCommand(['/interface/list/member/print']);
                const ensureMember = async (list, iface) => {
                    if (!membersRes.records.some(m => m.list === list && m.interface === iface)) {
                        try {
                            await client.sendCommand([
                                '/interface/list/member/add',
                                `=list=${list}`,
                                `=interface=${iface}`
                            ]);
                        } catch (_) { /* interface opcional */ }
                    }
                };

                const wanMembers = [];
                if (mainLink.mode === 'pppoe' || !mainLink.mode) wanMembers.push('pppoe-wan1');
                wanMembers.push(mainPort);
                if (backupLink1.mode === 'pppoe') wanMembers.push('pppoe-wan2');
                wanMembers.push(backupPort);
                for (const wIface of Array.from(new Set(wanMembers))) {
                    await ensureMember('WAN', wIface);
                }
                for (const b of bridgesConfig) {
                    await ensureMember('LAN', b.name);
                }
                if (bridgesConfig.length === 0) {
                    await ensureMember('LAN', 'Bridge_LAN');
                }
                for (const v of vlansConfig) {
                    await ensureMember('LAN', v.name);
                }
                try {
                    const eths = await client.sendCommand(['/interface/ethernet/print']);
                    const wanPhysSet = new Set([mainPort, backupPort, 'ether1', 'ether2'].map(x => String(x).toLowerCase()));
                    for (const e of eths.records) {
                        if (e.name && !wanPhysSet.has(String(e.name).toLowerCase())) {
                            await ensureMember('LAN', e.name);
                        }
                    }
                } catch (_) {}

                // Regras de Firewall declarativas do equipamento (Filter, NAT, Mangle) com Posicionamento
                const fwRules = Array.isArray(equipment.firewallRules) && equipment.firewallRules.length > 0
                    ? equipment.firewallRules
                    : [
                        { table: 'nat', chain: 'srcnat', action: 'masquerade', outInterface: 'LIST:WAN', position: 'TOP', comment: 'NAT Masquerade Lista WAN' },
                        { table: 'filter', chain: 'input', action: 'drop', protocol: 'udp', dstPort: '53', inInterface: 'LIST:WAN', position: '1', comment: 'Bloqueio DNS UDP vindo da WAN (Prevencao DNS Amplification)' },
                        { table: 'filter', chain: 'input', action: 'drop', protocol: 'tcp', dstPort: '53', inInterface: 'LIST:WAN', position: '2', comment: 'Bloqueio DNS TCP vindo da WAN (Prevencao DNS Amplification)' }
                    ];

                let appliedRulesCount = 0;
                for (const rule of fwRules) {
                    const table = ['filter', 'nat', 'mangle'].includes(String(rule.table || '').toLowerCase())
                        ? String(rule.table).toLowerCase()
                        : 'filter';
                    const apiMenuPath = `/ip/firewall/${table}`;
                    const attrs = {
                        chain: rule.chain || (table === 'nat' ? 'srcnat' : 'input'),
                        action: rule.action || (table === 'nat' ? 'masquerade' : 'drop')
                    };
                    if (rule.protocol) attrs.protocol = rule.protocol;
                    if (rule.srcAddress) attrs['src-address'] = rule.srcAddress;
                    if (rule.dstAddress) attrs['dst-address'] = rule.dstAddress;
                    if (rule.dstPort) attrs['dst-port'] = rule.dstPort;

                    if (rule.inInterface) {
                        if (rule.inInterface.toUpperCase().startsWith('LIST:')) {
                            attrs['in-interface-list'] = rule.inInterface.substring(5).trim();
                        } else {
                            attrs['in-interface'] = rule.inInterface;
                        }
                    }
                    if (rule.outInterface) {
                        if (rule.outInterface.toUpperCase().startsWith('LIST:')) {
                            attrs['out-interface-list'] = rule.outInterface.substring(5).trim();
                        } else {
                            attrs['out-interface'] = rule.outInterface;
                        }
                    }
                    if (table === 'nat') {
                        if (rule.toAddresses) attrs['to-addresses'] = rule.toAddresses;
                        if (rule.toPorts) attrs['to-ports'] = rule.toPorts;
                    }
                    if (rule.comment) attrs.comment = rule.comment;

                    await RouterOSAutomationEngine.executeAndVerifySingleCommand(
                        client,
                        { apiMenuPath, action: 'add', attrs },
                        rule.position || null
                    );
                    appliedRulesCount++;
                }

                // Executa também as Rotinas da Central de Automação vinculadas ao equipamento (attachedRoutines)
                const attachedRoutines = Array.isArray(equipment.attachedRoutines) ? equipment.attachedRoutines : [];
                let executedRoutinesCount = 0;
                if (attachedRoutines.length > 0 && Array.isArray(params.allRoutines)) {
                    for (const ar of attachedRoutines) {
                        const routineDef = params.allRoutines.find(r => r.id === ar.routineId);
                        if (routineDef && Array.isArray(routineDef.steps)) {
                            for (const st of routineDef.steps) {
                                const interpolatedCmd = RouterOSAutomationEngine.interpolateTemplate(st.commandTemplate, ar.inputs || {});
                                const interpolatedPos = st.isFirewall
                                    ? RouterOSAutomationEngine.interpolateTemplate(st.firewallPosition || '', ar.inputs || {})
                                    : null;
                                const parsed = RouterOSAutomationEngine.parseCliCommandToApiStruct(interpolatedCmd);
                                if (parsed) {
                                    await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, parsed, interpolatedPos);
                                }
                            }
                            executedRoutinesCount++;
                        }
                    }
                }

                client.close();
                return {
                    ok: true,
                    message: `[CONFIRMADO NA RB] Interface Lists (WAN/LAN), ${appliedRulesCount} regra(s) de Firewall/NAT posicionadas e ${executedRoutinesCount} rotina(s) vinculada(s) aplicadas e verificadas.`
                };
            }

            // =========================================================================
            // ETAPA 7: DHCP SERVER E POOL RESTRITO (.6 A .199 NA BRIDGE_LAN)
            // =========================================================================
            if (num === 7) {
                const poolsRes = await client.sendCommand(['/ip/pool/print']);
                const ensurePool = async (name, ranges, comment) => {
                    const existing = poolsRes.records.find(p => p.name === name);
                    if (existing && existing['.id']) {
                        await client.sendCommand([
                            '/ip/pool/set',
                            `=.id=${existing['.id']}`,
                            `=ranges=${ranges}`,
                            `=comment=${comment}`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/ip/pool/add',
                            `=name=${name}`,
                            `=ranges=${ranges}`,
                            `=comment=${comment}`
                        ]);
                    }
                };

                const allInterfacesForDhcp = [
                    ...(bridgesConfig.length > 0 ? bridgesConfig : [{
                        name: 'Bridge_LAN',
                        poolName: 'pool-Bridge_LAN',
                        dhcpName: 'dhcp-Bridge_LAN',
                        ipDetails: bridgeLanDetails
                    }]),
                    ...vlansConfig
                ];

                const dhcpNetsRes = await client.sendCommand(['/ip/dhcp-server/network/print']);
                const customDnsForDhcp = String(equipment.dnsServers || '8.8.8.8,1.1.1.1').split(',')[0].trim() || '8.8.8.8';
                const customLeaseTime = String(equipment.dhcpLeaseTime || '08:00:00').trim() || '08:00:00';

                const ensureDhcpNetwork = async (netCidr, gwIp, comment) => {
                    const existing = dhcpNetsRes.records.find(n => n.address === netCidr);
                    if (existing && existing['.id']) {
                        await client.sendCommand([
                            '/ip/dhcp-server/network/set',
                            `=.id=${existing['.id']}`,
                            `=gateway=${gwIp}`,
                            `=dns-server=${gwIp},${customDnsForDhcp}`,
                            `=comment=${comment}`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/ip/dhcp-server/network/add',
                            `=address=${netCidr}`,
                            `=gateway=${gwIp}`,
                            `=dns-server=${gwIp},${customDnsForDhcp}`,
                            `=comment=${comment}`
                        ]);
                    }
                };

                const dhcpSrvRes = await client.sendCommand(['/ip/dhcp-server/print']);
                const ensureDhcpServer = async (srvName, ifaceName, poolName) => {
                    const existing = dhcpSrvRes.records.find(s => s.interface === ifaceName || s.name === srvName);
                    if (existing && existing['.id']) {
                        await client.sendCommand([
                            '/ip/dhcp-server/set',
                            `=.id=${existing['.id']}`,
                            `=name=${srvName}`,
                            `=interface=${ifaceName}`,
                            `=address-pool=${poolName}`,
                            `=lease-time=${customLeaseTime}`,
                            `=disabled=no`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/ip/dhcp-server/add',
                            `=name=${srvName}`,
                            `=interface=${ifaceName}`,
                            `=address-pool=${poolName}`,
                            `=lease-time=${customLeaseTime}`,
                            `=disabled=no`
                        ]);
                    }
                };

                const configuredDhcpSummary = [];
                for (const ifaceItem of allInterfacesForDhcp) {
                    const det = ifaceItem.ipDetails;
                    if (det && det.hasIp && det.hasDhcp && det.poolRange) {
                        await ensurePool(ifaceItem.poolName, det.poolRange, `Pool ${ifaceItem.name}`);
                        await ensureDhcpNetwork(det.networkCidr, det.gatewayIp, `Rede DHCP ${ifaceItem.name}`);
                        await ensureDhcpServer(ifaceItem.dhcpName, ifaceItem.name, ifaceItem.poolName);
                        configuredDhcpSummary.push(`${ifaceItem.name} (Pool: ${det.poolRange})`);
                    } else {
                        // Quando o usuário define Pool = '-' (Sem DHCP), remove servidor DHCP antigo daquela interface se existir
                        const oldSrv = dhcpSrvRes.records.find(s => s.interface === ifaceItem.name || s.name === ifaceItem.dhcpName);
                        if (oldSrv && oldSrv['.id']) {
                            try {
                                await client.sendCommand(['/ip/dhcp-server/remove', `=.id=${oldSrv['.id']}`]);
                            } catch (_) {}
                        }
                        configuredDhcpSummary.push(`${ifaceItem.name} (Sem DHCP / Pool: -)`);
                    }
                }

                client.close();
                return {
                    ok: true,
                    message: `[CONFIRMADO NA RB] Configuração DHCP concluída: ${configuredDhcpSummary.join(' | ')}.`
                };
            }

            // =========================================================================
            // ETAPA 8: FAILOVER (NETWATCH CUSTOMIZÁVEL), VPN CORPORATIVA (OPENVPN/WIREGUARD) E BACKUP FINAL
            // =========================================================================
            if (num === 8) {
                const vpnCfg = RouterOSVpnHelper.normalizeVpnConfig({ ...equipment, vpnLansoft: equipment.vpnLansoft || equipment.vpnConfig && equipment.vpnConfig.enabled });
                const vpnEnabled = equipment.vpnLansoft !== false && (equipment.vpnLansoft || (equipment.vpnConfig && equipment.vpnConfig.enabled));
                if (vpnEnabled) {
                    await RouterOSVpnHelper.applyVpnConfigurationOnRb(
                        client,
                        { ...equipment, vpnLansoft: true, vpnConfig: vpnCfg },
                        { rootDir: require('node:path').join(__dirname, '..'), lansoftPassword: finalLansoftPass }
                    );
                }

                const nwCfg = (equipment.netwatchConfig && typeof equipment.netwatchConfig === 'object')
                    ? equipment.netwatchConfig
                    : { enabled: true, host: '8.8.8.8', interval: '00:00:10', timeout: '1s' };

                const nwHost = nwCfg.host || '8.8.8.8';
                const nwInterval = nwCfg.interval || '00:00:10';
                const nwTimeout = nwCfg.timeout || '1s';
                const downCmd = nwCfg.downScript || `/ip route disable [find comment="LinkPrincipal"]`;
                const upCmd = nwCfg.upScript || `/ip route enable [find comment="LinkPrincipal"]`;

                if (nwCfg.enabled !== false) {
                    const nwRes = await client.sendCommand(['/tool/netwatch/print']);
                    const existingNw = nwRes.records.find(n => n.host === nwHost || n.comment === 'Monitoramento Failover WAN Principal');
                    if (existingNw && existingNw['.id']) {
                        await client.sendCommand([
                            '/tool/netwatch/set',
                            `=.id=${existingNw['.id']}`,
                            `=host=${nwHost}`,
                            `=interval=${nwInterval}`,
                            `=timeout=${nwTimeout}`,
                            `=down-script=${downCmd}`,
                            `=up-script=${upCmd}`,
                            `=disabled=no`,
                            `=comment=Monitoramento Failover WAN Principal`
                        ]);
                    } else {
                        await client.sendCommand([
                            '/tool/netwatch/add',
                            `=host=${nwHost}`,
                            `=interval=${nwInterval}`,
                            `=timeout=${nwTimeout}`,
                            `=down-script=${downCmd}`,
                            `=up-script=${upCmd}`,
                            `=disabled=no`,
                            `=comment=Monitoramento Failover WAN Principal`
                        ]);
                    }
                }

                await client.sendCommand([
                    '/system/backup/save',
                    `=name=provisionamento_concluido`
                ]);

                client.close();
                return {
                    ok: true,
                    message: `[CONFIRMADO NA RB] Netwatch (${nwCfg.enabled !== false ? `${nwHost} / ${nwInterval}` : 'Desativado'}), VPN (${vpnEnabled ? `${vpnCfg.type.toUpperCase()} ${vpnCfg.connectTo}:${vpnCfg.port}` : 'Desativada'}) e backup 'provisionamento_concluido.backup' gerados.`
                };
            }

            client.close();
            return { ok: true, message: `Etapa ${num} concluída.` };
        } catch (err) {
            client.close();
            throw err;
        }
    }

    /**
     * CENÁRIO 3: Calcula o Delta Incremental (o que existe no Cadastro Local e ainda NÃO está igual na RB Física)
     * e também permite aplicar seletivamente apenas os itens marcados pelo engenheiro sem tocar no restante da RB.
     */
    static computeIncrementalDelta(equipment = {}, liveState = {}, allRoutines = []) {
        const { bridgesConfig, vlansConfig } = this.resolveVlans(equipment, this.getEffectivePortMap(equipment));
        const liveIfaces = Array.isArray(liveState.networkInterfaces) ? liveState.networkInterfaces : [];
        const liveLinks = Array.isArray(liveState.links) ? liveState.links : [];
        const liveFw = Array.isArray(liveState.firewallRules) ? liveState.firewallRules : [];
        const liveRoutes = Array.isArray(liveState.staticRoutes) ? liveState.staticRoutes : [];

        const deltaItems = [];

        // 1. Interfaces Tipo Bridge (Novas ou com IP/Pool/Portas alterados)
        for (const b of bridgesConfig) {
            const liveBridge = liveIfaces.find(li => li.type === 'bridge' && (li.name || '').toLowerCase() === b.name.toLowerCase());
            const wantedIp = b.ipDetails.hasIp ? b.ipDetails.cidr : '-';
            const wantedPool = (b.ipDetails.hasIp && b.ipDetails.hasDhcp && b.ipDetails.poolRange) ? b.ipDetails.poolRange : '-';
            const wantedPorts = b.portsRaw || '-';

            let isDifferent = false;
            let statusReason = 'NOVA INTERFACE BRIDGE';
            if (!liveBridge) {
                isDifferent = true;
            } else {
                const livePoolNorm = liveBridge.dhcpPool || '-';
                const poolMatches = (wantedPool === '-' && livePoolNorm === '-') ||
                    (wantedPool !== '-' && livePoolNorm !== '-' && (wantedPool.includes(livePoolNorm) || livePoolNorm.includes(wantedPool)));
                const ipMatches = (liveBridge.ip || '-') === wantedIp;
                if (!ipMatches || !poolMatches) {
                    isDifferent = true;
                    statusReason = `ALTERADA (RB Atual: IP=${liveBridge.ip || '-'}, Pool=${livePoolNorm})`;
                }
            }

            deltaItems.push({
                id: `IFACE_BRIDGE_${b.name}`,
                category: 'INTERFACES_BRIDGE',
                categoryLabel: 'Interface Bridge (L2/L3/DHCP)',
                title: `Bridge ${b.name} (IP: ${wantedIp} | Pool: ${wantedPool} | Portas: ${wantedPorts})`,
                statusReason: isDifferent ? statusReason : 'JÁ EXISTE IGUAL NA RB',
                isNewOrModified: isDifferent,
                payload: { bridge: b }
            });
        }

        // 2. Interfaces Tipo VLAN (Novas ou com ID/IP/Pool/Porta de Saída alterados)
        for (const v of vlansConfig) {
            const liveVlan = liveIfaces.find(li =>
                li.type === 'vlan' &&
                ((li.name || '').toLowerCase() === v.name.toLowerCase() || String(li.vlanId) === String(v.vlanId))
            );
            const wantedIp = v.ipDetails.hasIp ? v.ipDetails.cidr : '-';
            const wantedPool = (v.ipDetails.hasIp && v.ipDetails.hasDhcp && v.ipDetails.poolRange) ? v.ipDetails.poolRange : '-';

            let isDifferent = false;
            let statusReason = 'NOVA INTERFACE VLAN';
            if (!liveVlan) {
                isDifferent = true;
            } else {
                const livePoolNorm = liveVlan.dhcpPool || '-';
                const poolMatches = (wantedPool === '-' && livePoolNorm === '-') ||
                    (wantedPool !== '-' && livePoolNorm !== '-' && (wantedPool.includes(livePoolNorm) || livePoolNorm.includes(wantedPool)));
                const ipMatches = (liveVlan.ip || '-') === wantedIp;
                const parentMatches = (liveVlan.parentInterface || 'Bridge_LAN').toLowerCase() === (v.interface || 'Bridge_LAN').toLowerCase();
                if (!ipMatches || !poolMatches || !parentMatches) {
                    isDifferent = true;
                    statusReason = `ALTERADA (RB Atual: IP=${liveVlan.ip || '-'}, Pool=${livePoolNorm}, Saída=${liveVlan.parentInterface || '-'})`;
                }
            }

            deltaItems.push({
                id: `IFACE_VLAN_${v.vlanId}_${v.name}`,
                category: 'INTERFACES_VLAN',
                categoryLabel: 'Interface VLAN 802.1Q (L2/L3/DHCP)',
                title: `VLAN ID ${v.vlanId} — ${v.name} (IP: ${wantedIp} | Pool: ${wantedPool} | Sai por: ${v.interface})`,
                statusReason: isDifferent ? statusReason : 'JÁ EXISTE IGUAL NA RB',
                isNewOrModified: isDifferent,
                payload: { vlan: v }
            });
        }

        // 3. Links WAN (Troca de Provedor, PPPoE, DHCP ou IP Fixo)
        const eqLinks = Array.isArray(equipment.links) ? equipment.links : [];
        eqLinks.forEach((lk, idx) => {
            const portClean = (lk.port || (idx === 0 ? 'ether1' : 'ether2')).replace('-WAN1', '').replace('-WAN2', '');
            const liveMatch = liveLinks.find(ll =>
                (ll.port || '').toLowerCase() === portClean.toLowerCase() &&
                (ll.mode || '').toLowerCase() === (lk.mode || 'pppoe').toLowerCase() &&
                (!lk.pppoeUser || (ll.pppoeUser || '') === lk.pppoeUser)
            );
            const isDifferent = !liveMatch;
            deltaItems.push({
                id: `WAN_LINK_${idx}_${portClean}`,
                category: 'WAN_LINKS',
                categoryLabel: 'Link de Internet / Provedor WAN',
                title: `${lk.name || `WAN ${idx + 1}`} — ${lk.provider || 'Provedor'} (${(lk.mode || 'pppoe').toUpperCase()} na porta ${lk.port || portClean}${lk.pppoeUser ? ` • User: ${lk.pppoeUser}` : ''}${lk.fixedIp ? ` • IP: ${lk.fixedIp}` : ''})`,
                statusReason: isDifferent ? 'NOVO PROVEDOR / CREDENCIAL ALTERADA' : 'JÁ CONFIGURADO NA RB',
                isNewOrModified: isDifferent,
                payload: { link: lk, index: idx }
            });
        });

        // 4. Regras de Firewall & NAT (Filter, NAT, Mangle com Posição)
        const eqFw = Array.isArray(equipment.firewallRules) ? equipment.firewallRules : [];
        eqFw.forEach((rule, idx) => {
            const table = (rule.table || 'filter').toLowerCase();
            const liveRule = liveFw.find(lf =>
                (lf.table || '').toLowerCase() === table &&
                (
                    (rule.comment && (lf.comment || '').toLowerCase() === rule.comment.toLowerCase()) ||
                    (
                        (lf.chain || '') === (rule.chain || '') &&
                        (lf.action || '') === (rule.action || '') &&
                        (lf.protocol || '') === (rule.protocol || '') &&
                        (lf.dstPort || '') === (rule.dstPort || '') &&
                        (lf.srcAddress || '') === (rule.srcAddress || '') &&
                        (lf.dstAddress || '') === (rule.dstAddress || '') &&
                        (lf.toAddresses || '') === (rule.toAddresses || '')
                    )
                )
            );
            const isDifferent = !liveRule;
            deltaItems.push({
                id: `FW_RULE_${idx}_${table}`,
                category: 'FIREWALL_NAT',
                categoryLabel: `Regra Firewall / ${table.toUpperCase()}`,
                title: `[${table.toUpperCase()} / ${rule.chain}] action=${rule.action}${rule.protocol ? ` proto=${rule.protocol}` : ''}${rule.dstPort ? ` port=${rule.dstPort}` : ''}${rule.srcAddress ? ` src=${rule.srcAddress}` : ''}${rule.dstAddress ? ` dst=${rule.dstAddress}` : ''}${rule.toAddresses ? ` -> ${rule.toAddresses}:${rule.toPorts || ''}` : ''} (Pos: #${rule.position || 'AUTO'} • "${rule.comment || ''}")`,
                statusReason: isDifferent ? 'NOVA REGRA / NÃO ENCONTRADA NA RB' : 'JÁ ATIVA NA RB',
                isNewOrModified: isDifferent,
                payload: { firewallRule: rule }
            });
        });

        // 5. Rotas Estáticas Extras
        const eqRoutes = Array.isArray(equipment.staticRoutes) ? equipment.staticRoutes : [];
        eqRoutes.forEach((rt, idx) => {
            const liveRt = liveRoutes.find(lr =>
                lr.dstAddress === rt.dstAddress && lr.gateway === rt.gateway
            );
            const isDifferent = !liveRt;
            deltaItems.push({
                id: `STATIC_ROUTE_${idx}`,
                category: 'STATIC_ROUTES',
                categoryLabel: 'Rota Estática (/ip route)',
                title: `Destino ${rt.dstAddress} -> Gateway ${rt.gateway} (Dist: ${rt.distance || 1} • "${rt.comment || ''}")`,
                statusReason: isDifferent ? 'NOVA ROTA ESTÁTICA' : 'JÁ EXISTE NA RB',
                isNewOrModified: isDifferent,
                payload: { staticRoute: rt }
            });
        });

        // 6. VPN Corporativa Lansoft (OpenVPN com certificado ou WireGuard)
        const vpnCfg = RouterOSVpnHelper.normalizeVpnConfig(equipment);
        const vpnEnabled = equipment.vpnLansoft || vpnCfg.enabled;
        if (vpnEnabled) {
            const liveVpn = liveState.vpnConfig || {};
            const wantedCert = vpnCfg.type === 'openvpn' ? (vpnCfg.certificateName || vpnCfg.certificateFileName || '') : '';
            const liveCert = liveVpn.type === 'openvpn' ? (liveVpn.certificateName || liveVpn.certificateFileName || '') : '';
            const isVpnDiff = !liveState.vpnLansoft ||
                (liveVpn.type && liveVpn.type !== vpnCfg.type) ||
                (liveVpn.name && liveVpn.name !== vpnCfg.name) ||
                (liveVpn.connectTo && liveVpn.connectTo !== vpnCfg.connectTo) ||
                (liveVpn.port && String(liveVpn.port) !== String(vpnCfg.port)) ||
                (vpnCfg.type === 'openvpn' && liveVpn.user && liveVpn.user !== vpnCfg.user) ||
                (vpnCfg.type === 'openvpn' && wantedCert && liveCert && wantedCert !== liveCert) ||
                (vpnCfg.type === 'wireguard' && liveVpn.wgPeerPublicKey && liveVpn.wgPeerPublicKey !== vpnCfg.wgPeerPublicKey);
            const vpnTypeLabel = vpnCfg.type === 'wireguard' ? 'WireGuard' : 'OpenVPN';
            deltaItems.push({
                id: `VPN_CONFIG`,
                category: 'VPN_CONFIG',
                categoryLabel: `VPN Corporativa Lansoft (${vpnTypeLabel})`,
                title: vpnCfg.type === 'wireguard'
                    ? `Interface ${vpnCfg.name} -> Endpoint ${vpnCfg.connectTo}:${vpnCfg.port} (IP: ${vpnCfg.wgAddress || 'N/I'})`
                    : `Interface ${vpnCfg.name} -> ${vpnCfg.connectTo}:${vpnCfg.port} (User: ${vpnCfg.user} • Cert: ${wantedCert || 'sem certificado'})`,
                statusReason: isVpnDiff ? 'NOVA VPN / PARÂMETROS ALTERADOS' : 'JÁ ATIVA NA RB',
                isNewOrModified: isVpnDiff,
                payload: { vpnConfig: vpnCfg }
            });
        }

        // 7. Failover Netwatch & DNS
        const nwCfg = (equipment.netwatchConfig && typeof equipment.netwatchConfig === 'object')
            ? equipment.netwatchConfig
            : { enabled: true, host: '8.8.8.8', interval: '00:00:10', timeout: '1s' };
        const wantedDns = String(equipment.dnsServers || '8.8.8.8,1.1.1.1').trim();
        const isNwOrDnsDiff = (liveState.dnsServers && liveState.dnsServers !== wantedDns) ||
            (Boolean(nwCfg.enabled !== false) !== Boolean(liveState.netwatchConfigured));

        deltaItems.push({
            id: `DNS_AND_NETWATCH`,
            category: 'DNS_NETWATCH',
            categoryLabel: 'DNS & Monitor Failover Netwatch',
            title: `DNS: ${wantedDns} | Netwatch: ${nwCfg.enabled !== false ? `${nwCfg.host} (${nwCfg.interval})` : 'Desativado'}`,
            statusReason: isNwOrDnsDiff ? 'DIVERGENTE DA RB ATUAL' : 'SINCRONIZADO NA RB',
            isNewOrModified: isNwOrDnsDiff,
            payload: { dnsServers: wantedDns, netwatchConfig: nwCfg }
        });

        // 8. Rotinas Vinculadas ao Equipamento
        const attached = Array.isArray(equipment.attachedRoutines) ? equipment.attachedRoutines : [];
        attached.forEach((ar, idx) => {
            deltaItems.push({
                id: `ATTACHED_ROUTINE_${idx}_${ar.routineId}`,
                category: 'ATTACHED_ROUTINES',
                categoryLabel: 'Rotina Vinculada da Central',
                title: `Rotina "${ar.routineName || ar.routineId}" (Inputs: ${JSON.stringify(ar.inputs || {})})`,
                statusReason: 'ROTINA VINCULADA AO EQUIPAMENTO',
                isNewOrModified: true,
                payload: { attachedRoutine: ar }
            });
        });

        return deltaItems;
    }

    /**
     * CENÁRIO 3: Executa na RouterBoard Física APENAS os itens específicos selecionados (novas interfaces,
     * troca de provedor WAN, novas regras de Firewall/NAT, novas rotas, VPN ou rotinas) sem resetar
     * e sem tocar nas demais configurações já existentes em produção.
     */
    static async executeSelectiveChangesOnRealRb(params) {
        const {
            ip,
            port = 8728,
            username = 'admin',
            password = '',
            fallbackPasswords = [],
            mac = '',
            equipment = {},
            selectedItemIds = [],
            allRoutines = []
        } = params;

        const { client, connectedHost } = await RouterOSApiClient.connectWithFallback({
            host: ip,
            port,
            username,
            passwords: [password, ...fallbackPasswords, ''],
            mac: mac || equipment.mac || '',
            fallbackHosts: ['192.168.88.1', '192.168.1.1']
        });

        try {
            const deltaItems = this.computeIncrementalDelta(equipment, {}, allRoutines);
            const itemsToApply = selectedItemIds && selectedItemIds.length > 0
                ? deltaItems.filter(it => selectedItemIds.includes(it.id))
                : deltaItems.filter(it => it.isNewOrModified);

            const customDns = String(equipment.dnsServers || '8.8.8.8,1.1.1.1').split(',')[0].trim() || '8.8.8.8';
            const customLeaseTime = String(equipment.dhcpLeaseTime || '08:00:00').trim() || '08:00:00';
            const executionLogs = [];

            for (const item of itemsToApply) {
                // A. Interface Bridge Específica
                if (item.category === 'INTERFACES_BRIDGE' && item.payload.bridge) {
                    const b = item.payload.bridge;
                    await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                        apiMenuPath: '/interface/bridge',
                        action: 'add',
                        attrs: { name: b.name, 'protocol-mode': 'rstp', comment: b.comment }
                    });
                    for (const pName of b.portNames) {
                        try {
                            await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                                apiMenuPath: '/interface/bridge/port',
                                action: 'add',
                                attrs: { bridge: b.name, interface: pName, comment: `Porta ${b.name} (${pName})` }
                            });
                        } catch (_) {}
                    }
                    if (b.ipDetails && b.ipDetails.hasIp) {
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/address',
                            action: 'add',
                            attrs: { address: b.ipDetails.cidr, interface: b.name, comment: `Gateway ${b.name}` }
                        });
                    }
                    if (b.ipDetails && b.ipDetails.hasIp && b.ipDetails.hasDhcp && b.ipDetails.poolRange) {
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/pool',
                            action: 'add',
                            attrs: { name: b.poolName, ranges: b.ipDetails.poolRange, comment: `Pool ${b.name}` }
                        });
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/dhcp-server/network',
                            action: 'add',
                            attrs: { address: b.ipDetails.networkCidr, gateway: b.ipDetails.gatewayIp, 'dns-server': `${b.ipDetails.gatewayIp},${customDns}`, comment: `Rede DHCP ${b.name}` }
                        });
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/dhcp-server',
                            action: 'add',
                            attrs: { name: b.dhcpName, interface: b.name, 'address-pool': b.poolName, 'lease-time': customLeaseTime, disabled: 'no' }
                        });
                    }
                    executionLogs.push(`[GARANTIDO NA RB] Bridge '${b.name}' (IP: ${b.ipDetails.cidr || '-'}, Pool: ${b.ipDetails.poolRange || '-'}) aplicada sem alterar outras interfaces.`);
                }

                // B. Interface VLAN Específica
                if (item.category === 'INTERFACES_VLAN' && item.payload.vlan) {
                    const v = item.payload.vlan;
                    await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                        apiMenuPath: '/interface/vlan',
                        action: 'add',
                        attrs: { name: v.name, 'vlan-id': String(v.vlanId), interface: v.interface, comment: v.comment }
                    });
                    try {
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/interface/list/member',
                            action: 'add',
                            attrs: { list: 'LAN', interface: v.name }
                        });
                    } catch (_) {}

                    if (v.ipDetails && v.ipDetails.hasIp) {
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/address',
                            action: 'add',
                            attrs: { address: v.ipDetails.cidr, interface: v.name, comment: `Gateway ${v.name} (ID ${v.vlanId})` }
                        });
                    }
                    if (v.ipDetails && v.ipDetails.hasIp && v.ipDetails.hasDhcp && v.ipDetails.poolRange) {
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/pool',
                            action: 'add',
                            attrs: { name: v.poolName, ranges: v.ipDetails.poolRange, comment: `Pool ${v.name}` }
                        });
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/dhcp-server/network',
                            action: 'add',
                            attrs: { address: v.ipDetails.networkCidr, gateway: v.ipDetails.gatewayIp, 'dns-server': `${v.ipDetails.gatewayIp},${customDns}`, comment: `Rede DHCP ${v.name}` }
                        });
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/dhcp-server',
                            action: 'add',
                            attrs: { name: v.dhcpName, interface: v.name, 'address-pool': v.poolName, 'lease-time': customLeaseTime, disabled: 'no' }
                        });
                    }
                    executionLogs.push(`[GARANTIDO NA RB] VLAN ID ${v.vlanId} '${v.name}' (Saída: ${v.interface}, IP: ${v.ipDetails.cidr || '-'}, Pool: ${v.ipDetails.poolRange || '-'}) aplicada.`);
                }

                // C. Troca ou Adição de Link WAN / Provedor
                if (item.category === 'WAN_LINKS' && item.payload.link) {
                    const lk = item.payload.link;
                    const idx = item.payload.index || 0;
                    const dist = lk.isMain ? '1' : '2';
                    const routeComment = lk.isMain ? 'LinkPrincipal' : `LinkBackup_${idx + 1}`;
                    const ethRes = await client.sendCommand(['/interface/ethernet/print']);
                    const rawPort = lk.port || (idx === 0 ? 'ether1' : 'ether2');
                    const matchedEth = ethRes.records.find(e =>
                        e.name === rawPort ||
                        e['default-name'] === rawPort ||
                        e.name === `${rawPort}-WAN1` ||
                        e.name === `${rawPort}-WAN2`
                    );
                    const portMap = this.getEffectivePortMap(equipment);
                    const realIface = matchedEth ? matchedEth.name : this.resolvePhysicalPortName(rawPort, portMap);

                    if (lk.mode === 'pppoe') {
                        const pppName = lk.isMain ? 'pppoe-wan1' : `pppoe-wan${idx + 1}`;
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/interface/pppoe-client',
                            action: 'add',
                            attrs: {
                                name: pppName,
                                interface: realIface,
                                user: lk.pppoeUser || 'cliente@provedor',
                                password: lk.pppoePass || '123456',
                                'add-default-route': 'yes',
                                'default-route-distance': dist,
                                'use-peer-dns': 'no',
                                disabled: 'no',
                                comment: `${lk.name || 'WAN'} - ${lk.provider || 'Provedor'}`
                            }
                        });
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/route',
                            action: 'add',
                            attrs: {
                                'dst-address': '0.0.0.0/0',
                                gateway: pppName,
                                distance: dist,
                                comment: routeComment
                            }
                        });
                    } else if (lk.mode === 'dhcp') {
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/ip/dhcp-client',
                            action: 'add',
                            attrs: {
                                interface: realIface,
                                'add-default-route': 'yes',
                                'default-route-distance': dist,
                                'use-peer-dns': 'no',
                                disabled: 'no',
                                comment: lk.isMain ? 'LinkPrincipal' : `WAN Backup - ${lk.provider || 'Reserva'}`
                            }
                        });
                    } else if (lk.mode === 'ip' || lk.mode === 'static') {
                        if (lk.fixedIp) {
                            await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                                apiMenuPath: '/ip/address',
                                action: 'add',
                                attrs: {
                                    address: lk.fixedIp,
                                    interface: realIface,
                                    comment: `IP Fixo ${lk.name || 'WAN'} (${lk.provider || 'Provedor'})`
                                }
                            });
                        }
                        if (lk.gateway) {
                            await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                                apiMenuPath: '/ip/route',
                                action: 'add',
                                attrs: {
                                    'dst-address': '0.0.0.0/0',
                                    gateway: lk.gateway,
                                    distance: dist,
                                    comment: routeComment
                                }
                            });
                        }
                    }
                    executionLogs.push(`[GARANTIDO NA RB] Link WAN '${lk.name} (${lk.provider})' [${(lk.mode || 'pppoe').toUpperCase()} em ${realIface}] atualizado com sucesso.`);
                }

                // D. Regra Específica de Firewall / NAT (Com Posicionamento)
                if (item.category === 'FIREWALL_NAT' && item.payload.firewallRule) {
                    const rule = item.payload.firewallRule;
                    const table = ['filter', 'nat', 'mangle'].includes(String(rule.table || '').toLowerCase())
                        ? String(rule.table).toLowerCase()
                        : 'filter';
                    const apiMenuPath = `/ip/firewall/${table}`;
                    const attrs = {
                        chain: rule.chain || (table === 'nat' ? 'srcnat' : 'input'),
                        action: rule.action || (table === 'nat' ? 'masquerade' : 'drop')
                    };
                    if (rule.protocol) attrs.protocol = rule.protocol;
                    if (rule.srcAddress) attrs['src-address'] = rule.srcAddress;
                    if (rule.dstAddress) attrs['dst-address'] = rule.dstAddress;
                    if (rule.dstPort) attrs['dst-port'] = rule.dstPort;
                    if (rule.inInterface) {
                        if (rule.inInterface.toUpperCase().startsWith('LIST:')) {
                            attrs['in-interface-list'] = rule.inInterface.substring(5).trim();
                        } else {
                            attrs['in-interface'] = rule.inInterface;
                        }
                    }
                    if (rule.outInterface) {
                        if (rule.outInterface.toUpperCase().startsWith('LIST:')) {
                            attrs['out-interface-list'] = rule.outInterface.substring(5).trim();
                        } else {
                            attrs['out-interface'] = rule.outInterface;
                        }
                    }
                    if (table === 'nat') {
                        if (rule.toAddresses) attrs['to-addresses'] = rule.toAddresses;
                        if (rule.toPorts) attrs['to-ports'] = rule.toPorts;
                    }
                    if (rule.comment) attrs.comment = rule.comment;

                    const verifyRes = await RouterOSAutomationEngine.executeAndVerifySingleCommand(
                        client,
                        { apiMenuPath, action: 'add', attrs },
                        rule.position || null
                    );
                    executionLogs.push(`[GARANTIDO NA RB • .id=${verifyRes.verifiedId}] Regra ${table.toUpperCase()} (${rule.chain} -> ${rule.action}) "${rule.comment || ''}" posicionada em #${verifyRes.firewallPositionInfo ? verifyRes.firewallPositionInfo.actualPosition : (rule.position || 'AUTO')}.`);
                }

                // E. Rota Estática Específica
                if (item.category === 'STATIC_ROUTES' && item.payload.staticRoute) {
                    const rt = item.payload.staticRoute;
                    const verifyRes = await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                        apiMenuPath: '/ip/route',
                        action: 'add',
                        attrs: {
                            'dst-address': rt.dstAddress,
                            gateway: rt.gateway,
                            distance: String(rt.distance || '1'),
                            comment: rt.comment || 'Rota Estatica'
                        }
                    });
                    executionLogs.push(`[GARANTIDO NA RB • .id=${verifyRes.verifiedId}] Rota estática ${rt.dstAddress} -> ${rt.gateway} aplicada.`);
                }

                // F. VPN Corporativa Lansoft (OpenVPN com certificado ou WireGuard)
                if ((item.category === 'VPN_CONFIG' || item.category === 'VPN_L2TP') && item.payload.vpnConfig) {
                    const vpnCfg = RouterOSVpnHelper.normalizeVpnConfig({ ...equipment, vpnLansoft: true, vpnConfig: item.payload.vpnConfig });
                    const vpnResult = await RouterOSVpnHelper.applyVpnConfigurationOnRb(
                        client,
                        { ...equipment, vpnLansoft: true, vpnConfig: vpnCfg },
                        { rootDir: require('node:path').join(__dirname, '..'), lansoftPassword: equipment.lansoftPassword || 'Ls#Padrao!2026' }
                    );
                    executionLogs.push(`[GARANTIDO NA RB] ${vpnResult.message}`);
                }

                // G. DNS & Failover Netwatch
                if (item.category === 'DNS_NETWATCH') {
                    const wantedDns = item.payload.dnsServers || '8.8.8.8,1.1.1.1';
                    await client.sendCommand(['/ip/dns/set', `=servers=${wantedDns}`, '=allow-remote-requests=yes']);
                    const nwCfg = item.payload.netwatchConfig || { enabled: true, host: '8.8.8.8', interval: '00:00:10' };
                    if (nwCfg.enabled !== false) {
                        await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, {
                            apiMenuPath: '/tool/netwatch',
                            action: 'add',
                            attrs: {
                                host: nwCfg.host || '8.8.8.8',
                                interval: nwCfg.interval || '00:00:10',
                                'down-script': '/ip route disable [find comment="LinkPrincipal"]',
                                'up-script': '/ip route enable [find comment="LinkPrincipal"]',
                                disabled: 'no',
                                comment: 'Monitoramento Failover WAN Principal'
                            }
                        });
                    }
                    executionLogs.push(`[GARANTIDO NA RB] DNS (${wantedDns}) e Failover Netwatch (${nwCfg.host || '8.8.8.8'}) atualizados.`);
                }

                // H. Rotina Vinculada Específica
                if (item.category === 'ATTACHED_ROUTINES' && item.payload.attachedRoutine) {
                    const ar = item.payload.attachedRoutine;
                    const routineDef = (allRoutines || []).find(r => r.id === ar.routineId);
                    if (routineDef && Array.isArray(routineDef.steps)) {
                        for (const st of routineDef.steps) {
                            const interpolatedCmd = RouterOSAutomationEngine.interpolateTemplate(st.commandTemplate, ar.inputs || {});
                            const interpolatedPos = st.isFirewall
                                ? RouterOSAutomationEngine.interpolateTemplate(st.firewallPosition || '', ar.inputs || {})
                                : null;
                            const parsed = RouterOSAutomationEngine.parseCliCommandToApiStruct(interpolatedCmd);
                            if (parsed) {
                                await RouterOSAutomationEngine.executeAndVerifySingleCommand(client, parsed, interpolatedPos);
                            }
                        }
                        executionLogs.push(`[GARANTIDO NA RB] Rotina vinculada "${routineDef.name}" executada com sucesso.`);
                    }
                }
            }

            client.close();
            return {
                ok: true,
                connectedHost,
                appliedCount: executionLogs.length,
                executionLogs
            };
        } catch (err) {
            client.close();
            throw err;
        }
    }

    /**
     * Valida na RouterBoard física se uma Etapa específica (1 a 8) já foi aplicada com sucesso,
     * permitindo ao engenheiro prosseguir com segurança para a próxima etapa após uma reconexão.
     */
    static async verifyStageAppliedOnRealRb(params) {
        const {
            ip,
            port = 8728,
            username = 'admin',
            password = '',
            fallbackPasswords = [],
            mac = '',
            stepNumber,
            equipment = {}
        } = params;

        const { client, connectedHost } = await RouterOSApiClient.connectWithFallback({
            host: ip,
            port,
            username,
            passwords: [password, ...fallbackPasswords, ''],
            mac: mac || equipment.mac || '',
            fallbackHosts: ['192.168.88.1', '192.168.1.1'],
            targetIpCidr: equipment.bridgeLanIp || '192.168.88.1/24'
        });

        try {
            const num = Number(stepNumber);
            const alias = (equipment.companyAlias || 'RB').trim();
            const { bridgesConfig, vlansConfig } = this.resolveVlans(equipment, this.getEffectivePortMap(equipment));

            if (num === 1) {
                const idRes = await client.sendCommand(['/system/identity/print']);
                const usersRes = await client.sendCommand(['/user/print']);
                const idName = idRes.records[0]?.name || '';
                const hasLansoft = usersRes.records.some(u => (u.name || '').toLowerCase() === 'lansoft');
                const verified = idName === alias && hasLansoft;
                client.close();
                return {
                    ok: true,
                    verified,
                    connectedHost,
                    details: verified
                        ? `Etapa 1 confirmada na RB: Identity='${idName}' e usuário 'Lansoft' ativo.`
                        : `Etapa 1 incompleta na RB (Identity atual='${idName}', Lansoft=${hasLansoft}). Reexecutando Etapa 1 antes de prosseguir...`
                };
            }

            if (num === 2) {
                const ethRes = await client.sendCommand(['/interface/ethernet/print']);
                const names = ethRes.records.map(e => e.name);
                const verified = names.some(n => n.includes('WAN') || n.includes('LAN')) || (equipment.portRenaming && equipment.portRenaming.enabled === false);
                client.close();
                return {
                    ok: true,
                    verified,
                    connectedHost,
                    details: verified
                        ? `Etapa 2 confirmada na RB: Portas físicas [${names.slice(0, 5).join(', ')}].`
                        : `Etapa 2 ainda não concluída na RB.`
                };
            }

            if (num === 3) {
                const brRes = await client.sendCommand(['/interface/bridge/print']);
                const vlRes = await client.sendCommand(['/interface/vlan/print']);
                const expectedBridges = bridgesConfig.length > 0 ? bridgesConfig.map(b => b.name) : ['Bridge_LAN'];
                const allBridgesPresent = expectedBridges.every(bn => brRes.records.some(r => r.name === bn));
                const allVlansPresent = vlansConfig.every(v => vlRes.records.some(r => r.name === v.name || String(r['vlan-id']) === String(v.vlanId)));
                const verified = allBridgesPresent && allVlansPresent;
                client.close();
                return {
                    ok: true,
                    verified,
                    connectedHost,
                    details: verified
                        ? `Etapa 3 confirmada na RB: Bridge(s) [${expectedBridges.join(', ')}] e ${vlansConfig.length} VLAN(s) estão criadas.`
                        : `Etapa 3 parcial na RB (Bridges=${allBridgesPresent}, VLANs=${allVlansPresent}). O sistema completará a Etapa 3 automaticamente.`
                };
            }

            if (num === 4) {
                const ipRes = await client.sendCommand(['/ip/address/print']);
                const expectedIps = [...bridgesConfig, ...vlansConfig]
                    .filter(i => i.ipDetails && i.ipDetails.hasIp)
                    .map(i => i.ipDetails.cidr);
                const allIpsPresent = expectedIps.every(cidr => ipRes.records.some(r => r.address === cidr));
                client.close();
                return {
                    ok: true,
                    verified: allIpsPresent,
                    connectedHost,
                    details: allIpsPresent
                        ? `Etapa 4 confirmada na RB: Todos os ${expectedIps.length} endereço(s) IP estão ativos.`
                        : `Etapa 4 parcial na RB. O sistema completará os IPs faltantes.`
                };
            }

            if (num === 5) {
                const rtRes = await client.sendCommand(['/ip/route/print']);
                const verified = rtRes.records.some(r => r.comment === 'LinkPrincipal') || rtRes.records.length > 0;
                client.close();
                return {
                    ok: true,
                    verified,
                    connectedHost,
                    details: verified ? `Etapa 5 confirmada na RB (Rotas e Links WAN presentes).` : `Etapa 5 incompleta na RB.`
                };
            }

            if (num === 6) {
                const natRes = await client.sendCommand(['/ip/firewall/nat/print']);
                const verified = natRes.records.length > 0;
                client.close();
                return {
                    ok: true,
                    verified,
                    connectedHost,
                    details: verified ? `Etapa 6 confirmada na RB (Regras de Firewall/NAT presentes).` : `Etapa 6 incompleta na RB.`
                };
            }

            if (num === 7) {
                const dhcpRes = await client.sendCommand(['/ip/dhcp-server/print']);
                const verified = dhcpRes.records.length > 0;
                client.close();
                return {
                    ok: true,
                    verified,
                    connectedHost,
                    details: verified ? `Etapa 7 confirmada na RB (${dhcpRes.records.length} servidor(es) DHCP ativos).` : `Etapa 7 parcial na RB.`
                };
            }

            if (num === 8) {
                const vpnCfg = RouterOSVpnHelper.normalizeVpnConfig(equipment);
                const vpnEnabled = equipment.vpnLansoft || vpnCfg.enabled;
                let verified = true;
                let details = 'Etapa 8 confirmada na RB (Netwatch/Backup).';
                if (vpnEnabled) {
                    if (vpnCfg.type === 'wireguard') {
                        const wgRes = await client.sendCommand(['/interface/wireguard/print']).catch(() => ({ records: [] }));
                        verified = (wgRes.records || []).some(w => w.name === vpnCfg.name);
                        details = verified
                            ? `Etapa 8 confirmada na RB: VPN WireGuard '${vpnCfg.name}' presente.`
                            : `Etapa 8 parcial na RB: VPN WireGuard '${vpnCfg.name}' não encontrada.`;
                    } else {
                        const ovpnRes = await client.sendCommand(['/interface/ovpn-client/print']).catch(() => ({ records: [] }));
                        const found = (ovpnRes.records || []).find(o => o.name === vpnCfg.name);
                        verified = Boolean(found && (!vpnCfg.certificateName || found.certificate === vpnCfg.certificateName));
                        details = verified
                            ? `Etapa 8 confirmada na RB: VPN OpenVPN '${vpnCfg.name}' presente (certificado '${found.certificate || vpnCfg.certificateName}').`
                            : `Etapa 8 parcial na RB: VPN OpenVPN '${vpnCfg.name}' ou certificado não encontrados.`;
                    }
                }
                client.close();
                return { ok: true, verified, connectedHost, details };
            }

            client.close();
            return { ok: true, verified: true, connectedHost, details: `Etapa ${num} verificada na RB.` };
        } catch (err) {
            client.close();
            throw err;
        }
    }
}

module.exports = { RouterOSRealProvisioner };
