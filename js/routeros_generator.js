/**
 * @fileoverview Módulo 2: Motor Gerador de Scripts CLI MikroTik RouterOS (v6 & v7 Compatível).
 * Traduz o cadastro do equipamento em etapas estruturadas, script completo .rsc (importável via /import)
 * e pacote de provisionamento offline (script + instruções de execução manual) seguindo rigorosamente
 * as 8 etapas de engenharia definidas em passo_a_passo_config_rb.md e inicio.md.
 */

class RouterOSGenerator {
    static get VERSION() {
        return '5.0.0';
    }

    // =========================================================================
    // HELPERS DE SINTAXE ROUTEROS / SEGURANÇA DE STRINGS
    // =========================================================================

    /**
     * Escapa uma string para uso seguro dentro de aspas duplas em scripts RouterOS (.rsc).
     * Evita interpolação de variáveis ($), quebra por aspas e barras invertidas.
     */
    static escapeRosString(value) {
        return String(value === undefined || value === null ? '' : value)
            .replace(/\\/g, '\\\\')
            .replace(/"/g, '\\"')
            .replace(/\$/g, '\\$')
            .replace(/\r?\n/g, ' ');
    }

    /**
     * Sempre retorna a string entre aspas duplas escapadas.
     */
    static q(value) {
        return `"${this.escapeRosString(value)}"`;
    }

    /**
     * Retorna o valor "cru" quando seguro para CLI RouterOS ou entre aspas caso contenha
     * espaços, aspas, cifrão ou caracteres especiais.
     */
    static rosVal(value) {
        const s = String(value === undefined || value === null ? '' : value);
        if (/^[A-Za-z0-9_.:\/@+,%=-]+$/.test(s)) return s;
        return this.q(s);
    }

    static sanitizeFileToken(alias) {
        const token = String(alias || 'rb')
            .trim()
            .replace(/[^a-zA-Z0-9_-]+/g, '_')
            .replace(/^_+|_+$/g, '')
            .toLowerCase();
        return token || 'rb';
    }

    static sanitizeCertFolder(alias) {
        const clean = String(alias || 'equipamento')
            .trim()
            .replace(/[^a-zA-Z0-9._-]+/g, '_')
            .replace(/^_+|_+$/g, '');
        return clean || 'equipamento';
    }

    /**
     * Normaliza a configuração da VPN Corporativa Lansoft (OpenVPN com certificado ou WireGuard).
     */
    static normalizeVpnConfig(equipment = {}) {
        const raw = (equipment.vpnConfig && typeof equipment.vpnConfig === 'object') ? equipment.vpnConfig : {};
        const alias = String(equipment.companyAlias || 'rb').trim().toLowerCase().replace(/\s+/g, '-');
        const type = String(raw.type || 'openvpn').toLowerCase() === 'wireguard' ? 'wireguard' : 'openvpn';
        const hasExplicitType = Boolean(raw.type);
        let connectTo = String(raw.connectTo || '187.49.176.134').trim() || '187.49.176.134';
        if (!hasExplicitType && connectTo.toLowerCase() === 'vpn.lansoft.com.br') {
            connectTo = '187.49.176.134';
        }
        const certFileName = String(raw.certificateFileName || '').trim();
        return {
            enabled: equipment.vpnLansoft !== undefined ? Boolean(equipment.vpnLansoft) : (raw.enabled !== undefined ? Boolean(raw.enabled) : true),
            type,
            name: String(raw.name || (type === 'wireguard' ? 'wg-lansoft' : 'vpn-lansoft')).trim(),
            connectTo,
            port: String(raw.port || (type === 'wireguard' ? '51820' : '1195')).trim(),
            mode: ['ip', 'tap'].includes(String(raw.mode || '').toLowerCase()) ? String(raw.mode).toLowerCase() : 'ip',
            user: String(raw.user || 'ary').trim(),
            password: raw.password !== undefined ? String(raw.password) : '',
            profile: String(raw.profile || 'default').trim(),
            certificateFileName: certFileName,
            certificateFolder: String(raw.certificateFolder || this.sanitizeCertFolder(equipment.companyAlias || 'equipamento')).trim(),
            certificateName: String(raw.certificateName || (certFileName ? certFileName.replace(/\.[^.]+$/, '') : '')).trim(),
            certificatePassphrase: raw.certificatePassphrase !== undefined ? String(raw.certificatePassphrase) : '',
            verifyServerCertificate: Boolean(raw.verifyServerCertificate),
            auth: String(raw.auth || 'sha1').trim().toLowerCase(),
            cipher: String(raw.cipher || 'aes256').trim().toLowerCase(),
            usePeerDns: raw.usePeerDns !== undefined ? Boolean(raw.usePeerDns) : true,
            addDefaultRoute: Boolean(raw.addDefaultRoute),
            wgPrivateKey: String(raw.wgPrivateKey || '').trim(),
            wgAddress: String(raw.wgAddress || '').trim(),
            wgPeerPublicKey: String(raw.wgPeerPublicKey || '').trim(),
            wgPresharedKey: String(raw.wgPresharedKey || '').trim(),
            wgAllowedAddress: String(raw.wgAllowedAddress || '0.0.0.0/0').trim() || '0.0.0.0/0',
            wgPersistentKeepalive: String(raw.wgPersistentKeepalive || '25s').trim() || '25s',
            wgListenPort: String(raw.wgListenPort || '').trim()
        };
    }

    // =========================================================================
    // CIDR, PORTAS FÍSICAS E INTERFACES LÓGICAS
    // =========================================================================

    /**
     * Analisa um CIDR (ex: "192.168.1.1/24" ou "172.16.0.1/22") e calcula rede, gateway, máscara e faixa de pool DHCP.
     * @param {string} cidrStr
     * @param {boolean} isBridgeLan Se verdadeiro, restringe o pool a .6 até .199 conforme regra da Etapa 7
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

        if (rawPool === '-' || ['none', 'sem', 'off', 'nao', 'não'].includes(rawPool.toLowerCase())) {
            hasDhcp = false;
            poolRange = '';
        } else if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s*(?:-|ao)\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/i.test(rawPool)) {
            const parts = rawPool.split(/\s*(?:-|ao)\s*/i);
            poolRange = `${parts[0].trim()}-${parts[1].trim()}`;
        } else if (/^\d{1,3}\s*(?:-|ao|a)\s*\d{1,3}$/i.test(rawPool)) {
            const nums = rawPool.split(/\s*(?:-|ao|a)\s*/i).map(n => parseInt(n.trim(), 10));
            const sHost = Math.max(1, Math.min(254, nums[0] || 100));
            const eHost = Math.max(sHost, Math.min(254, nums[1] || 250));
            poolRange = `${octets[0]}.${octets[1]}.${octets[2]}.${sHost}-${octets[0]}.${octets[1]}.${octets[2]}.${eHost}`;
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
     * Mapa dos nomes físicos efetivos após a Etapa 2 (respeita a opção de renomeação do cadastro).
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
     * Resolve um nome de porta/link (ex: "ether1", "ether1-WAN1") para o nome físico efetivo.
     */
    static resolvePhysicalPortName(portStr, portMap) {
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
     * Converte a lista de portas (ex: "3,4,5", "3-5", "ether3, ether6") em nomes físicos efetivos,
     * levando em conta a nomenclatura configurada na Etapa 2.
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
        if (/^ether[1-5]$/i.test(raw)) {
            return this.resolvePhysicalPortName(raw, portMap);
        }
        if (/^\d+$/.test(raw)) return `ether${raw}`;
        return raw;
    }

    static resolveVlans(equipment, portMap = null) {
        const map = portMap || this.getEffectivePortMap(equipment);
        let rawList = Array.isArray(equipment.networkInterfaces)
            ? equipment.networkInterfaces
            : (window.DatabaseManager && window.DatabaseManager.normalizeNetworkInterfaces
                ? window.DatabaseManager.normalizeNetworkInterfaces(equipment)
                : []);

        const bridgesConfig = [];
        const vlansConfig = [];

        for (const item of rawList) {
            const isVlan = String(item.type || '').toLowerCase() === 'vlan';
            if (!isVlan) {
                const bName = String(item.name || (bridgesConfig.length === 0 ? 'Bridge_LAN' : `Bridge_${bridgesConfig.length + 1}`)).trim();
                const ipDetails = this.parseCidrDetails(item.ip || '192.168.1.1/24', bName === 'Bridge_LAN', item.dhcpPool);
                const portNames = this.parseBridgePortNames(item.ports !== undefined ? item.ports : '3,4,5', map);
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

        const bridgeLanDetails = bridgesConfig.length > 0
            ? bridgesConfig[0].ipDetails
            : this.parseCidrDetails(equipment.bridgeLanIp || '192.168.1.1/24', true, '6-199');

        for (const item of rawList) {
            const isVlan = String(item.type || '').toLowerCase() === 'vlan';
            if (isVlan) {
                const vid = String(item.vlanId || '10').trim();
                const vName = String(item.name || `vlan${vid}`).trim();
                const parentIface = this.resolveParentInterfaceName(item.parentInterface, bridgesConfig, map);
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

        return {
            bridgeLanDetails,
            bridgesConfig,
            vlansConfig
        };
    }

    // =========================================================================
    // FIREWALL: FORMATAÇÃO, PARSING DE ROTINAS E POSICIONAMENTO EXATO
    // =========================================================================

    static formatFirewallRuleCli(rule) {
        const table = ['filter', 'nat', 'mangle'].includes(String(rule.table || '').toLowerCase())
            ? String(rule.table).toLowerCase()
            : 'filter';
        const parts = [`/ip firewall ${table} add`];
        parts.push(`chain=${this.rosVal(rule.chain || (table === 'nat' ? 'srcnat' : 'input'))}`);
        if (rule.protocol) parts.push(`protocol=${this.rosVal(rule.protocol)}`);
        if (rule.srcAddress) parts.push(`src-address=${this.rosVal(rule.srcAddress)}`);
        if (rule.dstAddress) parts.push(`dst-address=${this.rosVal(rule.dstAddress)}`);
        if (rule.dstPort) parts.push(`dst-port=${this.rosVal(rule.dstPort)}`);
        if (rule.inInterface) {
            if (String(rule.inInterface).toUpperCase().startsWith('LIST:')) {
                parts.push(`in-interface-list=${this.rosVal(String(rule.inInterface).substring(5).trim())}`);
            } else {
                parts.push(`in-interface=${this.rosVal(rule.inInterface)}`);
            }
        }
        if (rule.outInterface) {
            if (String(rule.outInterface).toUpperCase().startsWith('LIST:')) {
                parts.push(`out-interface-list=${this.rosVal(String(rule.outInterface).substring(5).trim())}`);
            } else {
                parts.push(`out-interface=${this.rosVal(rule.outInterface)}`);
            }
        }
        parts.push(`action=${this.rosVal(rule.action || (table === 'nat' ? 'masquerade' : 'drop'))}`);
        if (table === 'nat') {
            if (rule.toAddresses) parts.push(`to-addresses=${this.rosVal(rule.toAddresses)}`);
            if (rule.toPorts) parts.push(`to-ports=${this.rosVal(rule.toPorts)}`);
        }
        if (rule.comment) parts.push(`comment=${this.q(rule.comment)}`);
        return parts.join(' ');
    }

    static interpolateTemplate(templateStr, inputValues = {}) {
        if (!templateStr || typeof templateStr !== 'string') return '';
        return templateStr.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (fullMatch, varName) => {
            if (Object.prototype.hasOwnProperty.call(inputValues, varName) && inputValues[varName] !== undefined && inputValues[varName] !== null) {
                return String(inputValues[varName]).trim();
            }
            return fullMatch;
        });
    }

    /**
     * Detecta se uma linha CLI de rotina é um "add" de Firewall/NAT/Mangle e retorna a tabela alvo.
     */
    static detectFirewallAddTable(cliLine) {
        const clean = String(cliLine || '').trim();
        if (!clean || clean.startsWith('#')) return null;
        const tokens = [];
        const regex = /([^\s"=]+="[^"]*"|"[^"]*"|[^\s]+)/g;
        let m;
        while ((m = regex.exec(clean)) !== null) tokens.push(m[1]);
        if (tokens.length === 0) return null;

        const pathTokens = [];
        let action = null;
        for (const tk of tokens) {
            if (tk.includes('=')) break;
            if (['add', 'set', 'remove', 'enable', 'disable', 'print', 'move'].includes(tk.toLowerCase())) {
                action = tk.toLowerCase();
                break;
            }
            pathTokens.push(tk);
        }
        if (action !== 'add') return null;
        const normalizedPath = ('/' + pathTokens.join('/').replace(/^\/+/, '').replace(/\/+/g, '/')).toLowerCase();
        const match = normalizedPath.match(/^\/ip\/firewall\/(filter|nat|mangle)$/);
        return match ? match[1] : null;
    }

    /**
     * Reordena as regras de uma tabela de firewall simulando exatamente a inserção/movimentação
     * sequencial do motor online: TOP/1 => início, N => posição N (1-based), BOTTOM/AUTO => fim.
     * Como o script é aplicado em RB recém-resetada (tabelas vazias), emitir nesta ordem garante
     * a posição final idêntica à execução online via API + /move.
     */
    static applyFirewallPositions(entries = []) {
        const ordered = [];
        for (const entry of entries) {
            const pos = String(entry.position || '').trim().toUpperCase();
            if (!pos || ['AUTO', 'DEFAULT', 'BOTTOM', 'FIM', 'END', 'LAST'].includes(pos)) {
                ordered.push(entry);
            } else if (['TOP', 'TOPO', 'INICIO', '0', '1'].includes(pos)) {
                ordered.splice(0, 0, entry);
            } else {
                const num = parseInt(pos, 10);
                if (!Number.isNaN(num) && num >= 1) {
                    ordered.splice(Math.min(num - 1, ordered.length), 0, entry);
                } else {
                    ordered.push(entry);
                }
            }
        }
        return ordered;
    }

    // =========================================================================
    // GERAÇÃO DO PLANO DE 8 ETAPAS + SCRIPT OFICIAL .RSC
    // =========================================================================

    static generateProvisioningPlan(equipment, credentials = {}, options = {}) {
        const alias = (equipment.companyAlias || 'RB-PADRAO').trim();
        const adminPass = credentials.adminPassword || equipment.password || 'Adm#Padrao!2026';
        const lansoftPass = credentials.lansoftPassword || equipment.lansoftPassword || 'Ls#Padrao!2026';
        const allRoutines = Array.isArray(options.allRoutines)
            ? options.allRoutines
            : (Array.isArray(credentials.allRoutines) ? credentials.allRoutines : []);
        const generatedAt = new Date();
        const generatedAtStr = generatedAt.toLocaleString('pt-BR');
        const fileToken = this.sanitizeFileToken(alias);
        const scriptFileName = `provisionamento_${fileToken}.rsc`;

        const portMap = this.getEffectivePortMap(equipment);
        const { bridgeLanDetails, bridgesConfig, vlansConfig } = this.resolveVlans(equipment, portMap);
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

        // Normaliza links WAN (Principal e Backup)
        const links = Array.isArray(equipment.links) && equipment.links.length > 0
            ? equipment.links
            : [
                { name: 'WAN 1', provider: 'Link Principal', bandwidth: '500M', port: 'ether1', mode: 'pppoe', pppoeUser: 'user@provedor', pppoePass: 'senha123', isMain: true },
                { name: 'WAN 2', provider: 'Link Backup', bandwidth: '300M', port: 'ether2', mode: 'dhcp', isMain: false }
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

        // -------------------------------------------------------------------------
        // ETAPA 1: Identidade e Segurança (pré-requisito: reset físico NO-DEFAULTS já executado)
        // -------------------------------------------------------------------------
        const step1Commands = [
            `# ==============================================================================`,
            `# ETAPA 1: IDENTIDADE E SEGURANCA (PRE-REQUISITO: RESET NO-DEFAULTS JA EXECUTADO)`,
            `# Reset fisico previo (executar no terminal ANTES de importar):`,
            `#   /system reset-configuration no-defaults=yes skip-backup=yes`,
            `# Senhas de 'admin' e 'Lansoft' ja registradas no cofre/TXT e Log ANTES da exportacao.`,
            `# ==============================================================================`,
            `/system identity set name=${this.q(alias)}`,
            `/user set [find name="admin"] password=${this.q(adminPass)} comment=${this.q('Administrador Padrao Provisionado')}`,
            `:if ([:len [/user find name="Lansoft"]] > 0) do={ /user set [find name="Lansoft"] password=${this.q(lansoftPass)} group=full comment=${this.q('Usuario Corporativo Lansoft')} } else={ /user add name="Lansoft" group=full password=${this.q(lansoftPass)} comment=${this.q('Usuario Corporativo Lansoft')} }`
        ];

        // -------------------------------------------------------------------------
        // ETAPA 2: Nomenclatura Física das Interfaces (Personalizável na Seção 5)
        // -------------------------------------------------------------------------
        const pr = (equipment.portRenaming && typeof equipment.portRenaming === 'object')
            ? equipment.portRenaming
            : { enabled: true, ether1: 'ether1-WAN1', ether2: 'ether2-WAN2', ether3: 'ether3-LAN', ether4: 'ether4-LAN', ether5: 'ether5-LAN' };

        const step2Commands = [
            `# ==============================================================================`,
            `# ETAPA 2: NOMENCLATURA FISICA DAS INTERFACES`,
            `# ==============================================================================`
        ];
        if (pr.enabled !== false) {
            const renameSpecs = [
                { def: 'ether1', newName: portMap.ether1, comment: `Link Principal (${mainLink.provider || 'WAN1'} - ${mainLink.bandwidth || 'N/I'})` },
                { def: 'ether2', newName: portMap.ether2, comment: `Link Backup ou Reserva (${backupLink1.provider || 'WAN2'} - ${backupLink1.bandwidth || 'N/I'})` },
                { def: 'ether3', newName: portMap.ether3, comment: 'Rede Local' },
                { def: 'ether4', newName: portMap.ether4, comment: 'Rede Local' },
                { def: 'ether5', newName: portMap.ether5, comment: 'Rede Local' }
            ];
            for (const spec of renameSpecs) {
                // Guarda para modelos com menos portas físicas que ether5
                step2Commands.push(
                    `:if ([:len [/interface ethernet find default-name=${spec.def}]] > 0) do={ /interface ethernet set [find default-name=${spec.def}] name=${this.q(spec.newName)} comment=${this.q(spec.comment)} }`
                );
            }
        } else {
            step2Commands.push(`# Renomeacao de portas fisicas desativada nas opcoes do equipamento`);
        }

        // -------------------------------------------------------------------------
        // ETAPA 3: Camada 2: Bridges, Portas e VLANs
        // -------------------------------------------------------------------------
        const step3Commands = [
            `# ==============================================================================`,
            `# ETAPA 3: CAMADA 2 - BRIDGES, PORTAS E VLANS`,
            `# ==============================================================================`
        ];
        for (const b of effectiveBridges) {
            step3Commands.push(
                `/interface bridge add name=${this.rosVal(b.name)} protocol-mode=rstp comment=${this.q(b.comment)}`
            );
            for (const p of b.portNames) {
                step3Commands.push(
                    `:if ([:len [/interface ethernet find name=${this.q(p)}]] > 0) do={ /interface bridge port add bridge=${this.rosVal(b.name)} interface=${this.rosVal(p)} comment=${this.q(`Porta ${b.name} (${p})`)} }`
                );
            }
        }
        for (const v of vlansConfig) {
            step3Commands.push(
                `/interface vlan add name=${this.rosVal(v.name)} vlan-id=${this.rosVal(v.vlanId)} interface=${this.rosVal(v.interface)} comment=${this.q(v.comment)}`
            );
        }

        // -------------------------------------------------------------------------
        // ETAPA 4: Camada 3: Endereçamento IP
        // -------------------------------------------------------------------------
        const step4Commands = [
            `# ==============================================================================`,
            `# ETAPA 4: CAMADA 3 - ENDERECAMENTO IP (INTERFACES LOGICAS)`,
            `# ==============================================================================`
        ];
        for (const b of effectiveBridges.filter(b => b.ipDetails && b.ipDetails.hasIp)) {
            step4Commands.push(
                `/ip address add address=${this.rosVal(b.ipDetails.cidr)} interface=${this.rosVal(b.name)} comment=${this.q(`Gateway ${b.name}`)}`
            );
        }
        for (const v of vlansConfig.filter(v => v.ipDetails && v.ipDetails.hasIp)) {
            step4Commands.push(
                `/ip address add address=${this.rosVal(v.ipDetails.cidr)} interface=${this.rosVal(v.name)} comment=${this.q(`Gateway ${v.name} (ID ${v.vlanId})`)}`
            );
        }

        // -------------------------------------------------------------------------
        // ETAPA 5: Links de Internet (WAN) e Rotas
        // -------------------------------------------------------------------------
        const step5Commands = [
            `# ==============================================================================`,
            `# ETAPA 5: LINKS DE INTERNET (WAN), DNS E ROTAS`,
            `# ==============================================================================`
        ];

        // WAN 1 (Principal)
        if (mainLink.mode === 'pppoe' || !mainLink.mode) {
            step5Commands.push(
                `# WAN 1 (Principal) via PPPoE Client na porta ${mainPort}`,
                `/interface pppoe-client add name=${this.rosVal('pppoe-wan1')} interface=${this.rosVal(mainPort)} user=${this.q(mainLink.pppoeUser || 'usuario@provedor')} password=${this.q(mainLink.pppoePass || 'senha')} add-default-route=yes default-route-distance=1 use-peer-dns=no disabled=no comment=${this.q(`WAN1 - ${mainLink.provider || 'Link Principal'}`)}`,
                `/ip route add dst-address=0.0.0.0/0 gateway=${this.rosVal('pppoe-wan1')} distance=1 comment=${this.q('LinkPrincipal')}`
            );
        } else if (mainLink.mode === 'dhcp') {
            step5Commands.push(
                `# WAN 1 (Principal) via DHCP Client na porta ${mainPort} (Distancia 1)`,
                `/ip dhcp-client add interface=${this.rosVal(mainPort)} add-default-route=yes default-route-distance=1 use-peer-dns=no disabled=no comment=${this.q('LinkPrincipal')}`
            );
        } else if (mainLink.mode === 'ip' || mainLink.mode === 'static') {
            const fixedIp = mainLink.fixedIp || '200.100.50.2/30';
            const gw = mainLink.gateway || '200.100.50.1';
            step5Commands.push(
                `# WAN 1 (Principal) via IP Estatico na porta ${mainPort}`,
                `/ip address add address=${this.rosVal(fixedIp)} interface=${this.rosVal(mainPort)} comment=${this.q(`IP Fixo WAN1 (${mainLink.provider || 'Principal'})`)}`,
                `/ip route add dst-address=0.0.0.0/0 gateway=${this.rosVal(gw)} distance=1 comment=${this.q('LinkPrincipal')}`
            );
        }

        // WAN 2 (Backup) - respeita o modo cadastrado (DHCP, PPPoE ou IP Estático)
        if (backupLink1.mode === 'dhcp' || !backupLink1.mode) {
            step5Commands.push(
                `# WAN 2 (Backup) via DHCP Client na porta ${backupPort} (Distancia 2)`,
                `/ip dhcp-client add interface=${this.rosVal(backupPort)} add-default-route=yes default-route-distance=2 use-peer-dns=no disabled=no comment=${this.q(`WAN2 Backup - ${backupLink1.provider || 'Reserva'}`)}`
            );
        } else if (backupLink1.mode === 'pppoe') {
            step5Commands.push(
                `# WAN 2 (Backup) via PPPoE Client na porta ${backupPort} (Distancia 2)`,
                `/interface pppoe-client add name=${this.rosVal('pppoe-wan2')} interface=${this.rosVal(backupPort)} user=${this.q(backupLink1.pppoeUser || 'backup@provedor')} password=${this.q(backupLink1.pppoePass || 'senha')} add-default-route=yes default-route-distance=2 use-peer-dns=no disabled=no comment=${this.q(`WAN2 Backup - ${backupLink1.provider || 'Reserva'}`)}`
            );
        } else if (backupLink1.mode === 'ip' || backupLink1.mode === 'static') {
            const fixedIp2 = backupLink1.fixedIp || '198.51.100.2/30';
            const gw2 = backupLink1.gateway || '198.51.100.1';
            step5Commands.push(
                `# WAN 2 (Backup) via IP Estatico na porta ${backupPort} (Distancia 2)`,
                `/ip address add address=${this.rosVal(fixedIp2)} interface=${this.rosVal(backupPort)} comment=${this.q(`IP Fixo WAN2 (${backupLink1.provider || 'Backup'})`)}`,
                `/ip route add dst-address=0.0.0.0/0 gateway=${this.rosVal(gw2)} distance=2 comment=${this.q('LinkBackup')}`
            );
        }

        const customDns = String(equipment.dnsServers || '8.8.8.8,1.1.1.1').trim() || '8.8.8.8,1.1.1.1';
        step5Commands.push(`/ip dns set servers=${this.rosVal(customDns)} allow-remote-requests=yes`);

        const staticRoutes = Array.isArray(equipment.staticRoutes) ? equipment.staticRoutes : [];
        for (const rt of staticRoutes) {
            if (rt.dstAddress && rt.gateway) {
                step5Commands.push(
                    `/ip route add dst-address=${this.rosVal(rt.dstAddress)} gateway=${this.rosVal(rt.gateway)} distance=${this.rosVal(rt.distance || '1')} comment=${this.q(rt.comment || 'Rota Estatica')}`
                );
            }
        }

        // -------------------------------------------------------------------------
        // ETAPA 6: Interface Lists, Firewall com Posição Exata e Rotinas Vinculadas
        // -------------------------------------------------------------------------
        const fwRules = Array.isArray(equipment.firewallRules) && equipment.firewallRules.length > 0
            ? equipment.firewallRules
            : [
                { table: 'nat', chain: 'srcnat', action: 'masquerade', outInterface: 'LIST:WAN', position: 'TOP', comment: 'NAT Masquerade Lista WAN' },
                { table: 'filter', chain: 'input', action: 'drop', protocol: 'udp', dstPort: '53', inInterface: 'LIST:WAN', position: '1', comment: 'Bloqueio DNS UDP vindo da WAN (Prevencao DNS Amplification)' },
                { table: 'filter', chain: 'input', action: 'drop', protocol: 'tcp', dstPort: '53', inInterface: 'LIST:WAN', position: '2', comment: 'Bloqueio DNS TCP vindo da WAN (Prevencao DNS Amplification)' }
            ];

        const firewallByTable = { filter: [], nat: [], mangle: [] };
        for (const rule of fwRules) {
            const table = ['filter', 'nat', 'mangle'].includes(String(rule.table || '').toLowerCase())
                ? String(rule.table).toLowerCase()
                : 'filter';
            firewallByTable[table].push({
                table,
                position: rule.position,
                comment: rule.comment || '',
                line: this.formatFirewallRuleCli(rule),
                source: 'EQUIPAMENTO'
            });
        }

        // Rotinas vinculadas (attachedRoutines): interpola inputs e separa comandos de firewall
        const routineNonFirewallLines = [];
        const attachedRoutines = Array.isArray(equipment.attachedRoutines) ? equipment.attachedRoutines : [];
        for (const ar of attachedRoutines) {
            const routineDef = allRoutines.find(r => String(r.id) === String(ar.routineId));
            if (!routineDef || !Array.isArray(routineDef.steps)) continue;
            routineNonFirewallLines.push(`# --- Rotina Vinculada: ${routineDef.name || ar.routineName || ar.routineId} ---`);
            for (const st of routineDef.steps) {
                const interpolatedCmd = this.interpolateTemplate(st.commandTemplate, ar.inputs || {}).replace(/\r?\n/g, ' ').trim();
                if (!interpolatedCmd || interpolatedCmd.startsWith('#')) continue;
                const interpolatedPos = (st.isFirewall || this.detectFirewallAddTable(interpolatedCmd))
                    ? this.interpolateTemplate(st.firewallPosition || '', ar.inputs || {}).trim()
                    : '';
                const fwTable = this.detectFirewallAddTable(interpolatedCmd);
                if (fwTable) {
                    firewallByTable[fwTable].push({
                        table: fwTable,
                        position: interpolatedPos,
                        comment: st.name || '',
                        line: interpolatedCmd,
                        source: 'ROTINA'
                    });
                } else {
                    routineNonFirewallLines.push(interpolatedCmd);
                }
            }
        }

        const step6Commands = [
            `# ==============================================================================`,
            `# ETAPA 6: INTERFACE LISTS E REGRAS DE FIREWALL / NAT DECLARATIVAS (POSICAO EXATA)`,
            `# ==============================================================================`,
            `/interface list add name=${this.rosVal('WAN')} comment=${this.q('Interfaces WAN')}`,
            `/interface list add name=${this.rosVal('LAN')} comment=${this.q('Interfaces LAN')}`
        ];

        // Membros WAN: interfaces lógicas PPPoE criadas + portas físicas dos links
        const wanMembers = [];
        const addUnique = (arr, item) => {
            if (!item) return;
            const norm = String(item).toLowerCase();
            if (!arr.some(x => String(x).toLowerCase() === norm)) arr.push(item);
        };
        if ((mainLink.mode === 'pppoe' || !mainLink.mode)) addUnique(wanMembers, 'pppoe-wan1');
        addUnique(wanMembers, mainPort);
        if (backupLink1.mode === 'pppoe') addUnique(wanMembers, 'pppoe-wan2');
        addUnique(wanMembers, backupPort);
        for (const wIf of wanMembers) {
            step6Commands.push(
                `:if ([:len [/interface find name=${this.q(wIf)}]] > 0) do={ /interface list member add list=${this.rosVal('WAN')} interface=${this.rosVal(wIf)} comment=${this.q(`Membro WAN ${wIf}`)} }`
            );
        }

        // Membros LAN: Bridges + VLANs + portas físicas locais (ether3..ether10) exceto WANs
        const lanMembers = [];
        const wanPhysSet = new Set([mainPort, backupPort].map(x => String(x).toLowerCase()));
        for (const b of effectiveBridges) addUnique(lanMembers, b.name);
        for (const v of vlansConfig) addUnique(lanMembers, v.name);
        for (let n = 3; n <= 10; n++) {
            const pName = n <= 5 ? portMap[`ether${n}`] : `ether${n}`;
            if (pName && !wanPhysSet.has(String(pName).toLowerCase())) addUnique(lanMembers, pName);
        }
        for (const b of effectiveBridges) {
            for (const p of b.portNames) {
                if (!wanPhysSet.has(String(p).toLowerCase())) addUnique(lanMembers, p);
            }
        }
        for (const lIf of lanMembers) {
            step6Commands.push(
                `:if ([:len [/interface find name=${this.q(lIf)}]] > 0) do={ /interface list member add list=${this.rosVal('LAN')} interface=${this.rosVal(lIf)} comment=${this.q(`Membro LAN ${lIf}`)} }`
            );
        }

        // Regras de Firewall emitidas na ordem final exata (posições TOP / 1..N / BOTTOM)
        for (const table of ['filter', 'nat', 'mangle']) {
            const ordered = this.applyFirewallPositions(firewallByTable[table]);
            if (ordered.length === 0) continue;
            step6Commands.push(`# --- Tabela /ip firewall ${table} (ordem final = posicoes configuradas) ---`);
            for (const entry of ordered) {
                step6Commands.push(`# Posicao: ${entry.position || 'AUTO'} | Origem: ${entry.source}${entry.comment ? ` | ${entry.comment}` : ''}`);
                step6Commands.push(entry.line);
            }
        }

        if (routineNonFirewallLines.length > 0) {
            step6Commands.push(...routineNonFirewallLines);
        }

        // -------------------------------------------------------------------------
        // ETAPA 7: DHCP Server
        // -------------------------------------------------------------------------
        const allDhcpTargets = [...effectiveBridges, ...vlansConfig].filter(
            item => item.ipDetails && item.ipDetails.hasIp && item.ipDetails.hasDhcp && item.ipDetails.poolRange
        );
        const primaryDnsIp = customDns.split(',')[0].trim() || '8.8.8.8';
        const customLeaseTime = String(equipment.dhcpLeaseTime || '08:00:00').trim() || '08:00:00';

        const step7Commands = [
            `# ==============================================================================`,
            `# ETAPA 7: SERVIDORES DHCP E POOLS DE IP`,
            `# Interfaces com Pool '-' ficam sem DHCP Server conforme configuracao`,
            `# ==============================================================================`
        ];
        for (const item of allDhcpTargets) {
            step7Commands.push(
                `/ip pool add name=${this.rosVal(item.poolName)} ranges=${this.rosVal(item.ipDetails.poolRange)} comment=${this.q(`Pool ${item.name}`)}`,
                `/ip dhcp-server network add address=${this.rosVal(item.ipDetails.networkCidr)} gateway=${this.rosVal(item.ipDetails.gatewayIp)} dns-server=${this.rosVal(`${item.ipDetails.gatewayIp},${primaryDnsIp}`)} comment=${this.q(`Rede DHCP ${item.name}`)}`,
                `/ip dhcp-server add name=${this.rosVal(item.dhcpName)} interface=${this.rosVal(item.name)} address-pool=${this.rosVal(item.poolName)} lease-time=${this.rosVal(customLeaseTime)} disabled=no`
            );
        }

        // -------------------------------------------------------------------------
        // ETAPA 8: Failover (Netwatch), VPN Corporativa Lansoft (OpenVPN/WireGuard) e Backup Final
        // -------------------------------------------------------------------------
        const step8Commands = [
            `# ==============================================================================`,
            `# ETAPA 8: FAILOVER AUTOMATICO (NETWATCH), VPN CORPORATIVA LANSOFT E BACKUP FINAL`,
            `# ==============================================================================`
        ];

        const vpnCfg = this.normalizeVpnConfig(equipment);
        const vpnEnabled = Boolean(equipment.vpnLansoft || vpnCfg.enabled);
        if (vpnEnabled && vpnCfg.type === 'openvpn') {
            step8Commands.push(`# VPN Corporativa Lansoft - OpenVPN (certificado + ovpn-client)`);
            const certFileName = vpnCfg.certificateFileName;
            const certName = vpnCfg.certificateName || (certFileName ? certFileName.replace(/\.[^.]+$/, '') : '');
            if (certFileName) {
                step8Commands.push(`# PRE-REQUISITO OPENVPN: enviar o arquivo de certificado "${certFileName}" para Files da RB antes do /import`);
                const passPart = vpnCfg.certificatePassphrase ? ` passphrase=${this.q(vpnCfg.certificatePassphrase)}` : '';
                step8Commands.push(`/certificate import file-name=${this.q(certFileName)}${passPart}`);
                const baseCert = certFileName.replace(/\.[^.]+$/, '');
                step8Commands.push(`:if ([:len [/certificate find name=${this.q(certName)}]] = 0) do={ /certificate set [find name~${this.q(baseCert)}] name=${this.q(certName)} }`);
            }
            step8Commands.push(
                `/interface ovpn-client add name=${this.rosVal(vpnCfg.name)} connect-to=${this.rosVal(vpnCfg.connectTo)} port=${this.rosVal(vpnCfg.port)} mode=${this.rosVal(vpnCfg.mode)} user=${this.q(vpnCfg.user)} password=${this.q(vpnCfg.password)} profile=${this.rosVal(vpnCfg.profile)} certificate=${this.rosVal(certName)} verify-server-certificate=${vpnCfg.verifyServerCertificate ? 'yes' : 'no'} auth=${this.rosVal(vpnCfg.auth)} cipher=${this.rosVal(vpnCfg.cipher)} use-peer-dns=${vpnCfg.usePeerDns ? 'yes' : 'no'} add-default-route=${vpnCfg.addDefaultRoute ? 'yes' : 'no'} disabled=no comment=${this.q('VPN Corporativa Lansoft (OpenVPN)')}`
            );
        } else if (vpnEnabled && vpnCfg.type === 'wireguard') {
            step8Commands.push(
                `# VPN Corporativa Lansoft - WireGuard (requer RouterOS v7)`,
                `/interface wireguard add name=${this.rosVal(vpnCfg.name)} private-key=${this.q(vpnCfg.wgPrivateKey)}${vpnCfg.wgListenPort ? ` listen-port=${this.rosVal(vpnCfg.wgListenPort)}` : ''} disabled=no comment=${this.q('VPN Corporativa Lansoft (WireGuard)')}`,
                `/ip address add address=${this.rosVal(vpnCfg.wgAddress)} interface=${this.rosVal(vpnCfg.name)} comment=${this.q('Endereco VPN WireGuard Lansoft')}`,
                `/interface wireguard peers add interface=${this.rosVal(vpnCfg.name)} public-key=${this.q(vpnCfg.wgPeerPublicKey)}${vpnCfg.wgPresharedKey ? ` preshared-key=${this.q(vpnCfg.wgPresharedKey)}` : ''} endpoint-address=${this.rosVal(vpnCfg.connectTo)} endpoint-port=${this.rosVal(vpnCfg.port)} allowed-address=${this.rosVal(vpnCfg.wgAllowedAddress)} persistent-keepalive=${this.rosVal(vpnCfg.wgPersistentKeepalive)} disabled=no comment=${this.q('Peer Lansoft WireGuard')}`
            );
        }

        const nwCfg = (equipment.netwatchConfig && typeof equipment.netwatchConfig === 'object')
            ? equipment.netwatchConfig
            : { enabled: true, host: '8.8.8.8', interval: '00:00:10', timeout: '1s' };

        if (nwCfg.enabled !== false) {
            const downCmd = nwCfg.downScript || '/ip route disable [find comment="LinkPrincipal"]';
            const upCmd = nwCfg.upScript || '/ip route enable [find comment="LinkPrincipal"]';
            step8Commands.push(
                `/tool netwatch add host=${this.rosVal(nwCfg.host || '8.8.8.8')} interval=${this.rosVal(nwCfg.interval || '00:00:10')} timeout=${this.rosVal(nwCfg.timeout || '1s')} down-script=${this.q(downCmd)} up-script=${this.q(upCmd)} comment=${this.q('Monitoramento Failover WAN Principal')}`
            );
        }
        step8Commands.push(`/system backup save name=${this.rosVal('provisionamento_concluido')}`);

        const ipSummaryList = [...effectiveBridges, ...vlansConfig]
            .filter(i => i.ipDetails && i.ipDetails.hasIp)
            .map(i => `${i.name} (${i.ipDetails.cidr})`)
            .join(', ');

        const dhcpSummaryList = allDhcpTargets
            .map(i => `${i.name} [${i.ipDetails.poolRange}]`)
            .join(', ') || 'Nenhum DHCP Server (Pools definidos como -)';

        const stages = [
            {
                stepNumber: 1,
                code: 'ETAPA_1_IDENTIDADE_SEGURANCA',
                title: '1. Identidade e Senhas Seguras (admin & Lansoft)',
                description: 'Aplica System Identity e define as senhas seguras previamente salvas no cofre/TXT (reset no-defaults executado como pré-requisito).',
                commands: step1Commands
            },
            {
                stepNumber: 2,
                code: 'ETAPA_2_NOMENCLATURA_INTERFACES',
                title: '2. Nomenclatura Física das Interfaces',
                description: 'Renomeia as portas físicas conforme o cadastro (ether1-WAN1, ether2-WAN2, ether3..ether5-LAN) e comentários.',
                commands: step2Commands
            },
            {
                stepNumber: 3,
                code: 'ETAPA_3_CAMADA2_BRIDGE_VLANS',
                title: '3. Camada 2: Bridges, Portas e VLANs Associadas',
                description: `Configura Bridge(s) (${effectiveBridges.map(b => b.name).join(', ')}) e VLAN(s) (${vlansConfig.map(v => `${v.name}->${v.interface}`).join(', ') || 'nenhuma'}).`,
                commands: step3Commands
            },
            {
                stepNumber: 4,
                code: 'ETAPA_4_CAMADA3_ENDERECAMENTO_IP',
                title: '4. Camada 3: Endereçamento IP Lógico',
                description: `Atribui IPs nas interfaces configuradas: ${ipSummaryList || 'nenhum IP'}.`,
                commands: step4Commands
            },
            {
                stepNumber: 5,
                code: 'ETAPA_5_WAN_LINKS_ROTAS',
                title: '5. Links de Internet (WAN), DNS e Rotas',
                description: 'Configura WAN1 Principal (distância 1, comentário LinkPrincipal), WAN2 Backup (distância 2), DNS e rotas estáticas.',
                commands: step5Commands
            },
            {
                stepNumber: 6,
                code: 'ETAPA_6_INTERFACE_LISTS_FIREWALL',
                title: '6. Interface Lists, Firewall/NAT Declarativo e Rotinas Vinculadas',
                description: 'Cria listas WAN/LAN e aplica as regras de Firewall/NAT/Mangle nas posições exatas configuradas.',
                commands: step6Commands
            },
            {
                stepNumber: 7,
                code: 'ETAPA_7_DHCP_SERVERS',
                title: '7. Servidores DHCP e Pools por Interface',
                description: `Configura DHCP para: ${dhcpSummaryList}.`,
                commands: step7Commands
            },
            {
                stepNumber: 8,
                code: 'ETAPA_8_FAILOVER_NETWATCH_BACKUP',
                title: '8. Failover (Netwatch), VPN Corporativa Lansoft (OpenVPN/WireGuard) e Backup Final',
                description: 'Configura VPN Corporativa Lansoft (OpenVPN com certificado ou WireGuard), monitoramento Netwatch e salva backup provisionamento_concluido.backup.',
                commands: step8Commands
            }
        ];

        const certHeaderLines = [];
        if (vpnEnabled && vpnCfg.type === 'openvpn' && vpnCfg.certificateFileName) {
            certHeaderLines.push(`# OPENVPN: envie tambem o certificado "${vpnCfg.certificateFileName}" para Files da RB antes do /import.`);
            certHeaderLines.push(`# Certificado sera importado como "${vpnCfg.certificateName || vpnCfg.certificateFileName.replace(/\.[^.]+$/, '')}" e usado no /interface ovpn-client.`);
        }

        const fullScript = [
            `# ==============================================================================`,
            `# SCRIPT OFICIAL DE PROVISIONAMENTO MIKROTIK ROUTEROS - PADRAO CORPORATIVO TI`,
            `# Gerador: NetAdmin RB Pro v${this.VERSION} | Modo: OFFLINE (/import manual)`,
            `# Empresa: ${equipment.companyName || 'N/I'} | Alias (Identity): ${alias}`,
            `# Endereco IP Alvo: ${equipment.ip || '0.0.0.0'} | MAC: ${equipment.mac || 'N/I'}`,
            `# Gerado em: ${generatedAtStr}`,
            `# ==============================================================================`,
            `# PRE-REQUISITO OBRIGATORIO (execute no terminal da RB ANTES de importar):`,
            `#   /system reset-configuration no-defaults=yes skip-backup=yes`,
            `# Depois do reboot, envie este arquivo via WinBox > Files e execute:`,
            `#   /import file-name=${scriptFileName}`,
            ...certHeaderLines,
            `# O comando de reset NAO esta incluido neste arquivo para nao interromper a importacao.`,
            `# ==============================================================================`,
            ``,
            ...stages.flatMap(s => [...s.commands, ``])
        ].join('\n');

        return {
            equipmentId: equipment.id,
            alias,
            equipmentName: equipment.companyName || '',
            adminPassword: adminPass,
            lansoftPassword: lansoftPass,
            bridgeLanDetails,
            bridgesConfig: effectiveBridges,
            vlansConfig,
            portMap,
            mainPort,
            backupPort,
            dnsServers: customDns,
            dhcpLeaseTime: customLeaseTime,
            dhcpTargets: allDhcpTargets,
            firewallRules: fwRules,
            attachedRoutinesCount: attachedRoutines.length,
            vpnConfig: vpnCfg,
            vpnEnabled,
            generatedAt,
            generatedAtStr,
            scriptFileName,
            stages,
            fullScript
        };
    }

    // =========================================================================
    // PACOTE DE PROVISIONAMENTO OFFLINE: SCRIPT .RSC + INSTRUÇÕES MANUAIS
    // =========================================================================

    static buildOfflineInstructions(plan, equipment) {
        const scriptName = plan.scriptFileName;
        const resetCmd = '/system reset-configuration no-defaults=yes skip-backup=yes';
        const importCmd = `/import file-name=${scriptName}`;
        const bridgeIp = plan.bridgeLanDetails && plan.bridgeLanDetails.cidr ? plan.bridgeLanDetails.cidr : (equipment.bridgeLanIp || '192.168.1.1/24');
        const bridgeGw = plan.bridgeLanDetails && plan.bridgeLanDetails.gatewayIp ? plan.bridgeLanDetails.gatewayIp : String(bridgeIp).split('/')[0];

        const lines = [];
        lines.push(`# Instrucoes de Provisionamento Offline — ${plan.alias}`);
        lines.push('');
        lines.push(`- **Empresa:** ${equipment.companyName || 'N/I'}`);
        lines.push(`- **Alias / System Identity:** ${plan.alias}`);
        lines.push(`- **IP alvo cadastrado:** ${equipment.ip || '0.0.0.0'} | **MAC:** ${equipment.mac || 'N/I'}`);
        lines.push(`- **Script gerado:** \`${scriptName}\``);
        lines.push(`- **Gerado em:** ${plan.generatedAtStr} (NetAdmin RB Pro v${this.VERSION})`);
        lines.push('');
        lines.push('> **ATENCAO DE SEGURANCA:** este script contem as senhas dos usuarios `admin` e `Lansoft`. As mesmas ja foram gravadas em `data/senhas_provisionadas.txt`, no cofre SQLite e no log ANTES da exportacao. Nao compartilhe o arquivo .rsc.');
        lines.push('');
        lines.push('## 1. Credenciais que serao aplicadas na RB');
        lines.push('');
        lines.push('| Usuario | Senha | Observacao |');
        lines.push('| :--- | :--- | :--- |');
        lines.push(`| \`admin\` | \`${plan.adminPassword}\` | Administrador padrao provisionado |`);
        lines.push(`| \`Lansoft\` | \`${plan.lansoftPassword}\` | Usuario corporativo (grupo full) |`);
        if (plan.vpnEnabled && plan.vpnConfig) {
            if (plan.vpnConfig.type === 'wireguard') {
                lines.push(`| VPN WireGuard (\`${plan.vpnConfig.name}\`) | Endpoint \`${plan.vpnConfig.connectTo}:${plan.vpnConfig.port}\` | IP da interface \`${plan.vpnConfig.wgAddress || 'N/I'}\` (requer RouterOS v7) |`);
            } else {
                lines.push(`| VPN OpenVPN (\`${plan.vpnConfig.name}\`) | \`${plan.vpnConfig.connectTo}:${plan.vpnConfig.port}\` | User \`${plan.vpnConfig.user}\` • Certificado \`${plan.vpnConfig.certificateName || plan.vpnConfig.certificateFileName || 'N/I'}\` |`);
            }
        }
        lines.push('');
        lines.push('## 2. Resumo da configuracao que sera replicada (8 Etapas Oficiais)');
        lines.push('');
        lines.push('1. **Identidade e Seguranca:** System Identity e usuarios `admin` e `Lansoft`.');
        lines.push(`2. **Nomenclatura Fisica:** renomeacao conforme cadastro (${Object.entries(plan.portMap).map(([k, v]) => `${k}->${v}`).join(', ')}).`);
        lines.push(`3. **Camada 2:** Bridge(s): ${plan.bridgesConfig.map(b => `${b.name} [${b.portNames.join(', ') || 'sem portas'}]`).join('; ')} | VLAN(s): ${plan.vlansConfig.map(v => `${v.name} (ID ${v.vlanId} via ${v.interface})`).join(', ') || 'nenhuma'}.`);
        const ips = [...plan.bridgesConfig, ...plan.vlansConfig]
            .filter(i => i.ipDetails && i.ipDetails.hasIp)
            .map(i => `${i.name}=${i.ipDetails.cidr}`);
        lines.push(`4. **Camada 3 (IPs):** ${ips.join(', ') || 'nenhum IP'}.`);
        lines.push(`5. **WAN / Rotas:** WAN principal na porta \`${plan.mainPort}\`, backup na porta \`${plan.backupPort}\`, DNS \`${plan.dnsServers}\`, lease DHCP \`${plan.dhcpLeaseTime}\`.`);
        lines.push(`6. **Firewall/NAT:** ${plan.firewallRules.length} regra(s) declarada(s) nas posicoes configuradas (TOP / 1..N / BOTTOM), emitidas na ordem final exata. Rotinas vinculadas: ${plan.attachedRoutinesCount}.`);
        lines.push(`7. **DHCP:** ${plan.dhcpTargets.length > 0 ? plan.dhcpTargets.map(d => `${d.name} [${d.ipDetails.poolRange}]`).join(', ') : 'nenhum servidor DHCP (pools definidos como -)'}.`);
        lines.push(`8. **Failover / VPN / Backup:** Netwatch, ${plan.vpnEnabled && plan.vpnConfig ? `VPN Corporativa Lansoft (${plan.vpnConfig.type === 'wireguard' ? 'WireGuard' : 'OpenVPN'})` : 'VPN desativada'} e backup final \`provisionamento_concluido.backup\`.`);
        lines.push('');
        lines.push('## 3. Pre-requisitos');
        lines.push('');
        lines.push('- Computador com **WinBox** instalado e cabo Ethernet conectado entre o PC e a RB.');
        lines.push('- Acesso fisico ao equipamento (para reset e conexao via MAC).');
        lines.push('- **RB nova ou que possa ser resetada:** o padrao usa reset sem configuracao de fabrica (`no-defaults=yes`).');
        lines.push('- Se a RB estiver em producao e NAO puder ser resetada, faca backup/export antes e avalie aplicar apenas os comandos necessarios; o script foi dimensionado para RB recem-resetada.');
        lines.push('');
        lines.push('## 4. Passo a Passo de Execucao Manual');
        lines.push('');
        lines.push('### Passo 1 — Backup preventivo (obrigatorio em RB que ja esteja em uso)');
        lines.push('No terminal da RB (ou WinBox > New Terminal), execute:');
        lines.push('```routeros');
        lines.push('/system backup save name=backup_antes_offline');
        lines.push('/export file-name=export_antes_offline');
        lines.push('```');
        lines.push('Baixe os arquivos gerados em **WinBox > Files** antes de continuar.');
        lines.push('');
        lines.push('### Passo 2 — Reset fisico sem configuracao de fabrica');
        lines.push('No terminal da RB, execute exatamente:');
        lines.push('```routeros');
        lines.push(resetCmd);
        lines.push('```');
        lines.push('Confirme o reset e aguarde o reinicio completo do equipamento (a RB ficara sem IP, em `0.0.0.0`).');
        lines.push('Alternativa pela interface grafica: **System > Reset Configuration**, desmarque *Default Configuration* e *CAPs Mode* (se aplicavel) e clique em **Reset** com *No Defaults* habilitado.');
        lines.push('**Se a RB ja estiver recem-resetada/sem IP (`0.0.0.0`):** pule este Passo 2 e va direto ao Passo 3 (conexao via MAC no Neighbors).');
        lines.push('');
        lines.push('### Passo 3 — Conectar no WinBox via MAC');
        lines.push('1. Abra o **WinBox** e clique em **Neighbors** (aba de descoberta).');
        lines.push(`2. Localize a RB pelo MAC \`${equipment.mac || 'N/I'}\` (ou pelo MAC da porta onde o cabo esta conectado) e clique no MAC.`);
        lines.push('3. Faca login com usuario `admin` e senha **em branco** (RB recem-resetada).');
        lines.push('');
        lines.push('### Passo 4 — Enviar o script e arquivos de apoio para a RB');
        lines.push(`1. No WinBox, abra **Files**.`);
        const openVpnCertName = plan.vpnEnabled && plan.vpnConfig && plan.vpnConfig.type === 'openvpn' ? plan.vpnConfig.certificateFileName : '';
        if (openVpnCertName) {
            lines.push(`2. Arraste para a janela **Files** da RB (raiz do armazenamento) o script \`${scriptName}\` E o certificado OpenVPN \`${openVpnCertName}\` (o certificado fica salvo em \`data/certificados/${plan.vpnConfig.certificateFolder || plan.alias}/\`).`);
            lines.push('3. Aguarde o termino das transferencias (os arquivos devem aparecer na lista com tamanho > 0). Sem o certificado em Files, o comando `/certificate import` da Etapa 8 falhara.');
        } else {
            lines.push(`2. Arraste o arquivo \`${scriptName}\` do seu computador para a janela **Files** da RB (raiz do armazenamento).`);
            lines.push('3. Aguarde o termino da transferencia (o arquivo deve aparecer na lista com tamanho > 0).');
        }
        lines.push('');
        lines.push('### Passo 5 — Importar o script (execucao das 8 Etapas)');
        lines.push('Abra **New Terminal** no WinBox e execute:');
        lines.push('```routeros');
        lines.push(importCmd);
        lines.push('```');
        lines.push('Aguarde a conclusao. O RouterOS executa cada comando do arquivo em sequencia (Etapas 1 a 8) e salva o backup final `provisionamento_concluido.backup`.');
        lines.push('Se aparecerem linhas de erro, anote a mensagem literal, corrija a causa (ex.: porta inexistente no modelo da RB) e reaplique apos novo reset.');
        lines.push('');
        lines.push('### Passo 6 — Validacao na RB');
        lines.push('Ainda no terminal, confira:');
        lines.push('```routeros');
        lines.push('/system identity print');
        lines.push('/user print');
        lines.push('/interface bridge print');
        lines.push('/interface vlan print');
        lines.push('/interface bridge port print');
        lines.push('/ip address print');
        lines.push('/ip route print');
        lines.push('/interface list member print');
        lines.push('/ip firewall filter print');
        lines.push('/ip firewall nat print');
        lines.push('/ip pool print');
        lines.push('/ip dhcp-server print');
        lines.push('/tool netwatch print');
        lines.push('/certificate print');
        lines.push('/interface ovpn-client print');
        lines.push('/interface wireguard print');
        lines.push('/interface wireguard peers print');
        lines.push('/file print');
        lines.push('```');
        lines.push('Confira tambem:');
        lines.push(`- System Identity igual a \`${plan.alias}\`;`);
        lines.push(`- IP da Bridge principal configurado (\`${bridgeIp}\`);`);
        lines.push('- VLANs, IPs, pools e DHCP servers conforme o resumo da secao 2;');
        lines.push('- Regras de Firewall/NAT na ordem/posicao configurada;');
        lines.push('- Arquivo `provisionamento_concluido.backup` presente em **Files**.');
        lines.push('');
        lines.push('### Passo 7 — Reconectar no novo endereco');
        lines.push(`1. Conecte o computador em uma porta LAN da Bridge (ex.: \`${plan.portMap.ether3}\`, \`${plan.portMap.ether4}\`, \`${plan.portMap.ether5}\`) ou configure um IP na rede \`${bridgeIp}\` (gateway \`${bridgeGw}\`).`);
        lines.push(`2. Acesse a RB pelo WinBox em \`${bridgeGw}\` com usuario \`admin\` e a senha gerada \`${plan.adminPassword}\`.`);
        lines.push('3. Atualize o IP do equipamento no cadastro do NetAdmin RB Pro, se necessario, e execute uma leitura/auditoria para confirmar o estado.');
        lines.push('');
        lines.push('## 5. Solucao de Problemas');
        lines.push('');
        lines.push('- **RB nao aparece no Neighbors apos o reset:** aguarde o reboot completo, troque o cabo para a porta `ether1` ou outra porta fisica e verifique se o adaptador de rede esta ativo.');
        lines.push('- **Erro de interface inexistente:** modelos com menos de 5 portas (ex.: hEX com 2 ou 5 portas) podem ignorar portas nao existentes; o script possui guardas para renomeacao/portas, mas ajude a evitar referencias a portas ausentes no cadastro.');
        lines.push('- **Erro de sintaxe no `/import`:** garanta que o arquivo foi transferido como `.rsc` texto (sem alteracoes) e que a RB foi resetada com `no-defaults=yes` antes da importacao.');
        lines.push('- **Nao conectou apos o reset:** use sempre o MAC em **Neighbors** (o IP `192.168.88.1` nao existe apos `no-defaults=yes`).');
        lines.push('- **WireGuard nao configurou:** confirme que a RB esta no RouterOS v7 (WireGuard nao existe no RouterOS v6) e que as chaves/IP foram preenchidos corretamente.');
        lines.push('- **OpenVPN nao conectou:** confirme que o arquivo do certificado foi enviado em **Files** com o nome exato, importado em `/certificate print` com o nome configurado e que porta/usuario/auth/cipher conferem com o servidor Lansoft.');
        lines.push('- **Reverter tudo:** restaure o backup preventivo do Passo 1 via **Files > backup_antes_offline.backup > Restore** ou faca novo reset de fabrica.');
        lines.push('');
        lines.push(`## 6. Comandos rapidos de copia`);
        lines.push('');
        lines.push('```text');
        lines.push(`RESET:  ${resetCmd}`);
        lines.push(`IMPORT: ${importCmd}`);
        lines.push('```');
        lines.push('');
        return lines.join('\n');
    }

    /**
     * Gera o pacote completo de provisionamento offline: plano das 8 etapas, script .rsc
     * pronto para /import e arquivo de instruções passo a passo.
     */
    static generateOfflineProvisioningPackage(equipment, credentials = {}, options = {}) {
        const plan = this.generateProvisioningPlan(equipment, credentials, options);
        const fileToken = this.sanitizeFileToken(plan.alias);
        const scriptFileName = `provisionamento_${fileToken}.rsc`;
        const instructionsFileName = `instrucoes_provisionamento_${fileToken}.md`;
        const resetCommand = '/system reset-configuration no-defaults=yes skip-backup=yes';
        const importCommand = `/import file-name=${scriptFileName}`;
        const instructionsContent = this.buildOfflineInstructions(plan, equipment);
        const vpnCfg = plan.vpnConfig || this.normalizeVpnConfig(equipment);
        const hasOpenVpnCert = plan.vpnEnabled && vpnCfg.type === 'openvpn' && vpnCfg.certificateFileName;
        const offlineCertificate = hasOpenVpnCert ? {
            fileName: vpnCfg.certificateFileName,
            certificateName: vpnCfg.certificateName || vpnCfg.certificateFileName.replace(/\.[^.]+$/, ''),
            folder: vpnCfg.certificateFolder || this.sanitizeCertFolder(plan.alias),
            relativePath: `data/certificados/${vpnCfg.certificateFolder || this.sanitizeCertFolder(plan.alias)}/${vpnCfg.certificateFileName}`,
            downloadUrl: `/api/vpn/certificates/file?folder=${encodeURIComponent(vpnCfg.certificateFolder || this.sanitizeCertFolder(plan.alias))}&fileName=${encodeURIComponent(vpnCfg.certificateFileName)}`
        } : null;

        return {
            ...plan,
            offline: {
                version: this.VERSION,
                generatedAtIso: plan.generatedAt.toISOString(),
                generatedAtStr: plan.generatedAtStr,
                scriptFileName,
                instructionsFileName,
                resetCommand,
                importCommand,
                scriptContent: plan.fullScript,
                instructionsContent,
                certificate: offlineCertificate
            }
        };
    }
}

window.RouterOSGenerator = RouterOSGenerator;
