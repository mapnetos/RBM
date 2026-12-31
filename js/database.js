/**
 * @fileoverview Módulo 1: Camada de Persistência Local ACID, Cofre de Senhas e Logs Estruturados (100% Produção).
 * Sem dados fictícios: sincroniza com SQLite (data/rbm.sqlite), JSON (data/rbm_db.json) e data/senhas_provisionadas.txt.
 */

class DatabaseManager {
    constructor() {
        this.STORAGE_KEY = 'rbm_pro_acid_db_v1';
        this.DB_NAME = 'RBMProDatabase';
        this.DB_VERSION = 1;
        this.idb = null;
        this.backendAvailable = false;
        this.transactionLock = false;

        this.state = {
            version: '5.1.0',
            lastTransactionId: null,
            updatedAt: new Date().toISOString(),
            equipments: [],
            logs: [],
            credentialsVault: [],
            transactions: [],
            automationCommands: [],
            automationRoutines: [],
            wifiPlans: [],
            voucherBatches: []
        };
    }

    /**
     * Predefinições oficiais de Interfaces (Bridge e VLANs 10 ADM, ID 30 Clientes, ID 50 Câmeras, etc.)
     * que podem ser inseridas com 1 clique no formulário sem obrigar o usuário a mantê-las.
     */
    static getInterfacePresets() {
        return {
            BRIDGE_LAN: {
                type: 'bridge',
                name: 'Bridge_LAN',
                vlanId: '',
                ip: '192.168.1.1/24',
                dhcpPool: '100-250',
                ports: '3,4,5',
                parentInterface: ''
            },
            VLAN_10_ADM: {
                type: 'vlan',
                name: 'vlan10-ADM',
                vlanId: '10',
                ip: '10.10.10.1/24',
                dhcpPool: '100-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            },
            VLAN_30_CLIENTES: {
                type: 'vlan',
                name: 'vlan20-CLIENTE',
                vlanId: '30',
                ip: '172.16.0.1/22',
                dhcpPool: '100-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            },
            VLAN_50_CAMERAS: {
                type: 'vlan',
                name: 'vlan50-CAMERAS',
                vlanId: '50',
                ip: '10.10.50.1/24',
                dhcpPool: '100-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            },
            VLAN_20_IOT: {
                type: 'vlan',
                name: 'vlan20-IOT',
                vlanId: '20',
                ip: '10.10.20.1/24',
                dhcpPool: '100-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            },
            VLAN_17_EQUIP: {
                type: 'vlan',
                name: 'vlan17-EQUIPAMENTOS',
                vlanId: '17',
                ip: '10.10.17.1/24',
                dhcpPool: '-',
                ports: '',
                parentInterface: 'Bridge_LAN'
            }
        };
    }

    /**
     * Converte ou normaliza a lista de interfaces (Bridges e VLANs) de um equipamento.
     */
    static normalizeNetworkInterfaces(payload = {}) {
        if (Array.isArray(payload.networkInterfaces)) {
            return payload.networkInterfaces.map((item, idx) => {
                const isVlan = String(item.type || '').toLowerCase() === 'vlan';
                const vid = isVlan ? String(item.vlanId || '10').trim() : '';
                const defaultName = isVlan ? `vlan${vid}` : (idx === 0 ? 'Bridge_LAN' : `Bridge_${idx + 1}`);
                return {
                    type: isVlan ? 'vlan' : 'bridge',
                    name: String(item.name || defaultName).trim(),
                    vlanId: vid,
                    ip: String(item.ip !== undefined ? item.ip : (isVlan ? '10.10.10.1/24' : '192.168.1.1/24')).trim(),
                    dhcpPool: String(item.dhcpPool !== undefined ? item.dhcpPool : '100-250').trim() || '-',
                    ports: isVlan ? '' : String(item.ports !== undefined ? item.ports : '3,4,5').trim(),
                    parentInterface: isVlan ? String(item.parentInterface || 'Bridge_LAN').trim() : ''
                };
            });
        }

        // Migração automática de equipamentos cadastrados no formato anterior
        const migrated = [
            {
                type: 'bridge',
                name: 'Bridge_LAN',
                vlanId: '',
                ip: (payload.bridgeLanIp || '192.168.1.1/24').trim(),
                dhcpPool: '6-199',
                ports: '3,4,5',
                parentInterface: ''
            }
        ];

        const rawVlans = Array.isArray(payload.vlans) ? payload.vlans.join(' ').toLowerCase() : 'vlan10-adm vlan20-cliente';
        if (rawVlans.includes('vlan10') || rawVlans.includes('id 10') || payload.vlan10AdmIp) {
            migrated.push({
                type: 'vlan',
                name: 'vlan10-ADM',
                vlanId: '10',
                ip: (payload.vlan10AdmIp || '10.10.10.1/24').trim(),
                dhcpPool: '10-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            });
        }
        if (rawVlans.includes('vlan20-cliente') || rawVlans.includes('id 30') || payload.vlan20ClienteIp) {
            migrated.push({
                type: 'vlan',
                name: 'vlan20-CLIENTE',
                vlanId: '30',
                ip: (payload.vlan20ClienteIp || '172.16.0.1/22').trim(),
                dhcpPool: '10-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            });
        }
        if (rawVlans.includes('cameras') || rawVlans.includes('id 50')) {
            migrated.push({
                type: 'vlan',
                name: 'vlan50-CAMERAS',
                vlanId: '50',
                ip: '10.10.50.1/24',
                dhcpPool: '10-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            });
        }
        if (rawVlans.includes('iot') || rawVlans.includes('id 20')) {
            migrated.push({
                type: 'vlan',
                name: 'vlan20-IOT',
                vlanId: '20',
                ip: '10.10.20.1/24',
                dhcpPool: '10-250',
                ports: '',
                parentInterface: 'Bridge_LAN'
            });
        }
        if (rawVlans.includes('equipamentos') || rawVlans.includes('17')) {
            migrated.push({
                type: 'vlan',
                name: 'vlan17-EQUIPAMENTOS',
                vlanId: '17',
                ip: '10.10.17.1/24',
                dhcpPool: '-',
                ports: '',
                parentInterface: 'Bridge_LAN'
            });
        }

        return migrated;
    }

    /**
     * Predefinições de Regras de Firewall (Filter, NAT, Mangle) que podem ser inseridas com 1 clique
     * na Seção 4 do Equipamento sem obrigar o usuário a mantê-las.
     */
    static getFirewallPresets() {
        return {
            NAT_MASQUERADE_WAN: [
                {
                    table: 'nat',
                    chain: 'srcnat',
                    action: 'masquerade',
                    protocol: '',
                    srcAddress: '',
                    dstAddress: '',
                    dstPort: '',
                    inInterface: '',
                    outInterface: 'LIST:WAN',
                    toAddresses: '',
                    toPorts: '',
                    position: 'TOP',
                    comment: 'NAT Masquerade Lista WAN'
                }
            ],
            ANTI_DNS_AMPLIFICATION: [
                {
                    table: 'filter',
                    chain: 'input',
                    action: 'drop',
                    protocol: 'udp',
                    srcAddress: '',
                    dstAddress: '',
                    dstPort: '53',
                    inInterface: 'LIST:WAN',
                    outInterface: '',
                    toAddresses: '',
                    toPorts: '',
                    position: '1',
                    comment: 'Bloqueio DNS UDP vindo da WAN (Prevencao DNS Amplification)'
                },
                {
                    table: 'filter',
                    chain: 'input',
                    action: 'drop',
                    protocol: 'tcp',
                    srcAddress: '',
                    dstAddress: '',
                    dstPort: '53',
                    inInterface: 'LIST:WAN',
                    outInterface: '',
                    toAddresses: '',
                    toPorts: '',
                    position: '2',
                    comment: 'Bloqueio DNS TCP vindo da WAN (Prevencao DNS Amplification)'
                }
            ],
            WINBOX_GERENCIA_INPUT: [
                {
                    table: 'filter',
                    chain: 'input',
                    action: 'accept',
                    protocol: 'tcp',
                    srcAddress: '',
                    dstAddress: '',
                    dstPort: '8291,8728',
                    inInterface: '',
                    outInterface: '',
                    toAddresses: '',
                    toPorts: '',
                    position: '1',
                    comment: 'Liberar WinBox (8291) e API (8728) Gerencia'
                }
            ],
            ISOLATE_CLIENTES_TO_ADM: [
                {
                    table: 'filter',
                    chain: 'forward',
                    action: 'drop',
                    protocol: '',
                    srcAddress: '172.16.0.0/22',
                    dstAddress: '10.10.10.0/24',
                    dstPort: '',
                    inInterface: '',
                    outInterface: '',
                    toAddresses: '',
                    toPorts: '',
                    position: '1',
                    comment: 'Isolar VLAN Clientes (ID 30) da VLAN ADM (ID 10)'
                }
            ],
            ISOLATE_IOT_CAMERAS_TO_LAN: [
                {
                    table: 'filter',
                    chain: 'forward',
                    action: 'drop',
                    protocol: '',
                    srcAddress: '10.10.50.0/24',
                    dstAddress: '192.168.1.0/24',
                    dstPort: '',
                    inInterface: '',
                    outInterface: '',
                    toAddresses: '',
                    toPorts: '',
                    position: '2',
                    comment: 'Isolar VLAN Cameras (ID 50) da Bridge_LAN'
                }
            ],
            PORT_FORWARD_RDP_SERVER: [
                {
                    table: 'nat',
                    chain: 'dstnat',
                    action: 'dst-nat',
                    protocol: 'tcp',
                    srcAddress: '',
                    dstAddress: '',
                    dstPort: '3389',
                    inInterface: 'LIST:WAN',
                    outInterface: '',
                    toAddresses: '192.168.1.200',
                    toPorts: '3389',
                    position: '1',
                    comment: 'Redirecionamento Porta NAT (Servidor Interno)'
                },
                {
                    table: 'filter',
                    chain: 'forward',
                    action: 'accept',
                    protocol: 'tcp',
                    srcAddress: '',
                    dstAddress: '192.168.1.200',
                    dstPort: '3389',
                    inInterface: '',
                    outInterface: '',
                    toAddresses: '',
                    toPorts: '',
                    position: '1',
                    comment: 'Liberar Forward Porta Redirecionada (Servidor Interno)'
                }
            ],
            FASTTRACK_ESTABLISHED: [
                {
                    table: 'filter',
                    chain: 'forward',
                    action: 'accept',
                    protocol: '',
                    srcAddress: '',
                    dstAddress: '',
                    dstPort: '',
                    inInterface: '',
                    outInterface: '',
                    toAddresses: '',
                    toPorts: '',
                    position: 'BOTTOM',
                    comment: 'Permitir Trafego Geral Forward LAN/WAN'
                }
            ]
        };
    }

    /**
     * Normaliza a lista de Regras de Firewall declarativas do equipamento (Filter, NAT, Mangle).
     */
    static normalizeFirewallRules(payload = {}) {
        if (Array.isArray(payload.firewallRules)) {
            return payload.firewallRules.map((r, idx) => ({
                table: String(r.table || 'filter').trim().toLowerCase(),
                chain: String(r.chain || (r.table === 'nat' ? 'srcnat' : 'input')).trim(),
                action: String(r.action || (r.table === 'nat' ? 'masquerade' : 'drop')).trim(),
                protocol: String(r.protocol || '').trim().toLowerCase(),
                srcAddress: String(r.srcAddress || '').trim(),
                dstAddress: String(r.dstAddress || '').trim(),
                dstPort: String(r.dstPort || '').trim(),
                inInterface: String(r.inInterface || '').trim(),
                outInterface: String(r.outInterface || '').trim(),
                toAddresses: String(r.toAddresses || '').trim(),
                toPorts: String(r.toPorts || '').trim(),
                position: String(r.position || (idx + 1)).trim().toUpperCase(),
                comment: String(r.comment || `Regra_${idx + 1}`).trim()
            }));
        }

        // Padrão inicial para equipamentos anteriores (NAT Masquerade WAN + Anti-DNS Amplification UDP/TCP 53)
        const presets = DatabaseManager.getFirewallPresets();
        return [
            ...JSON.parse(JSON.stringify(presets.NAT_MASQUERADE_WAN)),
            ...JSON.parse(JSON.stringify(presets.ANTI_DNS_AMPLIFICATION))
        ];
    }

    /**
     * Normaliza as Rotinas da Central de Automação vinculadas ao perfil do equipamento.
     */
    static normalizeAttachedRoutines(payload = {}) {
        if (!Array.isArray(payload.attachedRoutines)) return [];
        return payload.attachedRoutines.map(ar => ({
            routineId: String(ar.routineId || '').trim(),
            routineName: String(ar.routineName || ar.routineId || 'Rotina').trim(),
            inputs: (ar.inputs && typeof ar.inputs === 'object') ? { ...ar.inputs } : {}
        })).filter(ar => Boolean(ar.routineId));
    }

    /**
     * Normaliza as opções das Etapas Avançadas (DNS, Rotas Estáticas Extras, Failover Netwatch, VPN Lansoft e Mapeamento de Portas).
     */
    static normalizeAdvancedProfile(payload = {}) {
        const alias = String(payload.companyAlias || 'rb').trim().toLowerCase().replace(/\s+/g, '-');
        const staticRoutes = Array.isArray(payload.staticRoutes)
            ? payload.staticRoutes.map((rt, i) => ({
                dstAddress: String(rt.dstAddress || '192.168.100.0/24').trim(),
                gateway: String(rt.gateway || '192.168.1.254').trim(),
                distance: String(rt.distance || '1').trim(),
                comment: String(rt.comment || `Rota_Estatica_${i + 1}`).trim()
            })).filter(rt => Boolean(rt.dstAddress && rt.gateway))
            : [];

        const rawNw = (payload.netwatchConfig && typeof payload.netwatchConfig === 'object') ? payload.netwatchConfig : {};
        const netwatchConfig = {
            enabled: rawNw.enabled !== undefined ? Boolean(rawNw.enabled) : true,
            host: String(rawNw.host || '8.8.8.8').trim(),
            interval: String(rawNw.interval || '00:00:10').trim(),
            timeout: String(rawNw.timeout || '1s').trim(),
            upScript: String(rawNw.upScript || '/ip route enable [find comment="LinkPrincipal"]').trim(),
            downScript: String(rawNw.downScript || '/ip route disable [find comment="LinkPrincipal"]').trim()
        };

        const rawVpn = (payload.vpnConfig && typeof payload.vpnConfig === 'object') ? payload.vpnConfig : {};
        const vpnType = String(rawVpn.type || 'openvpn').toLowerCase() === 'wireguard' ? 'wireguard' : 'openvpn';
        const hasExplicitVpnType = Boolean(rawVpn.type);
        let vpnConnectTo = String(rawVpn.connectTo || '187.49.176.134').trim() || '187.49.176.134';
        // Migração suave: cadastros antigos sem "type" que estavam com o DNS padrão antigo passam a iniciar com o IP atual da Lansoft.
        if (!hasExplicitVpnType && vpnConnectTo.toLowerCase() === 'vpn.lansoft.com.br') {
            vpnConnectTo = '187.49.176.134';
        }
        const certFileName = String(rawVpn.certificateFileName || '').trim();
        const vpnConfig = {
            enabled: payload.vpnLansoft !== undefined ? Boolean(payload.vpnLansoft) : (rawVpn.enabled !== undefined ? Boolean(rawVpn.enabled) : true),
            type: vpnType,
            name: String(rawVpn.name || (vpnType === 'wireguard' ? 'wg-lansoft' : 'vpn-lansoft')).trim(),
            connectTo: vpnConnectTo,
            port: String(rawVpn.port || (vpnType === 'wireguard' ? '51820' : '1195')).trim(),
            mode: ['ip', 'tap'].includes(String(rawVpn.mode || '').toLowerCase()) ? String(rawVpn.mode).toLowerCase() : 'ip',
            user: String(rawVpn.user || 'ary').trim(),
            password: rawVpn.password !== undefined ? String(rawVpn.password) : '',
            profile: String(rawVpn.profile || 'default').trim(),
            certificateFileName: certFileName,
            certificateFolder: String(rawVpn.certificateFolder || '').trim(),
            certificateName: String(rawVpn.certificateName || (certFileName ? certFileName.replace(/\.[^.]+$/, '') : '')).trim(),
            certificatePassphrase: rawVpn.certificatePassphrase !== undefined ? String(rawVpn.certificatePassphrase) : '',
            verifyServerCertificate: Boolean(rawVpn.verifyServerCertificate),
            auth: String(rawVpn.auth || 'sha1').trim().toLowerCase(),
            cipher: String(rawVpn.cipher || 'aes256').trim().toLowerCase(),
            usePeerDns: rawVpn.usePeerDns !== undefined ? Boolean(rawVpn.usePeerDns) : true,
            addDefaultRoute: Boolean(rawVpn.addDefaultRoute),
            wgPrivateKey: String(rawVpn.wgPrivateKey || '').trim(),
            wgAddress: String(rawVpn.wgAddress || '').trim(),
            wgPeerPublicKey: String(rawVpn.wgPeerPublicKey || '').trim(),
            wgPresharedKey: String(rawVpn.wgPresharedKey || '').trim(),
            wgAllowedAddress: String(rawVpn.wgAllowedAddress || '0.0.0.0/0').trim() || '0.0.0.0/0',
            wgPersistentKeepalive: String(rawVpn.wgPersistentKeepalive || '25s').trim() || '25s',
            wgListenPort: String(rawVpn.wgListenPort || '').trim()
        };

        const rawPortRenaming = (payload.portRenaming && typeof payload.portRenaming === 'object') ? payload.portRenaming : {};
        const portRenaming = {
            enabled: rawPortRenaming.enabled !== undefined ? Boolean(rawPortRenaming.enabled) : true,
            ether1: String(rawPortRenaming.ether1 || 'ether1-WAN1').trim(),
            ether2: String(rawPortRenaming.ether2 || 'ether2-WAN2').trim(),
            ether3: String(rawPortRenaming.ether3 || 'ether3-LAN').trim(),
            ether4: String(rawPortRenaming.ether4 || 'ether4-LAN').trim(),
            ether5: String(rawPortRenaming.ether5 || 'ether5-LAN').trim()
        };

        return {
            dnsServers: String(payload.dnsServers || '8.8.8.8,1.1.1.1').trim(),
            dhcpLeaseTime: String(payload.dhcpLeaseTime || '08:00:00').trim(),
            staticRoutes,
            netwatchConfig,
            vpnConfig,
            portRenaming
        };
    }

    _getDefaultAutomationCommands() {
        return [
            {
                id: 'CMD-BRIDGE-CREATE',
                name: 'Criar Interface Bridge',
                category: 'VLAN & Camada 2',
                commandTemplate: '/interface bridge add name={{bridge_name}} protocol-mode=rstp comment="{{comment}}"',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'bridge_name', label: 'Nome da Interface Bridge', defaultValue: 'Bridge_LAN', placeholder: 'Ex: Bridge_LAN' },
                    { key: 'comment', label: 'Comentário da Bridge', defaultValue: 'Bridge Rede Local', placeholder: 'Ex: Bridge Corporativa' }
                ]
            },
            {
                id: 'CMD-BRIDGE-PORT',
                name: 'Vincular Porta Física à Bridge',
                category: 'VLAN & Camada 2',
                commandTemplate: '/interface bridge port add bridge={{bridge_name}} interface={{port_name}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'bridge_name', label: 'Bridge Alvo', defaultValue: 'Bridge_LAN', placeholder: 'Ex: Bridge_LAN' },
                    { key: 'port_name', label: 'Porta Física (ether3-LAN, ether4, etc.)', defaultValue: 'ether3-LAN', placeholder: 'Ex: ether3-LAN' },
                    { key: 'comment', label: 'Comentário da Porta', defaultValue: 'Porta Membro Bridge', placeholder: 'Ex: Porta LAN 3' }
                ]
            },
            {
                id: 'CMD-VLAN-CREATE',
                name: 'Criar Interface VLAN (Escolher Saída: Bridge_LAN ou Porta)',
                category: 'VLAN & Camada 2',
                commandTemplate: '/interface vlan add name={{vlan_name}} vlan-id={{vlan_id}} interface={{parent_interface}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'vlan_id', label: 'ID da VLAN (Tag 802.1Q)', defaultValue: '10', placeholder: 'Ex: 10, 15, 30, 50' },
                    { key: 'vlan_name', label: 'Nome da Interface VLAN', defaultValue: 'vlan10-ADM', placeholder: 'Ex: vlan10-ADM ou vlan15' },
                    { key: 'parent_interface', label: 'Por Onde Ela Sai (Bridge_LAN ou Porta Física)', defaultValue: 'Bridge_LAN', placeholder: 'Ex: Bridge_LAN ou ether3-LAN' },
                    { key: 'comment', label: 'Comentário da VLAN', defaultValue: 'VLAN Corporativa', placeholder: 'Ex: VLAN 10 Financeiro' }
                ]
            },
            {
                id: 'CMD-IP-ASSIGN',
                name: 'Atribuir Endereço IP à Interface',
                category: 'Endereçamento IP (L3)',
                commandTemplate: '/ip address add address={{interface_ip}} interface={{vlan_name}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'interface_ip', label: 'IP da Interface com Máscara (CIDR)', defaultValue: '10.10.10.1/24', placeholder: 'Ex: 10.10.10.1/24' },
                    { key: 'vlan_name', label: 'Interface Alvo', defaultValue: 'vlan10-ADM', placeholder: 'Ex: vlan10-ADM' },
                    { key: 'comment', label: 'Comentário do IP', defaultValue: 'Gateway VLAN', placeholder: 'Ex: Gateway VLAN 10' }
                ]
            },
            {
                id: 'CMD-DHCP-POOL',
                name: 'Criar IP Pool para DHCP',
                category: 'DHCP & DNS',
                commandTemplate: '/ip pool add name={{pool_name}} ranges={{pool_range}}',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'pool_name', label: 'Nome do Pool DHCP', defaultValue: 'pool-vlan10', placeholder: 'Ex: pool-vlan10' },
                    { key: 'pool_range', label: 'Faixa de IPs do Pool (Início-Fim)', defaultValue: '10.10.10.100-10.10.10.250', placeholder: 'Ex: 10.10.10.100-10.10.10.250' }
                ]
            },
            {
                id: 'CMD-DHCP-NETWORK',
                name: 'Configurar Rede DHCP (Rede, Gateway e DNS)',
                category: 'DHCP & DNS',
                commandTemplate: '/ip dhcp-server network add address={{network_cidr}} gateway={{gateway_ip}} dns-server={{dns_servers}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'network_cidr', label: 'Rede CIDR do DHCP', defaultValue: '10.10.10.0/24', placeholder: 'Ex: 10.10.10.0/24' },
                    { key: 'gateway_ip', label: 'Gateway da Rede (IP da Interface)', defaultValue: '10.10.10.1', placeholder: 'Ex: 10.10.10.1' },
                    { key: 'dns_servers', label: 'Servidores DNS (separados por vírgula)', defaultValue: '8.8.8.8,1.1.1.1', placeholder: 'Ex: 8.8.8.8,1.1.1.1' },
                    { key: 'comment', label: 'Comentário da Rede DHCP', defaultValue: 'Rede DHCP VLAN', placeholder: 'Ex: Rede DHCP VLAN 10' }
                ]
            },
            {
                id: 'CMD-DHCP-SERVER',
                name: 'Criar e Ativar Servidor DHCP na Interface',
                category: 'DHCP & DNS',
                commandTemplate: '/ip dhcp-server add name={{dhcp_name}} interface={{vlan_name}} address-pool={{pool_name}} lease-time={{lease_time}} disabled=no',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'dhcp_name', label: 'Nome do Servidor DHCP', defaultValue: 'dhcp-vlan10', placeholder: 'Ex: dhcp-vlan10' },
                    { key: 'vlan_name', label: 'Interface do Servidor DHCP', defaultValue: 'vlan10-ADM', placeholder: 'Ex: vlan10-ADM' },
                    { key: 'pool_name', label: 'Nome do Pool Associado', defaultValue: 'pool-vlan10', placeholder: 'Ex: pool-vlan10' },
                    { key: 'lease_time', label: 'Tempo de Lease', defaultValue: '1d', placeholder: 'Ex: 1d ou 08:00:00' }
                ]
            },
            {
                id: 'CMD-FW-FILTER-PORT',
                name: 'Regra de Firewall Filter por Porta/Protocolo (com Posição)',
                category: 'Firewall Filter',
                commandTemplate: '/ip firewall filter add chain={{chain}} protocol={{protocol}} dst-port={{dst_port}} action={{action}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: true,
                firewallPosition: 'TOP',
                inputs: [
                    { key: 'chain', label: 'Chain (input / forward / output)', defaultValue: 'input', placeholder: 'input ou forward' },
                    { key: 'protocol', label: 'Protocolo (tcp / udp / icmp)', defaultValue: 'tcp', placeholder: 'tcp ou udp' },
                    { key: 'dst_port', label: 'Porta(s) de Destino', defaultValue: '8291', placeholder: 'Ex: 8291 ou 80,443' },
                    { key: 'action', label: 'Ação (accept / drop / reject)', defaultValue: 'accept', placeholder: 'accept ou drop' },
                    { key: 'fw_position', label: 'Posição na Tabela (TOP, BOTTOM, 1, 2, 3...)', defaultValue: '1', placeholder: 'TOP, BOTTOM, 1, 2, 3...' },
                    { key: 'comment', label: 'Comentário Identificador da Regra', defaultValue: 'REGRA_FIREWALL_CUSTOM', placeholder: 'Ex: Liberar Porta Gerencia' }
                ]
            },
            {
                id: 'CMD-FW-FILTER-NET',
                name: 'Regra de Firewall Filter Entre Redes/IPs (com Posição)',
                category: 'Firewall Filter',
                commandTemplate: '/ip firewall filter add chain={{chain}} src-address={{src_address}} dst-address={{dst_address}} action={{action}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: true,
                firewallPosition: '1',
                inputs: [
                    { key: 'chain', label: 'Chain (forward / input)', defaultValue: 'forward', placeholder: 'forward' },
                    { key: 'src_address', label: 'Rede/IP de Origem', defaultValue: '10.10.20.0/24', placeholder: 'Ex: 10.10.20.0/24' },
                    { key: 'dst_address', label: 'Rede/IP de Destino', defaultValue: '192.168.1.0/24', placeholder: 'Ex: 192.168.1.0/24' },
                    { key: 'action', label: 'Ação (drop / accept / reject)', defaultValue: 'drop', placeholder: 'drop ou accept' },
                    { key: 'fw_position', label: 'Posição na Tabela (TOP, BOTTOM, 1, 2, 3...)', defaultValue: '1', placeholder: '1, 2, 3, TOP, BOTTOM' },
                    { key: 'comment', label: 'Comentário da Regra', defaultValue: 'BLOQUEIO_ENTRE_VLANS', placeholder: 'Ex: Isolar VLAN Visitantes da LAN' }
                ]
            },
            {
                id: 'CMD-FW-NAT-DST',
                name: 'Redirecionamento de Porta NAT (dst-nat com Posição)',
                category: 'Firewall NAT',
                commandTemplate: '/ip firewall nat add chain=dstnat protocol={{protocol}} dst-port={{external_port}} action=dst-nat to-addresses={{internal_ip}} to-ports={{internal_port}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: true,
                firewallPosition: '1',
                inputs: [
                    { key: 'protocol', label: 'Protocolo (tcp / udp)', defaultValue: 'tcp', placeholder: 'tcp ou udp' },
                    { key: 'external_port', label: 'Porta Externa (WAN)', defaultValue: '3389', placeholder: 'Ex: 3389' },
                    { key: 'internal_ip', label: 'IP Interno do Servidor (LAN)', defaultValue: '192.168.1.200', placeholder: 'Ex: 192.168.1.200' },
                    { key: 'internal_port', label: 'Porta Interna do Servidor', defaultValue: '3389', placeholder: 'Ex: 3389' },
                    { key: 'fw_position', label: 'Posição no NAT (TOP, BOTTOM, 1, 2, 3...)', defaultValue: '1', placeholder: '1, 2, 3, TOP, BOTTOM' },
                    { key: 'comment', label: 'Comentário da Regra NAT', defaultValue: 'NAT_PORT_FORWARD', placeholder: 'Ex: Redirecionamento Servidor ERP' }
                ]
            },
            {
                id: 'CMD-ROUTE-ADD',
                name: 'Adicionar Rota Estática',
                category: 'Roteamento & WAN',
                commandTemplate: '/ip route add dst-address={{dst_network}} gateway={{gateway_ip}} distance={{distance}} check-gateway=ping comment="{{comment}}"',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'dst_network', label: 'Rede de Destino CIDR', defaultValue: '0.0.0.0/0', placeholder: 'Ex: 0.0.0.0/0 ou 192.168.50.0/24' },
                    { key: 'gateway_ip', label: 'Gateway / Interface de Saída', defaultValue: '192.168.0.1', placeholder: 'Ex: 192.168.0.1' },
                    { key: 'distance', label: 'Distância Administrativa (1=Principal, 2=Backup)', defaultValue: '1', placeholder: '1 ou 2' },
                    { key: 'comment', label: 'Comentário da Rota', defaultValue: 'ROTA_ESTATICA_CUSTOM', placeholder: 'Ex: Rota Filial Matriz' }
                ]
            },
            {
                id: 'CMD-NETWATCH-ADD',
                name: 'Adicionar Monitoramento Netwatch (Host Ping)',
                category: 'Failover & Netwatch',
                commandTemplate: '/tool netwatch add host={{monitor_host}} interval={{interval}} timeout={{timeout}} comment="{{comment}}"',
                requiresInput: true,
                isFirewall: false,
                firewallPosition: '',
                inputs: [
                    { key: 'monitor_host', label: 'IP Alvo de Monitoramento', defaultValue: '8.8.8.8', placeholder: 'Ex: 8.8.8.8 ou 1.1.1.1' },
                    { key: 'interval', label: 'Intervalo de Checagem', defaultValue: '00:00:10', placeholder: '00:00:10' },
                    { key: 'timeout', label: 'Timeout de Resposta', defaultValue: '1s', placeholder: '1s' },
                    { key: 'comment', label: 'Comentário do Netwatch', defaultValue: 'MONITOR_LINK_WAN', placeholder: 'Ex: Monitor DNS Google' }
                ]
            }
        ];
    }

    _getDefaultAutomationRoutines() {
        return [
            {
                id: 'ROT-CRIAR-VLAN',
                name: 'Criar VLAN Completa (VLAN + IP + Pool + Rede/DNS + Servidor DHCP)',
                description: 'Cria a interface VLAN na Bridge_LAN, atribui o IP gateway, cria o Pool DHCP, configura a rede DHCP com DNS e ativa o servidor DHCP validando cada passo na RB.',
                steps: [
                    {
                        stepId: 'STEP-1-VLAN',
                        commandId: 'CMD-VLAN-CREATE',
                        name: '1. Criar Interface VLAN (Tag 802.1Q)',
                        commandTemplate: '/interface vlan add name={{vlan_name}} vlan-id={{vlan_id}} interface={{parent_interface}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-2-IP',
                        commandId: 'CMD-IP-ASSIGN',
                        name: '2. Atribuir Endereço IP à Interface VLAN',
                        commandTemplate: '/ip address add address={{interface_ip}} interface={{vlan_name}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-3-POOL',
                        commandId: 'CMD-DHCP-POOL',
                        name: '3. Criar IP Pool DHCP da VLAN',
                        commandTemplate: '/ip pool add name={{pool_name}} ranges={{pool_range}}',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-4-NET',
                        commandId: 'CMD-DHCP-NETWORK',
                        name: '4. Configurar Rede DHCP, Gateway e DNS',
                        commandTemplate: '/ip dhcp-server network add address={{network_cidr}} gateway={{gateway_ip}} dns-server={{dns_servers}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-5-DHCP',
                        commandId: 'CMD-DHCP-SERVER',
                        name: '5. Criar e Ativar Servidor DHCP na VLAN',
                        commandTemplate: '/ip dhcp-server add name={{dhcp_name}} interface={{vlan_name}} address-pool={{pool_name}} lease-time={{lease_time}} disabled=no',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    }
                ]
            },
            {
                id: 'ROT-CRIAR-VLAN-SEM-DHCP',
                name: 'Criar VLAN Sem DHCP / Pool: - (VLAN na Bridge/Porta de Saída + IP)',
                description: 'Cria uma interface VLAN escolhendo por onde ela sai (Bridge_LAN ou qualquer porta/interface física como ether3-LAN, ether4, sfp1) e atribui o endereço IP sem criar servidor DHCP.',
                steps: [
                    {
                        stepId: 'STEP-1-VLAN-NODHCP',
                        commandId: 'CMD-VLAN-CREATE',
                        name: '1. Criar Interface VLAN (Tag 802.1Q e Porta/Bridge de Saída)',
                        commandTemplate: '/interface vlan add name={{vlan_name}} vlan-id={{vlan_id}} interface={{parent_interface}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-2-IP-NODHCP',
                        commandId: 'CMD-IP-ASSIGN',
                        name: '2. Atribuir Endereço IP à Interface VLAN',
                        commandTemplate: '/ip address add address={{interface_ip}} interface={{vlan_name}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    }
                ]
            },
            {
                id: 'ROT-CRIAR-BRIDGE',
                name: 'Criar Interface Bridge Completa (Bridge + Portas + IP + Pool DHCP + Servidor DHCP)',
                description: 'Cria uma interface Bridge, vincula a porta de saída, atribui o endereço IP gateway, cria o Pool DHCP (ex: 100 ao 250) e ativa o servidor DHCP na RB.',
                steps: [
                    {
                        stepId: 'STEP-1-BR-CREATE',
                        commandId: 'CMD-BRIDGE-CREATE',
                        name: '1. Criar Interface Bridge',
                        commandTemplate: '/interface bridge add name={{vlan_name}} protocol-mode=rstp comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-2-BR-PORT',
                        commandId: 'CMD-BRIDGE-PORT',
                        name: '2. Vincular Porta Física à Bridge',
                        commandTemplate: '/interface bridge port add bridge={{vlan_name}} interface={{bridge_port}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-3-BR-IP',
                        commandId: 'CMD-IP-ASSIGN',
                        name: '3. Atribuir Endereço IP à Bridge',
                        commandTemplate: '/ip address add address={{interface_ip}} interface={{vlan_name}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-4-BR-POOL',
                        commandId: 'CMD-DHCP-POOL',
                        name: '4. Criar IP Pool DHCP da Bridge',
                        commandTemplate: '/ip pool add name={{pool_name}} ranges={{pool_range}}',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-5-BR-NET',
                        commandId: 'CMD-DHCP-NETWORK',
                        name: '5. Configurar Rede DHCP, Gateway e DNS da Bridge',
                        commandTemplate: '/ip dhcp-server network add address={{network_cidr}} gateway={{gateway_ip}} dns-server={{dns_servers}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    },
                    {
                        stepId: 'STEP-6-BR-DHCP',
                        commandId: 'CMD-DHCP-SERVER',
                        name: '6. Criar e Ativar Servidor DHCP na Bridge',
                        commandTemplate: '/ip dhcp-server add name={{dhcp_name}} interface={{vlan_name}} address-pool={{pool_name}} lease-time={{lease_time}} disabled=no',
                        requiresInput: true,
                        isFirewall: false,
                        firewallPosition: ''
                    }
                ]
            },
            {
                id: 'ROT-FW-POSICAO',
                name: 'Inserir Regra de Firewall Filter com Posição Exata (1, 2, 3, Topo ou Fim)',
                description: 'Adiciona ou atualiza uma regra no /ip/firewall/filter e move automaticamente para a posição solicitada (ex: Posição 1 / Topo, 2, 3 ou Fim), confirmando o índice real na RB.',
                steps: [
                    {
                        stepId: 'STEP-1-FW-FILTER',
                        commandId: 'CMD-FW-FILTER-PORT',
                        name: '1. Criar e Posicionar Regra de Firewall Filter',
                        commandTemplate: '/ip firewall filter add chain={{chain}} protocol={{protocol}} dst-port={{dst_port}} action={{action}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: true,
                        firewallPosition: '{{fw_position}}'
                    }
                ]
            },
            {
                id: 'ROT-ISOLAR-VLAN-FW',
                name: 'Bloquear Tráfego Entre Duas Redes/VLANs no Topo do Firewall',
                description: 'Cria regra de bloqueio (drop) entre duas sub-redes/VLANs no chain forward e posiciona no topo (Posição 1) do Firewall Filter.',
                steps: [
                    {
                        stepId: 'STEP-1-FW-ISOLATE',
                        commandId: 'CMD-FW-FILTER-NET',
                        name: '1. Bloquear Comunicação Entre Sub-redes (Forward Drop na Posição Definida)',
                        commandTemplate: '/ip firewall filter add chain={{chain}} src-address={{src_address}} dst-address={{dst_address}} action={{action}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: true,
                        firewallPosition: '{{fw_position}}'
                    }
                ]
            },
            {
                id: 'ROT-NAT-PORT-FORWARD',
                name: 'Redirecionamento de Porta Completo (NAT dst-nat + Liberação Forward na Posição 1)',
                description: 'Cria a regra dst-nat em /ip/firewall/nat na posição definida e adiciona a permissão correspondente no /ip/firewall/filter.',
                steps: [
                    {
                        stepId: 'STEP-1-DSTNAT',
                        commandId: 'CMD-FW-NAT-DST',
                        name: '1. Criar Regra de Redirecionamento NAT (dst-nat)',
                        commandTemplate: '/ip firewall nat add chain=dstnat protocol={{protocol}} dst-port={{external_port}} action=dst-nat to-addresses={{internal_ip}} to-ports={{internal_port}} comment="{{comment}}"',
                        requiresInput: true,
                        isFirewall: true,
                        firewallPosition: '{{fw_position}}'
                    },
                    {
                        stepId: 'STEP-2-FW-ALLOW',
                        commandId: 'CMD-FW-FILTER-PORT',
                        name: '2. Liberar Porta Redirecionada no Firewall Filter (Forward Accept)',
                        commandTemplate: '/ip firewall filter add chain=forward protocol={{protocol}} dst-address={{internal_ip}} dst-port={{internal_port}} action=accept comment="ALLOW_{{comment}}"',
                        requiresInput: true,
                        isFirewall: true,
                        firewallPosition: '{{fw_position}}'
                    }
                ]
            }
        ];
    }

    async init() {
        await this._initIndexedDB();
        await this._checkBackend();

        const loaded = await this._loadState();
        if (loaded && Array.isArray(loaded.equipments)) {
            this.state = {
                ...this.state,
                ...loaded,
                logs: Array.isArray(loaded.logs) ? loaded.logs : [],
                credentialsVault: Array.isArray(loaded.credentialsVault) ? loaded.credentialsVault : [],
                transactions: Array.isArray(loaded.transactions) ? loaded.transactions : [],
                automationCommands: Array.isArray(loaded.automationCommands) && loaded.automationCommands.length > 0
                    ? loaded.automationCommands
                    : this._getDefaultAutomationCommands(),
                automationRoutines: Array.isArray(loaded.automationRoutines) && loaded.automationRoutines.length > 0
                    ? loaded.automationRoutines
                    : this._getDefaultAutomationRoutines(),
                wifiPlans: Array.isArray(loaded.wifiPlans) ? loaded.wifiPlans : [],
                voucherBatches: Array.isArray(loaded.voucherBatches) ? loaded.voucherBatches : []
            };
            if (!Array.isArray(loaded.automationCommands) || loaded.automationCommands.length === 0 ||
                !Array.isArray(loaded.automationRoutines) || loaded.automationRoutines.length === 0) {
                await this._commitState('INIT_AUTOMATION_CATALOG', 'Catálogo padrão de comandos e rotinas inicializado.');
            }
        } else {
            this.state.automationCommands = this._getDefaultAutomationCommands();
            this.state.automationRoutines = this._getDefaultAutomationRoutines();
            await this._commitState('INIT_DB', 'Banco de dados local inicializado para produção.');
        }

        return this.state;
    }

    async _checkBackend() {
        if (typeof window === 'undefined' || window.location.protocol === 'file:') {
            this.backendAvailable = false;
            return false;
        }
        try {
            const res = await fetch('/api/health', { method: 'GET', signal: AbortSignal.timeout(1500) });
            if (res.ok) {
                this.backendAvailable = true;
                return true;
            }
        } catch (_) {
            this.backendAvailable = false;
        }
        return false;
    }

    _initIndexedDB() {
        return new Promise((resolve) => {
            if (typeof indexedDB === 'undefined') {
                resolve(false);
                return;
            }
            const req = indexedDB.open(this.DB_NAME, this.DB_VERSION);
            req.onupgradeneeded = (e) => {
                const db = e.target.result;
                if (!db.objectStoreNames.contains('store')) {
                    db.createObjectStore('store');
                }
            };
            req.onsuccess = (e) => {
                this.idb = e.target.result;
                resolve(true);
            };
            req.onerror = () => resolve(false);
        });
    }

    async _loadState() {
        if (this.backendAvailable) {
            try {
                const res = await fetch('/api/db');
                if (res.ok) {
                    const data = await res.json();
                    if (data && Array.isArray(data.equipments)) {
                        localStorage.setItem(this.STORAGE_KEY, JSON.stringify(data));
                        return data;
                    }
                }
            } catch (_) { /* ignore */ }
        }

        if (this.idb) {
            const idbData = await new Promise((resolve) => {
                try {
                    const tx = this.idb.transaction(['store'], 'readonly');
                    const store = tx.objectStore('store');
                    const req = store.get('main_state');
                    req.onsuccess = () => resolve(req.result || null);
                    req.onerror = () => resolve(null);
                } catch (_) {
                    resolve(null);
                }
            });
            if (idbData) return idbData;
        }

        try {
            const raw = localStorage.getItem(this.STORAGE_KEY);
            if (raw) return JSON.parse(raw);
        } catch (_) { /* ignore */ }

        return null;
    }

    async executeTransaction(actionName, mutatorFn) {
        while (this.transactionLock) {
            await new Promise(r => setTimeout(r, 15));
        }
        this.transactionLock = true;
        const snapshot = JSON.parse(JSON.stringify(this.state));
        const txId = 'TX-' + Date.now() + '-' + Math.random().toString(36).substring(2, 7).toUpperCase();

        try {
            const result = await mutatorFn(this.state);
            this.state.lastTransactionId = txId;
            this.state.updatedAt = new Date().toISOString();
            this.state.transactions.unshift({
                txId,
                action: actionName,
                timestamp: this.state.updatedAt,
                status: 'COMMITTED'
            });
            if (this.state.transactions.length > 200) {
                this.state.transactions.length = 200;
            }

            await this._commitState(txId, actionName);
            this.transactionLock = false;
            return { success: true, txId, result };
        } catch (error) {
            this.state = snapshot;
            this.transactionLock = false;
            console.error(`[DB ROLLBACK] Transação ${txId} (${actionName}) revertida:`, error);
            throw error;
        }
    }

    async _commitState(txId, actionName) {
        const serialized = JSON.stringify(this.state);
        localStorage.setItem(this.STORAGE_KEY, serialized);

        if (this.idb) {
            await new Promise((resolve) => {
                try {
                    const tx = this.idb.transaction(['store'], 'readwrite');
                    const store = tx.objectStore('store');
                    store.put(this.state, 'main_state');
                    tx.oncomplete = () => resolve(true);
                    tx.onerror = () => resolve(false);
                } catch (_) {
                    resolve(false);
                }
            });
        }

        if (this.backendAvailable) {
            try {
                await fetch('/api/db', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ txId, actionName, state: this.state })
                });
            } catch (_) { /* ignore */ }
        }
    }

    /**
     * Gera senha segura compatível com RouterOS (sem caractere '$' para evitar interpolação de variável em scripts CLI).
     */
    generateStandardPassword(alias = 'RB', userPrefix = 'Adm') {
        const cleanAlias = (alias || 'RB').replace(/[^a-zA-Z0-9]/g, '').substring(0, 6).toUpperCase();
        const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
        const specials = '@#!%&*';
        let randPart = '';
        const randomValues = new Uint32Array(6);
        if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
            crypto.getRandomValues(randomValues);
            for (let i = 0; i < 4; i++) {
                randPart += chars[randomValues[i] % chars.length];
            }
            const sp1 = specials[randomValues[4] % specials.length];
            const sp2 = specials[randomValues[5] % specials.length];
            return `${userPrefix}${sp1}${cleanAlias}${sp2}${randPart}`;
        } else {
            for (let i = 0; i < 4; i++) {
                randPart += chars[Math.floor(Math.random() * chars.length)];
            }
            return `${userPrefix}#${cleanAlias}!${randPart}`;
        }
    }

    /**
     * REGRA CRÍTICA (passo_a_passo_config_rb.md Linha 1):
     * Salva as senhas geradas no cofre do banco, no arquivo físico data/senhas_provisionadas.txt e no Log
     * ANTES de enviar para a RouterBoard.
     */
    async registerGeneratedCredentialsBeforeApply(equipmentId, alias, ip, adminPassword, lansoftPassword) {
        const timestamp = new Date().toLocaleString('pt-BR');
        const record = {
            id: 'CRED-' + Date.now(),
            timestamp,
            equipmentId,
            companyAlias: alias,
            ip,
            adminUser: 'admin',
            adminPassword,
            lansoftUser: 'Lansoft',
            lansoftPassword,
            txtLine: `[${timestamp}] RB: ${alias} (ID: ${equipmentId} | IP: ${ip}) -> admin: ${adminPassword} | Lansoft: ${lansoftPassword}`
        };

        await this.executeTransaction('SAVE_CREDENTIALS_BEFORE_RB_APPLY', async (state) => {
            state.credentialsVault.unshift(record);
        });

        if (this.backendAvailable) {
            await fetch('/api/credentials-txt', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(record)
            });
        }

        await this.addStructuredLog({
            equipmentId,
            equipmentAlias: alias,
            type: 'WARNING',
            step: 'ETAPA 1 - CREDENCIAIS (PRÉ-APLICAÇÃO)',
            message: `[COFRE DE SENHAS SALVO EM ARQUIVO/BANCO ANTES DA RB] Equipamento ${alias} (${ip}) -> Usuário 'admin' Senha: "${adminPassword}" | Usuário 'Lansoft' Senha: "${lansoftPassword}"`
        });

        return record;
    }

    getCredentialsTxtContent() {
        const header = [
            '================================================================================',
            '       COFRE DE SENHAS PROVISIONADAS - MIKROTIK ROUTEROS (ADMIN & LANSOFT)      ',
            '================================================================================',
            `Gerado em: ${new Date().toLocaleString('pt-BR')}`,
            ''
        ].join('\r\n');

        if (!this.state.credentialsVault || this.state.credentialsVault.length === 0) {
            return header + '(Nenhuma senha provisionada até o momento)\r\n';
        }

        const lines = this.state.credentialsVault.map(c => c.txtLine).join('\r\n');
        return header + lines + '\r\n';
    }

    getEquipments() {
        return (this.state.equipments || []).map(eq => {
            if (!Array.isArray(eq.networkInterfaces)) {
                eq.networkInterfaces = DatabaseManager.normalizeNetworkInterfaces(eq);
            }
            if (!Array.isArray(eq.firewallRules)) {
                eq.firewallRules = DatabaseManager.normalizeFirewallRules(eq);
            }
            if (!Array.isArray(eq.attachedRoutines)) {
                eq.attachedRoutines = DatabaseManager.normalizeAttachedRoutines(eq);
            }
            const adv = DatabaseManager.normalizeAdvancedProfile(eq);
            eq.dnsServers = adv.dnsServers;
            eq.dhcpLeaseTime = adv.dhcpLeaseTime;
            eq.staticRoutes = adv.staticRoutes;
            eq.netwatchConfig = adv.netwatchConfig;
            eq.vpnConfig = adv.vpnConfig;
            eq.portRenaming = adv.portRenaming;
            return eq;
        });
    }

    getEquipmentById(id) {
        const eq = this.state.equipments.find(e => Number(e.id) === Number(id)) || null;
        if (eq) {
            if (!Array.isArray(eq.networkInterfaces)) {
                eq.networkInterfaces = DatabaseManager.normalizeNetworkInterfaces(eq);
            }
            if (!Array.isArray(eq.firewallRules)) {
                eq.firewallRules = DatabaseManager.normalizeFirewallRules(eq);
            }
            if (!Array.isArray(eq.attachedRoutines)) {
                eq.attachedRoutines = DatabaseManager.normalizeAttachedRoutines(eq);
            }
            const adv = DatabaseManager.normalizeAdvancedProfile(eq);
            eq.dnsServers = adv.dnsServers;
            eq.dhcpLeaseTime = adv.dhcpLeaseTime;
            eq.staticRoutes = adv.staticRoutes;
            eq.netwatchConfig = adv.netwatchConfig;
            eq.vpnConfig = adv.vpnConfig;
            eq.portRenaming = adv.portRenaming;
        }
        return eq;
    }

    async saveEquipment(payload) {
        const isEdit = Boolean(payload.id && this.getEquipmentById(payload.id));
        const now = new Date().toISOString();

        const networkInterfaces = DatabaseManager.normalizeNetworkInterfaces(payload);
        const firewallRules = DatabaseManager.normalizeFirewallRules(payload);
        const attachedRoutines = DatabaseManager.normalizeAttachedRoutines(payload);
        const advProfile = DatabaseManager.normalizeAdvancedProfile(payload);

        const firstBridge = networkInterfaces.find(i => i.type === 'bridge');
        const vlan10 = networkInterfaces.find(i => i.type === 'vlan' && String(i.vlanId) === '10');
        const vlan30 = networkInterfaces.find(i => i.type === 'vlan' && (String(i.vlanId) === '30' || (i.name || '').toLowerCase().includes('cliente')));
        const vlanItems = networkInterfaces.filter(i => i.type === 'vlan');

        const derivedBridgeIp = firstBridge ? firstBridge.ip : (payload.bridgeLanIp || '192.168.1.1/24');
        const derivedVlan10Ip = vlan10 ? vlan10.ip : (payload.vlan10AdmIp || '');
        const derivedVlan20Ip = vlan30 ? vlan30.ip : (payload.vlan20ClienteIp || '');
        const derivedVlansSummary = vlanItems.map(v => `${v.name} (id ${v.vlanId})`);

        const normalized = {
            id: isEdit ? Number(payload.id) : Date.now(),
            companyName: (payload.companyName || '').trim(),
            companyAlias: (payload.companyAlias || '').trim().toUpperCase().replace(/\s+/g, '-'),
            ip: (payload.ip || '192.168.88.1').trim(),
            apiPort: Number(payload.apiPort) || 8728,
            mac: (payload.mac || '00:00:00:00:00:00').trim().toUpperCase().replace(/-/g, ':'),
            username: (payload.username || 'admin').trim(),
            password: payload.password !== undefined ? payload.password : '',
            lansoftPassword: payload.lansoftPassword || '',
            isNew: Boolean(payload.isNew),
            networkInterfaces,
            firewallRules,
            attachedRoutines,
            dnsServers: advProfile.dnsServers,
            dhcpLeaseTime: advProfile.dhcpLeaseTime,
            staticRoutes: advProfile.staticRoutes,
            netwatchConfig: advProfile.netwatchConfig,
            vpnConfig: advProfile.vpnConfig,
            portRenaming: advProfile.portRenaming,
            bridgeLanIp: String(derivedBridgeIp || '192.168.1.1/24').trim(),
            vlan10AdmIp: String(derivedVlan10Ip || '').trim(),
            vlan20ClienteIp: String(derivedVlan20Ip || '').trim(),
            vlans: derivedVlansSummary,
            vpnLansoft: advProfile.vpnConfig.enabled,
            routerOsVersion: payload.routerOsVersion || '',
            model: payload.model || '',
            lastAuditAt: payload.lastAuditAt || null,
            offlineProvisioning: payload.offlineProvisioning || (isEdit && this.getEquipmentById(payload.id) ? (this.getEquipmentById(payload.id).offlineProvisioning || null) : null),
            lastDiagnostic: payload.lastDiagnostic || (isEdit && this.getEquipmentById(payload.id) ? (this.getEquipmentById(payload.id).lastDiagnostic || null) : null),
            contentFilter: payload.contentFilter || (isEdit && this.getEquipmentById(payload.id) ? (this.getEquipmentById(payload.id).contentFilter || null) : null),
            links: Array.isArray(payload.links) && payload.links.length > 0 ? payload.links : [
                {
                    name: 'WAN 1',
                    provider: 'Provedor Principal',
                    bandwidth: '500 Mbps',
                    hasFixedIp: false,
                    fixedIp: '',
                    gateway: '',
                    port: 'ether1',
                    mode: 'pppoe',
                    pppoeUser: 'cliente@provedor',
                    pppoePass: '123456',
                    isMain: true
                }
            ],
            createdAt: isEdit ? (this.getEquipmentById(payload.id).createdAt || now) : now,
            updatedAt: now
        };

        if (normalized.links.length > 0 && !normalized.links.some(l => l.isMain)) {
            normalized.links[0].isMain = true;
        }

        await this.executeTransaction(isEdit ? 'UPDATE_EQUIPMENT' : 'CREATE_EQUIPMENT', async (state) => {
            if (isEdit) {
                const idx = state.equipments.findIndex(e => Number(e.id) === Number(normalized.id));
                if (idx !== -1) {
                    if (!normalized.lansoftPassword && state.equipments[idx].lansoftPassword) {
                        normalized.lansoftPassword = state.equipments[idx].lansoftPassword;
                    }
                    state.equipments[idx] = normalized;
                }
            } else {
                state.equipments.push(normalized);
            }
        });

        await this.addStructuredLog({
            equipmentId: normalized.id,
            equipmentAlias: normalized.companyAlias,
            type: isEdit ? 'INFO' : 'SUCCESS',
            step: isEdit ? 'CADASTRO_UPDATE' : 'CADASTRO_CREATE',
            message: isEdit
                ? `Cadastro da RB ${normalized.companyAlias} (${normalized.ip}) atualizado no banco local.`
                : `Novo equipamento ${normalized.companyAlias} (${normalized.ip}) cadastrado [${normalized.isNew ? 'NOVO DO ZERO' : 'PRODUÇÃO'}].`
        });

        return normalized;
    }

    async deleteEquipment(id) {
        const target = this.getEquipmentById(id);
        if (!target) return false;

        await this.executeTransaction('DELETE_EQUIPMENT', async (state) => {
            state.equipments = state.equipments.filter(e => Number(e.id) !== Number(id));
        });

        await this.addStructuredLog({
            equipmentId: target.id,
            equipmentAlias: target.companyAlias,
            type: 'WARNING',
            step: 'INVENTORY_DELETE',
            message: `Equipamento ${target.companyAlias} (${target.ip}) removido do inventário.`
        });

        return true;
    }

    async addStructuredLog({ equipmentId = 'SYSTEM', equipmentAlias = 'SYSTEM', type = 'INFO', step = 'GERAL', message = '' }) {
        const validTypes = ['INFO', 'SUCCESS', 'WARNING', 'ERROR'];
        const normalizedType = validTypes.includes(type) ? type : 'INFO';
        const entry = {
            id: 'LOG-' + Date.now() + '-' + Math.random().toString(36).substring(2, 6),
            timestamp: new Date().toLocaleString('pt-BR'),
            isoTimestamp: new Date().toISOString(),
            equipmentId,
            equipmentAlias,
            type: normalizedType,
            step,
            message
        };

        await this.executeTransaction('APPEND_LOG', async (state) => {
            state.logs.unshift(entry);
            if (state.logs.length > 1000) {
                state.logs.length = 1000;
            }
        });

        if (typeof window !== 'undefined') {
            window.dispatchEvent(new CustomEvent('rbm:log-added', { detail: entry }));
        }

        return entry;
    }

    async clearLogs() {
        await this.executeTransaction('CLEAR_LOGS', async (state) => {
            state.logs = [];
        });
        await this.addStructuredLog({
            equipmentId: 'SYSTEM',
            equipmentAlias: 'CORE-DB',
            type: 'INFO',
            step: 'LOG_MAINTENANCE',
            message: 'Histórico de logs reiniciado pelo operador.'
        });
    }

    async importJsonDatabase(jsonString) {
        const parsed = JSON.parse(jsonString);
        if (!parsed || !Array.isArray(parsed.equipments)) {
            throw new Error('Estrutura JSON inválida: o campo "equipments" (array) é obrigatório.');
        }
        await this.executeTransaction('IMPORT_JSON_DB', async (state) => {
            state.equipments = parsed.equipments;
            if (Array.isArray(parsed.logs)) state.logs = parsed.logs;
            if (Array.isArray(parsed.credentialsVault)) state.credentialsVault = parsed.credentialsVault;
        });
        await this.addStructuredLog({
            equipmentId: 'SYSTEM',
            equipmentAlias: 'CORE-DB',
            type: 'SUCCESS',
            step: 'DB_IMPORT',
            message: `Base de dados importada com sucesso (${parsed.equipments.length} equipamentos).`
        });
        return true;
    }

    // =========================================================================
    // CATÁLOGO DE COMANDOS, ETAPAS E ROTINAS DE AUTOMAÇÃO
    // =========================================================================

    extractVariablesFromTemplate(templateStr = '') {
        const vars = [];
        const regex = /\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g;
        let m;
        while ((m = regex.exec(templateStr)) !== null) {
            if (!vars.includes(m[1])) vars.push(m[1]);
        }
        return vars;
    }

    getAutomationCommands() {
        return [...(this.state.automationCommands || [])];
    }

    getAutomationCommandById(id) {
        return (this.state.automationCommands || []).find(c => String(c.id) === String(id)) || null;
    }

    async saveAutomationCommand(cmdPayload) {
        const isEdit = Boolean(cmdPayload.id && this.getAutomationCommandById(cmdPayload.id));
        const detectedVars = this.extractVariablesFromTemplate(cmdPayload.commandTemplate || '');
        const existingInputs = Array.isArray(cmdPayload.inputs) ? cmdPayload.inputs : [];

        const normalizedInputs = detectedVars.map(vKey => {
            const found = existingInputs.find(inp => inp.key === vKey);
            return {
                key: vKey,
                label: (found && found.label) ? found.label : vKey,
                defaultValue: (found && found.defaultValue !== undefined) ? found.defaultValue : '',
                placeholder: (found && found.placeholder) ? found.placeholder : `Valor para {{${vKey}}}`
            };
        });

        const isFw = Boolean(
            cmdPayload.isFirewall ||
            /\/ip\s+firewall|\/ip\/firewall/i.test(cmdPayload.commandTemplate || '') ||
            (cmdPayload.category || '').toLowerCase().includes('firewall')
        );

        if (isFw && !normalizedInputs.some(i => i.key === 'fw_position')) {
            const foundFw = existingInputs.find(inp => inp.key === 'fw_position');
            normalizedInputs.push({
                key: 'fw_position',
                label: 'Posição da Regra no Firewall (TOP, BOTTOM, 1, 2, 3...)',
                defaultValue: (foundFw && foundFw.defaultValue) || cmdPayload.firewallPosition || '1',
                placeholder: 'Ex: 1, 2, 3, TOP, BOTTOM'
            });
        }

        const record = {
            id: isEdit ? String(cmdPayload.id) : ('CMD-' + Date.now()),
            name: (cmdPayload.name || 'Novo Comando RouterOS').trim(),
            category: (cmdPayload.category || 'Customizado').trim(),
            commandTemplate: (cmdPayload.commandTemplate || '').trim(),
            requiresInput: Boolean(cmdPayload.requiresInput !== undefined ? cmdPayload.requiresInput : (normalizedInputs.length > 0)),
            isFirewall: isFw,
            firewallPosition: isFw ? (cmdPayload.firewallPosition || '1') : '',
            inputs: normalizedInputs,
            updatedAt: new Date().toISOString()
        };

        await this.executeTransaction(isEdit ? 'UPDATE_AUTOMATION_CMD' : 'CREATE_AUTOMATION_CMD', async (state) => {
            if (!Array.isArray(state.automationCommands)) state.automationCommands = [];
            if (isEdit) {
                const idx = state.automationCommands.findIndex(c => String(c.id) === String(record.id));
                if (idx !== -1) state.automationCommands[idx] = record;
            } else {
                state.automationCommands.push(record);
            }
        });

        await this.addStructuredLog({
            equipmentId: 'AUTOMATION',
            equipmentAlias: 'BASE-COMANDOS',
            type: 'INFO',
            step: isEdit ? 'CMD_UPDATE' : 'CMD_CREATE',
            message: `Comando/Etapa "${record.name}" (${record.id}) salvo na Base de Automação.`
        });

        return record;
    }

    async deleteAutomationCommand(id) {
        const target = this.getAutomationCommandById(id);
        if (!target) return false;

        await this.executeTransaction('DELETE_AUTOMATION_CMD', async (state) => {
            state.automationCommands = (state.automationCommands || []).filter(c => String(c.id) !== String(id));
        });
        return true;
    }

    getAutomationRoutines() {
        return [...(this.state.automationRoutines || [])];
    }

    getAutomationRoutineById(id) {
        return (this.state.automationRoutines || []).find(r => String(r.id) === String(id)) || null;
    }

    async saveAutomationRoutine(routinePayload) {
        const isEdit = Boolean(routinePayload.id && this.getAutomationRoutineById(routinePayload.id));
        const record = {
            id: isEdit ? String(routinePayload.id) : ('ROT-' + Date.now()),
            name: (routinePayload.name || 'Nova Rotina de Automação').trim(),
            description: (routinePayload.description || '').trim(),
            steps: Array.isArray(routinePayload.steps) ? routinePayload.steps.map((s, idx) => ({
                stepId: s.stepId || (`STEP-${idx + 1}-${Date.now()}`),
                commandId: s.commandId || '',
                name: (s.name || `Passo ${idx + 1}`).trim(),
                commandTemplate: (s.commandTemplate || '').trim(),
                requiresInput: Boolean(s.requiresInput),
                isFirewall: Boolean(s.isFirewall || /\/ip\s+firewall|\/ip\/firewall/i.test(s.commandTemplate || '')),
                firewallPosition: s.firewallPosition || ''
            })) : [],
            updatedAt: new Date().toISOString()
        };

        await this.executeTransaction(isEdit ? 'UPDATE_AUTOMATION_ROUTINE' : 'CREATE_AUTOMATION_ROUTINE', async (state) => {
            if (!Array.isArray(state.automationRoutines)) state.automationRoutines = [];
            if (isEdit) {
                const idx = state.automationRoutines.findIndex(r => String(r.id) === String(record.id));
                if (idx !== -1) state.automationRoutines[idx] = record;
            } else {
                state.automationRoutines.push(record);
            }
        });

        await this.addStructuredLog({
            equipmentId: 'AUTOMATION',
            equipmentAlias: 'ROTINAS',
            type: 'SUCCESS',
            step: isEdit ? 'ROUTINE_UPDATE' : 'ROUTINE_CREATE',
            message: `Rotina "${record.name}" com ${record.steps.length} etapa(s) salva no catálogo de automação.`
        });

        return record;
    }

    async deleteAutomationRoutine(id) {
        const target = this.getAutomationRoutineById(id);
        if (!target) return false;

        await this.executeTransaction('DELETE_AUTOMATION_ROUTINE', async (state) => {
            state.automationRoutines = (state.automationRoutines || []).filter(r => String(r.id) !== String(id));
        });
        return true;
    }

    // =========================================================================
    // MONETIZAÇÃO WIFI: PLANOS E LOTES DE VOUCHERS
    // =========================================================================
    getWifiPlans() {
        return [...(this.state.wifiPlans || [])];
    }

    getWifiPlanById(id) {
        return (this.state.wifiPlans || []).find(p => String(p.id) === String(id)) || null;
    }

    async saveWifiPlan(payload = {}) {
        const existing = payload.id ? this.getWifiPlanById(payload.id) : null;
        const record = {
            id: existing ? String(existing.id) : ('WIFIPLAN-' + Date.now()),
            name: String(payload.name || 'Plano WiFi').trim(),
            durationMinutes: Math.max(1, parseInt(payload.durationMinutes, 10) || 60),
            rateLimitKbps: String(payload.rateLimitKbps || '2M/2M').trim(),
            dataLimitMB: Math.max(0, parseInt(payload.dataLimitMB, 10) || 0),
            sharedUsers: Math.max(1, parseInt(payload.sharedUsers, 10) || 1),
            price: Math.max(0, Number(payload.price) || 0),
            description: String(payload.description || '').trim(),
            updatedAt: new Date().toISOString()
        };
        await this.executeTransaction(existing ? 'UPDATE_WIFI_PLAN' : 'CREATE_WIFI_PLAN', async (state) => {
            if (!Array.isArray(state.wifiPlans)) state.wifiPlans = [];
            if (existing) {
                const idx = state.wifiPlans.findIndex(p => String(p.id) === String(record.id));
                if (idx !== -1) state.wifiPlans[idx] = record;
            } else {
                state.wifiPlans.push(record);
            }
        });
        await this.addStructuredLog({ equipmentId: 'WIFI', equipmentAlias: 'MONETIZACAO_WIFI', type: 'SUCCESS', step: 'WIFI_PLAN_SAVE', message: `Plano WiFi "${record.name}" (${record.durationMinutes} min, ${record.rateLimitKbps}, R$ ${record.price.toFixed(2)}) salvo.` });
        return record;
    }

    async deleteWifiPlan(id) {
        await this.executeTransaction('DELETE_WIFI_PLAN', async (state) => {
            state.wifiPlans = (state.wifiPlans || []).filter(p => String(p.id) !== String(id));
        });
        return true;
    }

    getVoucherBatches() {
        return [...(this.state.voucherBatches || [])];
    }

    getVoucherBatchById(id) {
        return (this.state.voucherBatches || []).find(b => String(b.id) === String(id)) || null;
    }

    async saveVoucherBatch(batch = {}) {
        const record = JSON.parse(JSON.stringify(batch));
        await this.executeTransaction('SAVE_VOUCHER_BATCH', async (state) => {
            if (!Array.isArray(state.voucherBatches)) state.voucherBatches = [];
            const idx = state.voucherBatches.findIndex(b => String(b.id) === String(record.id));
            if (idx !== -1) state.voucherBatches[idx] = record;
            else state.voucherBatches.unshift(record);
        });
        return record;
    }

    async deleteVoucherBatch(id) {
        await this.executeTransaction('DELETE_VOUCHER_BATCH', async (state) => {
            state.voucherBatches = (state.voucherBatches || []).filter(b => String(b.id) !== String(id));
        });
        await this.addStructuredLog({ equipmentId: 'WIFI', equipmentAlias: 'MONETIZACAO_WIFI', type: 'WARNING', step: 'WIFI_BATCH_DELETE', message: `Lote de vouchers ${id} removido do banco local.` });
        return true;
    }

    async setVoucherSold(batchId, code, sold = true) {
        let updated = null;
        await this.executeTransaction('UPDATE_VOUCHER_SALE', async (state) => {
            const batch = (state.voucherBatches || []).find(b => String(b.id) === String(batchId));
            if (!batch || !Array.isArray(batch.vouchers)) return;
            const v = batch.vouchers.find(x => String(x.code) === String(code));
            if (!v) return;
            v.sold = Boolean(sold);
            v.soldAt = sold ? new Date().toISOString() : null;
            updated = batch;
        });
        if (updated) {
            await this.addStructuredLog({ equipmentId: 'WIFI', equipmentAlias: 'MONETIZACAO_WIFI', type: 'INFO', step: sold ? 'WIFI_VOUCHER_SOLD' : 'WIFI_VOUCHER_AVAILABLE', message: `Voucher ${code} do lote ${batchId} marcado como ${sold ? 'VENDIDO' : 'DISPONIVEL'}.` });
        }
        return updated;
    }

    exportJsonDatabase() {
        return JSON.stringify(this.state, null, 2);
    }
}

window.DatabaseManager = DatabaseManager;
