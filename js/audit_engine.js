/**
 * @fileoverview Módulo 4: Motor de Auditoria e Leitura em Tempo Real da RB (Compare & Sync - 100% Produção Real).
 * Conecta-se exclusivamente à RouterBoard física via API 8728/8729 (/api/routeros/audit)
 * extraindo todas as tabelas reais da RB e comparando com a Base Local.
 */

class AuditEngine {
    constructor(dbManager, connectionEngine) {
        this.db = dbManager;
        this.conn = connectionEngine;
        this.lastLiveReadCache = new Map();
    }

    /**
     * Lê a configuração em tempo real diretamente da RB física e executa o comparativo (Local vs. Real).
     * @param {number|string} equipmentId
     */
    async inspectAndCompare(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) {
            throw new Error('Equipamento não encontrado na base local.');
        }

        if (!this.db.backendAvailable) {
            throw new Error('Servidor local (node server.js) não está ativo. Execute "node server.js" para auditar a RB física.');
        }

        await this.db.addStructuredLog({
            equipmentId: eq.id,
            equipmentAlias: eq.companyAlias,
            type: 'INFO',
            step: 'AUDITORIA_LEITURA_RB',
            message: `Lendo configuração real via API 8728 na RB ${eq.companyAlias} (${eq.ip})...`
        });

        // Tenta ler pelo IP atual de acesso e, se necessário, pelo IP da Bridge_LAN ou 192.168.88.1
        const candidateIps = [...new Set([
            eq.ip,
            (eq.bridgeLanIp || '').split('/')[0],
            '192.168.88.1'
        ].filter(Boolean))];

        let rbReal = null;
        let lastError = null;
        let answeredIp = eq.ip;

        for (const targetIp of candidateIps) {
            try {
                const res = await fetch('/api/routeros/audit', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        ip: targetIp,
                        mac: eq.mac || '',
                        fallbackHosts: candidateIps,
                        port: Number(eq.apiPort) || 8728,
                        username: eq.username || 'admin',
                        password: eq.password || ''
                    })
                });
                const data = await res.json();
                if (data.ok && data.liveState) {
                    rbReal = data.liveState;
                    answeredIp = targetIp;
                    this.lastLiveReadCache.set(Number(eq.id), rbReal);
                    break;
                } else {
                    lastError = data.error;
                }
            } catch (err) {
                lastError = err.message;
            }
        }

        if (!rbReal) {
            const errMsg = `Não foi possível ler a RB física ${eq.companyAlias} (IPs testados: ${candidateIps.join(', ')}): ${lastError || 'Sem resposta na porta 8728.'}`;
            await this.db.addStructuredLog({
                equipmentId: eq.id,
                equipmentAlias: eq.companyAlias,
                type: 'ERROR',
                step: 'AUDITORIA_ERRO_CONEXAO',
                message: errMsg
            });
            throw new Error(errMsg);
        }

        const localNetIfaces = Array.isArray(eq.networkInterfaces)
            ? eq.networkInterfaces
            : window.DatabaseManager.normalizeNetworkInterfaces(eq);
        const realNetIfaces = Array.isArray(rbReal.networkInterfaces) ? rbReal.networkInterfaces : [];

        const formatIfacesSummary = (list, filterType) => {
            const items = list.filter(i => i.type === filterType);
            if (items.length === 0) return 'Nenhuma';
            return items.map(i => {
                if (i.type === 'bridge') {
                    return `${i.name} [IP: ${i.ip || '-'} | Pool: ${i.dhcpPool || '-'} | Portas: ${i.ports || '-'}]`;
                }
                return `${i.name} (ID ${i.vlanId}) [IP: ${i.ip || '-'} | Pool: ${i.dhcpPool || '-'} | Sai por: ${i.parentInterface || 'Bridge_LAN'}]`;
            }).join(' ; ');
        };

        const expectedBridgesStr = formatIfacesSummary(localNetIfaces, 'bridge');
        const realBridgesStr = formatIfacesSummary(realNetIfaces, 'bridge');
        const expectedVlansStr = formatIfacesSummary(localNetIfaces, 'vlan');
        const realVlansStr = formatIfacesSummary(realNetIfaces, 'vlan');

        const expectedUsers = 'admin, Lansoft';
        const realUsers = Array.isArray(rbReal.users) ? rbReal.users.join(', ') : 'admin';

        const expectedInterfaces = 'ether1-WAN1, ether2-WAN2, ether3-LAN, ether4-LAN, ether5-LAN';
        const realInterfaces = Array.isArray(rbReal.interfaces) ? rbReal.interfaces.join(', ') : '';

        const expectedMainLink = (eq.links && eq.links.find(l => l.isMain)) || (eq.links && eq.links[0]) || { provider: 'N/I', mode: 'pppoe', port: 'ether1' };
        const realMainLink = (rbReal.links && rbReal.links.find(l => l.isMain)) || (rbReal.links && rbReal.links[0]) || { provider: 'N/I', mode: 'dhcp', port: 'ether1' };

        const expectedLinksSummary = `${expectedMainLink.provider || 'WAN1'} (${(expectedMainLink.mode || 'pppoe').toUpperCase()} em ${expectedMainLink.port || 'ether1'}) [Total: ${(eq.links || []).length}]`;
        const realLinksSummary = `${realMainLink.provider || 'WAN1'} (${(realMainLink.mode || 'dhcp').toUpperCase()} em ${realMainLink.port || 'ether1'}) [Total: ${(rbReal.links || []).length}]`;

        const localFw = Array.isArray(eq.firewallRules)
            ? eq.firewallRules
            : window.DatabaseManager.normalizeFirewallRules(eq);
        const realFw = Array.isArray(rbReal.firewallRules) ? rbReal.firewallRules : [];
        const formatFwSummary = (list) => {
            if (!list || list.length === 0) return 'Nenhuma regra';
            return list.map(r => `[${r.table}/${r.chain}] ${r.action}${r.protocol ? ' ' + r.protocol : ''}${r.dstPort ? ':' + r.dstPort : ''}${r.srcAddress ? ' src=' + r.srcAddress : ''}${r.dstAddress ? ' dst=' + r.dstAddress : ''} (#${r.position || 'AUTO'})`).join(' | ');
        };
        const expectedFwStr = formatFwSummary(localFw);
        const realFwStr = formatFwSummary(realFw);

        const localRoutes = Array.isArray(eq.staticRoutes) ? eq.staticRoutes : [];
        const realRoutes = Array.isArray(rbReal.staticRoutes) ? rbReal.staticRoutes : [];
        const expectedRoutesStr = localRoutes.length > 0
            ? localRoutes.map(rt => `${rt.dstAddress} -> ${rt.gateway} (dist ${rt.distance || 1})`).join(' | ')
            : 'Nenhuma rota estática extra';
        const realRoutesStr = realRoutes.length > 0
            ? realRoutes.map(rt => `${rt.dstAddress} -> ${rt.gateway} (dist ${rt.distance || 1})`).join(' | ')
            : 'Nenhuma rota estática extra';

        const fieldsComparison = [
            {
                fieldKey: 'identity',
                label: 'System Identity (Alias)',
                localValue: eq.companyAlias,
                realValue: rbReal.identity,
                isMatch: eq.companyAlias === rbReal.identity
            },
            {
                fieldKey: 'bridges',
                label: 'Interfaces Tipo Bridge (IP, Pool DHCP e Portas)',
                localValue: expectedBridgesStr,
                realValue: realBridgesStr,
                isMatch: expectedBridgesStr === realBridgesStr
            },
            {
                fieldKey: 'vlans',
                label: 'Interfaces Tipo VLAN (ID, IP, Pool DHCP e Interface de Saída)',
                localValue: expectedVlansStr,
                realValue: realVlansStr,
                isMatch: expectedVlansStr === realVlansStr
            },
            {
                fieldKey: 'firewallRules',
                label: 'Regras de Firewall & NAT Declaradas (Com Posição na Tabela)',
                localValue: `${localFw.length} regra(s): ${expectedFwStr}`,
                realValue: `${realFw.length} regra(s): ${realFwStr}`,
                isMatch: expectedFwStr === realFwStr
            },
            {
                fieldKey: 'staticRoutesAndDns',
                label: 'DNS, Lease DHCP & Rotas Estáticas Extras',
                localValue: `DNS: ${eq.dnsServers || '8.8.8.8,1.1.1.1'} | Rotas: ${expectedRoutesStr}`,
                realValue: `DNS: ${rbReal.dnsServers || '8.8.8.8,1.1.1.1'} | Rotas: ${realRoutesStr}`,
                isMatch: expectedRoutesStr === realRoutesStr && (eq.dnsServers || '8.8.8.8,1.1.1.1') === (rbReal.dnsServers || '8.8.8.8,1.1.1.1')
            },
            {
                fieldKey: 'interfaces',
                label: 'Nomenclatura das Interfaces Físicas',
                localValue: expectedInterfaces,
                realValue: realInterfaces,
                isMatch: expectedInterfaces === realInterfaces
            },
            {
                fieldKey: 'users',
                label: 'Usuários de Gerência (admin + Lansoft)',
                localValue: expectedUsers,
                realValue: realUsers,
                isMatch: Boolean(rbReal.hasLansoftUser)
            },
            {
                fieldKey: 'links',
                label: 'Links WAN & Rotas Padrão (Distância 1 e 2)',
                localValue: expectedLinksSummary,
                realValue: realLinksSummary,
                isMatch: expectedLinksSummary === realLinksSummary
            },
            {
                fieldKey: 'securityAndFailover',
                label: 'Failover Netwatch & VPN Corporativa (OpenVPN/WireGuard)',
                localValue: `Netwatch: ${(eq.netwatchConfig && eq.netwatchConfig.host) || '8.8.8.8'} | VPN: ${eq.vpnLansoft ? `${String((eq.vpnConfig && eq.vpnConfig.type) || 'openvpn').toUpperCase()} (${(eq.vpnConfig && eq.vpnConfig.connectTo) || '187.49.176.134'})` : 'Inativa'}`,
                realValue: `Netwatch: ${rbReal.netwatchConfigured ? ((rbReal.netwatchConfig && rbReal.netwatchConfig.host) || '8.8.8.8') : 'Ausente'} | VPN: ${rbReal.vpnLansoft ? `${String((rbReal.vpnConfig && rbReal.vpnConfig.type) || 'openvpn').toUpperCase()} (${(rbReal.vpnConfig && rbReal.vpnConfig.connectTo) || '187.49.176.134'})` : 'Inativa'}`,
                isMatch: Boolean(rbReal.netwatchConfigured) === Boolean(!eq.netwatchConfig || eq.netwatchConfig.enabled !== false)
            }
        ];

        const divergences = fieldsComparison.filter(f => !f.isMatch);
        const hasDivergences = divergences.length > 0;

        await this.db.addStructuredLog({
            equipmentId: eq.id,
            equipmentAlias: eq.companyAlias,
            type: hasDivergences ? 'WARNING' : 'SUCCESS',
            step: 'AUDITORIA_RESULTADO',
            message: `[LEITURA REAL DA RB ${answeredIp}] ${rbReal.boardName} (RouterOS ${rbReal.routerOsVersion}) — ${hasDivergences ? `${divergences.length} divergência(s) encontrada(s)` : '100% em conformidade com a Base Local'}.`
        });

        return {
            equipment: eq,
            answeredIp,
            rbReal,
            inspectedAt: new Date().toLocaleString('pt-BR'),
            fieldsComparison,
            divergences,
            hasDivergences
        };
    }

    /**
     * Opção 1 da Auditoria:
     * "Deseja atualizar a base local com os dados atuais da RB?"
     */
    async syncRbToLocalDatabase(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) throw new Error('Equipamento não localizado.');

        const rbReal = this.lastLiveReadCache.get(Number(eq.id));
        if (!rbReal) {
            throw new Error('Execute a leitura da RB antes de sincronizar.');
        }

        const updated = await this.db.saveEquipment({
            ...eq,
            companyAlias: rbReal.identity || eq.companyAlias,
            networkInterfaces: Array.isArray(rbReal.networkInterfaces) && rbReal.networkInterfaces.length > 0
                ? JSON.parse(JSON.stringify(rbReal.networkInterfaces))
                : eq.networkInterfaces,
            firewallRules: Array.isArray(rbReal.firewallRules) && rbReal.firewallRules.length > 0
                ? JSON.parse(JSON.stringify(rbReal.firewallRules))
                : eq.firewallRules,
            staticRoutes: Array.isArray(rbReal.staticRoutes)
                ? JSON.parse(JSON.stringify(rbReal.staticRoutes))
                : eq.staticRoutes,
            dnsServers: rbReal.dnsServers || eq.dnsServers,
            dhcpLeaseTime: rbReal.dhcpLeaseTime || eq.dhcpLeaseTime,
            netwatchConfig: rbReal.netwatchConfig || eq.netwatchConfig,
            vpnConfig: rbReal.vpnConfig
                ? {
                    ...(eq.vpnConfig || {}),
                    ...rbReal.vpnConfig,
                    password: rbReal.vpnConfig.password || (eq.vpnConfig && eq.vpnConfig.password) || '',
                    certificateFileName: (eq.vpnConfig && eq.vpnConfig.certificateFileName) || rbReal.vpnConfig.certificateFileName || '',
                    certificateFolder: (eq.vpnConfig && eq.vpnConfig.certificateFolder) || rbReal.vpnConfig.certificateFolder || '',
                    certificatePassphrase: (eq.vpnConfig && eq.vpnConfig.certificatePassphrase) || '',
                    certificateName: rbReal.vpnConfig.certificateName || (eq.vpnConfig && eq.vpnConfig.certificateName) || ''
                }
                : eq.vpnConfig,
            portRenaming: rbReal.portRenaming || eq.portRenaming,
            bridgeLanIp: (rbReal.bridgeLanIp && rbReal.bridgeLanIp !== '(ausente)') ? rbReal.bridgeLanIp : eq.bridgeLanIp,
            vlan10AdmIp: (rbReal.vlan10AdmIp && rbReal.vlan10AdmIp !== '(ausente)') ? rbReal.vlan10AdmIp : eq.vlan10AdmIp,
            vlan20ClienteIp: (rbReal.vlan20ClienteIp && rbReal.vlan20ClienteIp !== '(ausente)') ? rbReal.vlan20ClienteIp : eq.vlan20ClienteIp,
            vlans: Array.isArray(rbReal.vlans) && rbReal.vlans.length > 0 ? [...rbReal.vlans] : eq.vlans,
            links: Array.isArray(rbReal.links) && rbReal.links.length > 0 ? JSON.parse(JSON.stringify(rbReal.links)) : eq.links,
            routerOsVersion: rbReal.routerOsVersion || eq.routerOsVersion,
            model: rbReal.boardName || eq.model,
            lastAuditAt: new Date().toISOString()
        });

        await this.db.addStructuredLog({
            equipmentId: updated.id,
            equipmentAlias: updated.companyAlias,
            type: 'SUCCESS',
            step: 'AUDITORIA_SYNC_LOCAL',
            message: `Base de dados local sincronizada com os dados reais extraídos da RB ${updated.companyAlias} (${updated.ip}).`
        });

        return updated;
    }
}

window.AuditEngine = AuditEngine;
