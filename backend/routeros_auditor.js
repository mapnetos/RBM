/**
 * @fileoverview Módulo Backend 5: Extrator e Auditor Real de Configurações MikroTik RouterOS.
 * Conecta-se exclusivamente à RouterBoard física via API (8728/8729) e extrai todas as tabelas reais.
 */

const { RouterOSApiClient } = require('./routeros_api_client');

class RouterOSRealAuditor {
    /**
     * Extrai todas as configurações reais de uma RouterBoard física via API 8728/8729.
     * @param {Object} connParams { ip, port, username, password }
     */
    static async readLiveConfiguration(connParams) {
        const { client, connectedHost, bootstrappedViaMac } = await RouterOSApiClient.connectWithFallback({
            host: connParams.ip,
            port: connParams.port || 8728,
            username: connParams.username || 'admin',
            passwords: [connParams.password || '', ''],
            mac: connParams.mac || '',
            fallbackHosts: connParams.fallbackHosts || ['192.168.88.1', '192.168.1.1']
        });

        try {
            const safeQuery = async (cmd) => {
                try {
                    const res = await client.sendCommand([cmd]);
                    return res.records || [];
                } catch (_) {
                    return [];
                }
            };

            const [
                identityRecs,
                resourceRecs,
                ethernetRecs,
                bridgeRecs,
                bridgePortRecs,
                vlanRecs,
                ipAddressRecs,
                routeRecs,
                pppoeRecs,
                dhcpClientRecs,
                listMemberRecs,
                natRecs,
                filterRecs,
                mangleRecs,
                poolRecs,
                dhcpServerRecs,
                dnsRecs,
                netwatchRecs,
                userRecs,
                l2tpRecs,
                ovpnClientRecs,
                wireguardRecs,
                wireguardPeerRecs,
                certificateRecs
            ] = await Promise.all([
                safeQuery('/system/identity/print'),
                safeQuery('/system/resource/print'),
                safeQuery('/interface/ethernet/print'),
                safeQuery('/interface/bridge/print'),
                safeQuery('/interface/bridge/port/print'),
                safeQuery('/interface/vlan/print'),
                safeQuery('/ip/address/print'),
                safeQuery('/ip/route/print'),
                safeQuery('/interface/pppoe-client/print'),
                safeQuery('/ip/dhcp-client/print'),
                safeQuery('/interface/list/member/print'),
                safeQuery('/ip/firewall/nat/print'),
                safeQuery('/ip/firewall/filter/print'),
                safeQuery('/ip/firewall/mangle/print'),
                safeQuery('/ip/pool/print'),
                safeQuery('/ip/dhcp-server/print'),
                safeQuery('/ip/dns/print'),
                safeQuery('/tool/netwatch/print'),
                safeQuery('/user/print'),
                safeQuery('/interface/l2tp-client/print'),
                safeQuery('/interface/ovpn-client/print'),
                safeQuery('/interface/wireguard/print'),
                safeQuery('/interface/wireguard/peers/print'),
                safeQuery('/certificate/print')
            ]);

            const identity = (identityRecs[0] && identityRecs[0].name) ? identityRecs[0].name : 'MikroTik';
            const resource = resourceRecs[0] || {};

            const interfaces = ethernetRecs
                .slice(0, 5)
                .map(eth => eth.name);

            const findIpOnInterface = (ifaceName) => {
                const matches = ipAddressRecs.filter(a =>
                    (a.interface || '').toLowerCase() === ifaceName.toLowerCase() && a.disabled !== 'true'
                );
                if (matches.length === 0) return '(ausente)';
                // Se houver mais de um IP (ex: 192.168.88.1/24 e 192.168.1.1/24), prioriza o que não é 192.168.88.1/24
                const nonDef = matches.find(m => !String(m.address).startsWith('192.168.88.'));
                return (nonDef || matches[0]).address;
            };

            const bridgeLanIp = findIpOnInterface('Bridge_LAN') !== '(ausente)'
                ? findIpOnInterface('Bridge_LAN')
                : (findIpOnInterface('bridge') !== '(ausente)' ? findIpOnInterface('bridge') : (ipAddressRecs[0]?.address || '(ausente)'));

            const vlan10AdmIp = findIpOnInterface('vlan10-ADM');
            const vlan20ClienteIp = findIpOnInterface('vlan20-CLIENTE');

            const findPoolOnInterface = (ifaceName) => {
                const srv = dhcpServerRecs.find(s =>
                    (s.interface || '').toLowerCase() === ifaceName.toLowerCase() && s.disabled !== 'true'
                );
                if (!srv || !srv['address-pool'] || srv['address-pool'] === 'static-only') return '-';
                const poolObj = poolRecs.find(p => (p.name || '').toLowerCase() === srv['address-pool'].toLowerCase());
                if (!poolObj || !poolObj.ranges) return srv['address-pool'];
                // Simplifica se for na mesma sub-rede /24 (ex: 192.168.1.100-192.168.1.250 -> 100-250)
                const m = String(poolObj.ranges).match(/^(\d+\.\d+\.\d+)\.(\d+)-(\d+\.\d+\.\d+)\.(\d+)$/);
                if (m && m[1] === m[3]) {
                    return `${m[2]}-${m[4]}`;
                }
                return poolObj.ranges;
            };

            const networkInterfaces = [];
            for (const b of bridgeRecs) {
                const bName = b.name || 'Bridge_LAN';
                const bIp = findIpOnInterface(bName);
                const bPorts = bridgePortRecs
                    .filter(bp => (bp.bridge || '').toLowerCase() === bName.toLowerCase())
                    .map(bp => {
                        const pName = bp.interface || '';
                        const m = pName.match(/^ether(\d+)/i);
                        return m ? m[1] : pName;
                    });
                networkInterfaces.push({
                    type: 'bridge',
                    name: bName,
                    vlanId: '',
                    ip: bIp === '(ausente)' ? '-' : bIp,
                    dhcpPool: findPoolOnInterface(bName),
                    ports: bPorts.join(',') || '-',
                    parentInterface: ''
                });
            }

            for (const v of vlanRecs) {
                const vName = v.name || `vlan${v['vlan-id']}`;
                const vIp = findIpOnInterface(vName);
                networkInterfaces.push({
                    type: 'vlan',
                    name: vName,
                    vlanId: String(v['vlan-id'] || ''),
                    ip: vIp === '(ausente)' ? '-' : vIp,
                    dhcpPool: findPoolOnInterface(vName),
                    ports: '',
                    parentInterface: v.interface || 'Bridge_LAN'
                });
            }

            const vlans = vlanRecs.map(v => `${v.name} (id ${v['vlan-id']})`);

            const users = userRecs.map(u => u.name);
            const hasLansoftUser = users.some(u => u.toLowerCase() === 'lansoft');

            const wanListsConfigured = listMemberRecs.some(m => m.list === 'WAN') && listMemberRecs.some(m => m.list === 'LAN');
            const natMasqueradeConfigured = natRecs.some(n => n.action === 'masquerade' && (n['out-interface-list'] === 'WAN' || Boolean(n['out-interface'])));
            const dnsDropRuleConfigured = filterRecs.some(f =>
                f.chain === 'input' &&
                f.action === 'drop' &&
                String(f['dst-port'] || '').includes('53')
            );

            const bridgePool = poolRecs.find(p => (p.name || '').toLowerCase().includes('bridge_lan')) || poolRecs[0];
            const dhcpPoolRestricted = Boolean(bridgePool && String(bridgePool.ranges || '').endsWith('.199'));

            const netwatchConfigured = netwatchRecs.some(nw => Boolean(nw.host));
            const vpnLansoft = l2tpRecs.some(l => (l.name || '').toLowerCase().includes('lansoft') || Boolean(l['connect-to'])) ||
                ovpnClientRecs.length > 0 || wireguardRecs.length > 0;

            // Extrai todas as Regras de Firewall estáticas reais da RB (NAT, Filter, Mangle) preservando a posição exata
            const firewallRules = [];
            const extractFwTable = (recs, tableName) => {
                const staticRecs = recs.filter(r => r.dynamic !== 'true' && r.disabled !== 'true');
                staticRecs.forEach((r, idx) => {
                    firewallRules.push({
                        table: tableName,
                        chain: r.chain || '',
                        action: r.action || 'accept',
                        protocol: r.protocol || '',
                        srcAddress: r['src-address'] || '',
                        dstAddress: r['dst-address'] || '',
                        dstPort: r['dst-port'] || '',
                        inInterface: r['in-interface-list'] ? `LIST:${r['in-interface-list']}` : (r['in-interface'] || ''),
                        outInterface: r['out-interface-list'] ? `LIST:${r['out-interface-list']}` : (r['out-interface'] || ''),
                        toAddresses: r['to-addresses'] || '',
                        toPorts: r['to-ports'] || '',
                        position: String(idx + 1),
                        comment: r.comment || `${tableName}_${idx + 1}`
                    });
                });
            };
            extractFwTable(natRecs, 'nat');
            extractFwTable(filterRecs, 'filter');
            extractFwTable(mangleRecs, 'mangle');

            // Extrai Rotas Estáticas extras da RB (excluindo rotas dinâmicas e rotas padrão 0.0.0.0/0 dos links WAN)
            const staticRoutes = routeRecs
                .filter(r => r.dynamic !== 'true' && r.disabled !== 'true' && r['dst-address'] && r['dst-address'] !== '0.0.0.0/0')
                .map((r, idx) => ({
                    dstAddress: r['dst-address'],
                    gateway: r.gateway || '',
                    distance: String(r.distance || '1'),
                    comment: r.comment || `Rota_${idx + 1}`
                }));

            const dnsServers = (dnsRecs[0] && dnsRecs[0].servers) ? dnsRecs[0].servers : '8.8.8.8,1.1.1.1';
            const dhcpLeaseTime = (dhcpServerRecs[0] && dhcpServerRecs[0]['lease-time']) ? dhcpServerRecs[0]['lease-time'] : '08:00:00';

            const firstNw = netwatchRecs[0];
            const netwatchConfig = {
                enabled: netwatchRecs.length > 0 && firstNw.disabled !== 'true',
                host: firstNw ? (firstNw.host || '8.8.8.8') : '8.8.8.8',
                interval: firstNw ? (firstNw.interval || '00:00:10') : '00:00:10',
                timeout: firstNw ? (firstNw.timeout || '1s') : '1s'
            };

            const firstL2tp = l2tpRecs[0];
            const ovpnRec = ovpnClientRecs.find(o =>
                String(o.name || '').toLowerCase().includes('lansoft') ||
                String(o.name || '').toLowerCase().includes('ovpn') ||
                String(o.name || '').toLowerCase().includes('vpn')
            ) || ovpnClientRecs[0];
            const wgIf = wireguardRecs.find(w =>
                String(w.name || '').toLowerCase().includes('lansoft') ||
                String(w.name || '').toLowerCase().includes('wg') ||
                String(w.name || '').toLowerCase().includes('vpn')
            ) || wireguardRecs[0];
            const wgPeer = wgIf ? ((wireguardPeerRecs || []).find(p => p.interface === wgIf.name) || wireguardPeerRecs[0]) : null;
            const wgIp = wgIf ? ((ipAddressRecs || []).find(a => a.interface === wgIf.name) || {}) : {};

            let vpnConfig = {
                enabled: false,
                type: 'openvpn',
                name: 'vpn-lansoft',
                connectTo: '187.49.176.134',
                port: '1195',
                mode: 'ip',
                user: 'ary',
                password: '',
                profile: 'default',
                certificateName: '',
                verifyServerCertificate: false,
                auth: 'sha1',
                cipher: 'aes256',
                usePeerDns: true,
                addDefaultRoute: false,
                wgAddress: '',
                wgPrivateKey: '',
                wgPeerPublicKey: '',
                wgPresharedKey: '',
                wgAllowedAddress: '0.0.0.0/0',
                wgPersistentKeepalive: '25s',
                wgListenPort: ''
            };

            if (wgIf) {
                vpnConfig = {
                    ...vpnConfig,
                    enabled: wgIf.disabled !== 'true',
                    type: 'wireguard',
                    name: wgIf.name || 'wg-lansoft',
                    connectTo: (wgPeer && wgPeer['endpoint-address']) || '187.49.176.134',
                    port: String((wgPeer && wgPeer['endpoint-port']) || '51820'),
                    wgPrivateKey: wgIf['private-key'] || '',
                    wgAddress: wgIp.address || '',
                    wgPeerPublicKey: (wgPeer && wgPeer['public-key']) || '',
                    wgPresharedKey: (wgPeer && wgPeer['preshared-key']) || '',
                    wgAllowedAddress: (wgPeer && wgPeer['allowed-address']) || '0.0.0.0/0',
                    wgPersistentKeepalive: (wgPeer && wgPeer['persistent-keepalive']) || '25s',
                    wgListenPort: wgIf['listen-port'] || ''
                };
            } else if (ovpnRec) {
                vpnConfig = {
                    ...vpnConfig,
                    enabled: ovpnRec.disabled !== 'true',
                    type: 'openvpn',
                    name: ovpnRec.name || 'vpn-lansoft',
                    connectTo: ovpnRec['connect-to'] || '187.49.176.134',
                    port: String(ovpnRec.port || '1195'),
                    mode: ovpnRec.mode || 'ip',
                    user: ovpnRec.user || 'ary',
                    password: '',
                    profile: ovpnRec.profile || 'default',
                    certificateName: ovpnRec.certificate || '',
                    verifyServerCertificate: ovpnRec['verify-server-certificate'] === 'yes',
                    auth: ovpnRec.auth || 'sha1',
                    cipher: ovpnRec.cipher || 'aes256',
                    usePeerDns: ovpnRec['use-peer-dns'] !== 'no',
                    addDefaultRoute: ovpnRec['add-default-route'] === 'yes'
                };
            } else if (firstL2tp) {
                vpnConfig = {
                    ...vpnConfig,
                    enabled: firstL2tp.disabled !== 'true',
                    name: firstL2tp.name || 'vpn-lansoft',
                    connectTo: firstL2tp['connect-to'] || '187.49.176.134',
                    user: firstL2tp.user || `rb-${identity.toLowerCase()}`
                };
            }

            const portRenaming = {
                enabled: true,
                ether1: ethernetRecs[0]?.name || 'ether1-WAN1',
                ether2: ethernetRecs[1]?.name || 'ether2-WAN2',
                ether3: ethernetRecs[2]?.name || 'ether3-LAN',
                ether4: ethernetRecs[3]?.name || 'ether4-LAN',
                ether5: ethernetRecs[4]?.name || 'ether5-LAN'
            };

            const links = [];
            pppoeRecs.forEach((pppoe, idx) => {
                links.push({
                    name: pppoe.name || `WAN PPPoE ${idx + 1}`,
                    provider: (pppoe.comment || 'PPPoE Ativo').replace(/^WAN1\s*-\s*/i, ''),
                    bandwidth: 'Ativo na RB',
                    port: (pppoe.interface || 'ether1').replace('-WAN1', '').replace('-WAN2', ''),
                    mode: 'pppoe',
                    pppoeUser: pppoe.user || '',
                    pppoePass: '',
                    isMain: (pppoe['default-route-distance'] === '1' || idx === 0)
                });
            });

            dhcpClientRecs.forEach((dhcp, idx) => {
                links.push({
                    name: `WAN DHCP ${idx + 1}`,
                    provider: (dhcp.comment || 'DHCP Client Ativo').replace(/^WAN2 Backup\s*-\s*/i, ''),
                    bandwidth: 'Ativo na RB',
                    port: (dhcp.interface || 'ether2').replace('-WAN1', '').replace('-WAN2', ''),
                    mode: 'dhcp',
                    isMain: links.length === 0 && dhcp['default-route-distance'] === '1'
                });
            });

            client.close();

            return {
                source: 'REAL_HARDWARE_API',
                provisioned: bridgeRecs.some(b => b.name === 'Bridge_LAN'),
                identity,
                routerOsVersion: resource.version || 'N/D',
                boardName: resource['board-name'] || 'RouterBoard',
                bridgeLanIp,
                vlan10AdmIp,
                vlan20ClienteIp,
                networkInterfaces,
                firewallRules,
                staticRoutes,
                dnsServers,
                dhcpLeaseTime,
                netwatchConfig,
                vpnConfig,
                portRenaming,
                vlans,
                users,
                hasLansoftUser,
                vpnLansoft: vpnConfig.enabled || vpnLansoft,
                interfaces,
                wanListsConfigured: wanListsConfigured && natMasqueradeConfigured,
                dnsDropRuleConfigured,
                dhcpPoolRestricted,
                netwatchConfigured,
                links
            };
        } catch (err) {
            client.close();
            throw err;
        }
    }
}

module.exports = { RouterOSRealAuditor };
