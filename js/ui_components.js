/**
 * @fileoverview Módulo 5: Componentes de Interface, Controle de Abas, Scanner de Rede Local (ARP/API),
 * Diagnóstico de Hardware Real, Modais de Segurança (UX de Risco), Console Direto RouterOS e Compare & Sync (100% Produção Real).
 */

class UIComponents {
    constructor(dbManager, connectionEngine, auditEngine) {
        this.db = dbManager;
        this.conn = connectionEngine;
        this.audit = auditEngine;
        this.currentTab = 'dashboard';
        this.pendingProvisionEquipmentId = null;
        this.activeConsoleEquipmentId = null;
        this.activeAuditEquipmentId = null;
        this.activeConsoleIdentity = 'MikroTik';
        this.routineBuilderSteps = [];
        this.activeRunnerRoutine = null;
        this.commandEditorInputsCache = [];
        this.activeOfflineEquipmentId = null;
        this.activeOfflinePackage = null;
        this.pendingVpnCertificate = null;
        this._lastVpnType = 'openvpn';
        this.cfSources = [];
        this.cfSelectedSourceIds = null;
        this.cfSourcesLoaded = false;
    }

    init() {
        window.addEventListener('rbm:log-added', () => {
            this.renderLogs();
            this.updateDashboardStats();
        });

        this.updateDashboardStats();
        this.renderInventoryTable();
        this.renderAutomationCatalog();
        this.renderWifiMonetization();
        this.renderContentFilter();
        this.loadContentFilterSources();
        this.renderLogs();
        this.updateDatabasePanel();
    }

    switchTab(tabId) {
        this.currentTab = tabId;
        document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
        const target = document.getElementById('tab-' + tabId);
        if (target) target.classList.remove('hidden');

        ['dashboard', 'rb-management', 'automation', 'audit', 'wifi-monetization', 'content-filter', 'logs', 'settings'].forEach(t => {
            const nav = document.getElementById('nav-' + t);
            if (!nav) return;
            const base = 'flex items-center space-x-2 sm:space-x-3 px-3 sm:px-4 py-2.5 md:py-2.5 rounded-lg font-medium transition whitespace-nowrap shrink-0 text-sm';
            if (t === tabId) {
                nav.className = `${base} bg-blue-600 text-white shadow-md shadow-blue-600/20`;
                nav.setAttribute('aria-current', 'page');
            } else {
                nav.className = `${base} text-gray-300 hover:bg-gray-700 hover:text-white`;
                nav.removeAttribute('aria-current');
            }
        });

        if (tabId === 'dashboard') this.updateDashboardStats();
        if (tabId === 'rb-management') this.renderInventoryTable();
        if (tabId === 'automation') this.renderAutomationCatalog();
        if (tabId === 'audit') this.renderAuditSelector();
        if (tabId === 'wifi-monetization') this.renderWifiMonetization();
        if (tabId === 'content-filter') { this.renderContentFilter(); if (!this.cfSourcesLoaded) this.loadContentFilterSources(); }
        if (tabId === 'logs') this.renderLogs();
        if (tabId === 'settings') this.updateDatabasePanel();
    }

    /**
     * Varre a rede física local (MNDP Camada 2 UDP 5678 + ARP + Portas 8728/8291) procurando RouterBoards MikroTik conectadas (inclusive RBs resetadas 0.0.0.0).
     */
    async scanLocalNetworkForRbs() {
        const modal = document.getElementById('discovery-modal');
        const listEl = document.getElementById('discovery-results-list');
        if (!modal || !listEl) return;

        modal.classList.remove('hidden');
        listEl.innerHTML = `
            <div class="text-center py-8 text-gray-300 text-xs">
                <i class="fa-solid fa-satellite-dish fa-spin text-2xl text-blue-400 mb-2 block"></i>
                Sondando Camada 2 MNDP (UDP 5678 - RBs resetadas sem IP), tabela ARP local e portas TCP 8728 (API) / 8291 (WinBox)...
            </div>
        `;

        try {
            const devices = await this.conn.discoverLocalNetworkRbs();
            if (devices.length === 0) {
                listEl.innerHTML = `
                    <div class="text-center py-6 text-gray-400 text-xs">
                        Nenhum dispositivo respondendo via MNDP (Camada 2), ARP ou portas 8728/8291 foi detectado no momento.
                    </div>
                `;
                return;
            }

            listEl.innerHTML = devices.map(d => {
                const isZeroIp = d.zeroIp || d.ip === '0.0.0.0';
                return `
                <div class="bg-gray-900/80 p-3.5 rounded-xl border ${isZeroIp ? 'border-amber-500/60' : 'border-gray-700'} flex flex-col sm:flex-row justify-between items-start sm:items-center gap-3">
                    <div>
                        <div class="flex flex-wrap items-center gap-2">
                            <span class="font-mono font-bold text-sm ${isZeroIp ? 'text-amber-400' : 'text-blue-400'}">
                                ${isZeroIp ? '0.0.0.0 (RB Resetada / Sem IP)' : d.ip}
                            </span>
                            <span class="text-xs font-mono text-white bg-gray-800 px-2 py-0.5 rounded border border-gray-700">MAC: ${d.mac}</span>
                            ${d.boardName ? `<span class="text-[11px] font-semibold text-emerald-300">${d.boardName} ${d.version || ''}</span>` : ''}
                            <span class="text-[10px] px-2 py-0.5 rounded-full bg-gray-800 text-gray-300 border border-gray-600">${d.source}</span>
                        </div>
                        <div class="flex flex-wrap gap-2 mt-1.5 text-[11px]">
                            ${isZeroIp ? `
                                <span class="text-amber-300 font-semibold">
                                    <i class="fa-solid fa-ethernet mr-1"></i> Acesso Camada 2 (MAC-Telnet 20561 / MNDP 5678) Disponível
                                </span>
                            ` : `
                                <span class="${d.api8728Open ? 'text-emerald-400 font-semibold' : 'text-gray-500'}">
                                    <i class="fa-solid ${d.api8728Open ? 'fa-check-circle' : 'fa-times-circle'} mr-0.5"></i> API 8728: ${d.api8728Open ? 'ABERTA' : 'Fechada'}
                                </span>
                                <span class="${d.winbox8291Open ? 'text-emerald-400 font-semibold' : 'text-gray-500'}">
                                    <i class="fa-solid ${d.winbox8291Open ? 'fa-check-circle' : 'fa-times-circle'} mr-0.5"></i> WinBox 8291: ${d.winbox8291Open ? 'ABERTA' : 'Fechada'}
                                </span>
                            `}
                        </div>
                    </div>
                    <div class="flex gap-2 shrink-0">
                        ${isZeroIp ? `
                            <button onclick="appUI.bootstrapZeroIpMacFromDiscovery('${d.mac}')" class="bg-amber-600 hover:bg-amber-500 text-white px-3 py-1.5 rounded-lg text-xs font-bold transition cursor-pointer">
                                <i class="fa-solid fa-bolt mr-1"></i> Atribuir IP via MAC
                            </button>
                        ` : ''}
                        <button onclick="appUI.prefillCreateFromDiscovery('${d.ip}', '${d.mac}')" class="bg-blue-600 hover:bg-blue-500 text-white px-3 py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer">
                            <i class="fa-solid fa-plus mr-1"></i> Cadastrar RB
                        </button>
                    </div>
                </div>
            `}).join('');
        } catch (err) {
            listEl.innerHTML = `<div class="bg-red-950/60 border border-red-500/40 p-3 rounded-lg text-xs text-red-200">${err.message}</div>`;
        }
    }

    async bootstrapZeroIpMacFromDiscovery(mac) {
        const targetIp = prompt(`Informe o IP CIDR inicial para atribuir via Camada 2 (MAC-Telnet) na RB ${mac}:`, '192.168.88.1/24');
        if (!targetIp) return;
        this.showToast(`Conectando via MAC-Telnet (UDP 20561) em ${mac} para atribuir ${targetIp}...`);
        try {
            const res = await fetch('/api/routeros/mac-bootstrap', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ mac, username: 'admin', password: '', targetIpCidr: targetIp })
            });
            const data = await res.json();
            if (!data.ok) throw new Error(data.error || 'Falha no Bootstrap via MAC.');
            this.showToast(`IP ${data.bootstrappedPrimaryIp} atribuído com sucesso via MAC ${data.activeMac}!`);
            await this.scanLocalNetworkForRbs();
        } catch (err) {
            alert('Erro ao atribuir IP via MAC-Telnet: ' + err.message);
        }
    }

    closeDiscoveryModal() {
        document.getElementById('discovery-modal').classList.add('hidden');
    }

    prefillCreateFromDiscovery(ip, mac) {
        this.closeDiscoveryModal();
        this.openModalForCreate();
        document.getElementById('ip').value = ip;
        if (mac && !mac.includes('Desconhecido') && !mac.includes('Gateway')) {
            document.getElementById('mac').value = mac;
        }
    }

    /**
     * Testa conectividade TCP/API real com a RB selecionada e mostra relatório diagnóstico.
     */
    async runHardwareDiagnostic(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;

        this.showToast(`Testando conexão real com ${eq.companyAlias} (${eq.ip})...`);
        try {
            const report = await this.conn.diagnoseRealRb(eq);
            const modal = document.getElementById('details-modal');
            const content = document.getElementById('details-content');

            // Persiste a última telemetria/diagnóstico para o dashboard do dispositivo (CPU, memória, storage, uptime).
            try {
                await this.db.saveEquipment({
                    ...eq,
                    lastDiagnostic: {
                        at: new Date().toISOString(),
                        ip: report.ip,
                        reachable: report.reachable,
                        apiAuthSuccess: report.apiAuthSuccess,
                        authMethod: report.authMethod,
                        authError: report.authError || null,
                        deviceInfo: report.deviceInfo || null,
                        openPorts: report.openPorts || []
                    }
                });
                this.renderInventoryTable();
                this.updateDashboardStats();
            } catch (_) { /* diagnóstico continua visível mesmo se a persistência falhar */ }

            const portBadges = (report.portDetails || []).map(p => `
                <div class="p-2 rounded-lg border text-xs flex justify-between items-center ${p.open ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300' : 'bg-gray-900 border-gray-700 text-gray-500'}">
                    <span>Porta <strong>${p.port}</strong></span>
                    <span>${p.open ? `ABERTA (${p.latencyMs}ms)` : 'Fechada/Filtrada'}</span>
                </div>
            `).join('');

            const devHtml = report.deviceInfo ? `
                <div class="bg-emerald-950/30 border border-emerald-500/40 p-3.5 rounded-xl space-y-1.5 text-xs">
                    <div class="font-bold text-emerald-300 flex items-center gap-1.5">
                        <i class="fa-solid fa-microchip"></i> Dados Extraídos do Hardware MikroTik (${report.authMethod}):
                    </div>
                    <div>Identity Real: <strong class="text-white font-mono">${report.deviceInfo.identity}</strong></div>
                    <div>Versão RouterOS: <strong class="text-white font-mono">${report.deviceInfo.version}</strong></div>
                    <div>Modelo / Board: <strong class="text-white">${report.deviceInfo.boardName} (${report.deviceInfo.architecture})</strong></div>
                    <div>Uptime / CPU: <strong class="text-white">${report.deviceInfo.uptime} | CPU: ${report.deviceInfo.cpuLoad}</strong></div>
                    <div>Serial Number: <strong class="text-white font-mono">${report.deviceInfo.serialNumber}</strong></div>
                </div>
            ` : `
                <div class="bg-red-950/40 border border-red-500/40 p-3.5 rounded-xl text-xs text-red-200">
                    <strong>Falha na Autenticação API:</strong> ${report.authError || 'Equipamento não respondeu na porta 8728.'}
                    <div class="mt-1 text-gray-400">Verifique o IP de acesso (${report.ip}), a senha cadastrada e se o serviço API porta 8728 está ativo na RB.</div>
                </div>
            `;

            content.innerHTML = `
                <div class="space-y-4">
                    <div class="flex justify-between items-center border-b border-gray-700 pb-2">
                        <div>
                            <h4 class="font-bold text-white text-sm">Diagnóstico de Rede &amp; API RouterOS — ${eq.companyAlias}</h4>
                            <span class="text-xs font-mono text-blue-400">Alvo: ${report.ip} (MAC: ${eq.mac})</span>
                        </div>
                        <span class="px-2.5 py-1 rounded-full text-xs font-bold ${report.apiAuthSuccess ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40' : (report.reachable ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40' : 'bg-red-500/20 text-red-300 border border-red-500/40')}">
                            ${report.apiAuthSuccess ? 'API 8728 Autenticada' : (report.reachable ? 'Host Online (Erro Auth)' : 'Host Offline / Inacessível')}
                        </span>
                    </div>
                    <div>
                        <span class="text-xs text-gray-400 block mb-2">Sondagem de Portas TCP no Equipamento:</span>
                        <div class="grid grid-cols-2 sm:grid-cols-3 gap-2">${portBadges}</div>
                    </div>
                    ${devHtml}
                    <div class="flex flex-wrap justify-end gap-2 pt-2">
                        <button onclick="appUI.showDetailsModal(${eq.id})" class="bg-gray-700/60 hover:bg-gray-600/60 text-gray-200 px-3 py-1.5 rounded-lg text-xs border border-gray-600 cursor-pointer">
                            <i class="fa-solid fa-arrow-left mr-1"></i> Voltar à Visão Geral
                        </button>
                        <button onclick="appUI.launchWinbox('${eq.id}', false)" class="bg-purple-600/30 hover:bg-purple-600/50 text-purple-200 px-3 py-1.5 rounded-lg text-xs border border-purple-500/40 cursor-pointer">
                            <i class="fa-solid fa-window-restore mr-1"></i> Abrir WinBox (IP)
                        </button>
                        <button onclick="appUI.launchWinbox('${eq.id}', true)" class="bg-indigo-600/30 hover:bg-indigo-600/50 text-indigo-200 px-3 py-1.5 rounded-lg text-xs border border-indigo-500/40 cursor-pointer">
                            <i class="fa-solid fa-ethernet mr-1"></i> Abrir MAC-WinBox (${eq.mac})
                        </button>
                    </div>
                </div>
            `;
            modal.classList.remove('hidden');
        } catch (err) {
            alert('Erro no diagnóstico: ' + err.message);
        }
    }

    async launchWinbox(equipmentId, useMac = false) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;
        try {
            const res = await this.conn.launchNativeWinboxDirect(eq, useMac);
            if (res.launched) {
                this.showToast(`WinBox iniciado diretamente para ${res.target}!`);
            } else {
                alert(res.reason);
            }
        } catch (err) {
            alert(err.message);
        }
    }

    updateDashboardStats() {
        const equipments = this.db.getEquipments();
        const totalRb = equipments.length;
        const newRbs = equipments.filter(e => e.isNew).length;
        const prodRbs = totalRb - newRbs;
        const uniqueCompanies = new Set(equipments.map(e => e.companyName)).size;
        const totalLinks = equipments.reduce((acc, e) => acc + ((e.links && e.links.length) || 0), 0);

        const setEl = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.innerText = val;
        };

        setEl('stat-total-rb', totalRb);
        setEl('stat-total-companies', uniqueCompanies);
        setEl('stat-prod-rb', `${prodRbs} Prod / ${newRbs} Novas`);
        setEl('stat-total-links', `${totalLinks} Links Ativos`);

        const backendBadge = document.getElementById('backend-status-badge');
        if (backendBadge) {
            if (this.db.backendAvailable) {
                backendBadge.innerHTML = '<i class="fa-solid fa-circle text-emerald-400 text-[10px] mr-1.5"></i> <span class="hidden sm:inline">Bridge RouterOS API (8728/8729) + SQLite Online</span><span class="sm:hidden">API + SQLite Online</span>';
                backendBadge.className = 'text-[10px] sm:text-xs bg-emerald-950/60 text-emerald-300 border border-emerald-700/50 px-2 sm:px-3 py-1 rounded-full font-medium max-w-full truncate';
            } else {
                backendBadge.innerHTML = '<i class="fa-solid fa-triangle-exclamation text-red-400 text-[10px] mr-1.5"></i> <span class="hidden sm:inline">Servidor Local Offline (Execute node server.js)</span><span class="sm:hidden">Servidor Offline</span>';
                backendBadge.className = 'text-[10px] sm:text-xs bg-red-950/60 text-red-300 border border-red-700/50 px-2 sm:px-3 py-1 rounded-full font-medium max-w-full truncate';
            }
        }

        // Pendências e alertas da frota (observações operacionais)
        const alerts = [];
        equipments.forEach(eq => {
            const vpnCfg = (eq.vpnConfig && typeof eq.vpnConfig === 'object') ? eq.vpnConfig : {};
            const vpnType = String(vpnCfg.type || 'openvpn').toLowerCase() === 'wireguard' ? 'wireguard' : 'openvpn';
            if (eq.isNew) {
                alerts.push({ eqId: eq.id, alias: eq.companyAlias, type: 'warning', icon: 'fa-box-open', text: 'Equipamento novo ainda não provisionado / implantado.' });
            }
            if (eq.vpnLansoft && vpnType === 'openvpn' && !vpnCfg.certificateFileName) {
                alerts.push({ eqId: eq.id, alias: eq.companyAlias, type: 'error', icon: 'fa-certificate', text: 'VPN OpenVPN ativa sem arquivo de certificado anexado.' });
            }
            if (eq.vpnLansoft && vpnType === 'wireguard' && (!vpnCfg.wgPrivateKey || !vpnCfg.wgPeerPublicKey || !vpnCfg.wgAddress)) {
                alerts.push({ eqId: eq.id, alias: eq.companyAlias, type: 'error', icon: 'fa-shield-halved', text: 'VPN WireGuard incompleta (chave privada, IP ou chave pública do peer).' });
            }
            if (!eq.offlineProvisioning) {
                alerts.push({ eqId: eq.id, alias: eq.companyAlias, type: 'info', icon: 'fa-file-code', text: 'Sem pacote offline (.rsc + instruções) exportado como backup.' });
            }
        });
        const alertCount = document.getElementById('dashboard-alert-count');
        if (alertCount) alertCount.innerText = `${alerts.length} pendência(s) na frota`;
        const alertsList = document.getElementById('dashboard-alerts-list');
        if (alertsList) {
            if (alerts.length === 0) {
                alertsList.innerHTML = '<div class="text-xs text-emerald-300 bg-emerald-950/40 border border-emerald-500/30 rounded-lg p-3 md:col-span-2"><i class="fa-solid fa-circle-check mr-1"></i> Frota sem pendências: dispositivos provisionados, VPNs completas e backups offline exportados.</div>';
            } else {
                const esc = (v) => this._escapeHtml(v);
                alertsList.innerHTML = alerts.slice(0, 8).map(a => {
                    const cls = a.type === 'error' ? 'bg-red-950/40 border-red-500/40 text-red-200'
                        : a.type === 'warning' ? 'bg-amber-950/40 border-amber-500/40 text-amber-200'
                        : 'bg-blue-950/60 border-blue-500/40 text-blue-200';
                    return `<div class="flex items-center justify-between gap-3 border rounded-lg px-3 py-2 text-[11px] ${cls}">
                        <span class="flex items-start gap-2 min-w-0"><i class="fa-solid ${a.icon} mt-0.5 shrink-0"></i><span class="break-words"><strong class="font-mono">${esc(a.alias)}</strong> — ${esc(a.text)}</span></span>
                        <button onclick="appUI.showDetailsModal(${a.eqId})" class="bg-gray-800 hover:bg-gray-700 text-gray-200 border border-gray-600 px-2 py-1 rounded text-[10px] font-semibold shrink-0 cursor-pointer">Ver</button>
                    </div>`;
                }).join('');
            }
        }

        const quickList = document.getElementById('dashboard-quick-list');
        if (quickList) {
            if (equipments.length === 0) {
                quickList.innerHTML = '<div class="text-gray-400 text-sm py-6 text-center">Nenhum equipamento cadastrado. Clique em <strong>Descobrir RBs na Rede (ARP/8728)</strong> ou <strong>Novo Equipamento RB</strong> para iniciar.</div>';
            } else {
                quickList.innerHTML = equipments.map(eq => {
                    const statusBadge = eq.isNew
                        ? '<span class="px-2.5 py-0.5 text-[11px] rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/30 font-semibold">Novo / Do Zero</span>'
                        : '<span class="px-2.5 py-0.5 text-[11px] rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 font-semibold">Em Produção</span>';
                    const esc = (v) => this._escapeHtml(v);
                    return `
                        <div class="mk-card flex flex-col sm:flex-row items-start sm:items-center justify-between bg-gray-900/60 p-3 sm:p-3.5 rounded-xl border border-gray-700/80 gap-3">
                            <div class="min-w-0 w-full sm:w-auto">
                                <div class="flex flex-wrap items-center gap-2">
                                    <span class="font-bold text-white text-sm">${esc(eq.companyAlias)}</span>
                                    <span class="text-xs text-gray-400 break-words">— ${esc(eq.companyName)}</span>
                                    ${statusBadge}
                                </div>
                                <div class="text-[11px] sm:text-xs text-gray-400 mt-1 font-mono break-words">
                                    IP: <span class="text-blue-400">${esc(eq.ip)}</span> | MAC: ${esc(eq.mac)} | Bridge: ${esc(eq.bridgeLanIp || '192.168.1.1/24')} | VLAN Cliente: ${esc(eq.vlan20ClienteIp || '172.16.0.1/22')}
                                </div>
                            </div>
                            <div class="grid grid-cols-2 sm:flex sm:flex-wrap items-center gap-2 w-full sm:w-auto shrink-0">
                                <button onclick="appUI.runHardwareDiagnostic(${eq.id})" class="justify-center bg-emerald-600/20 hover:bg-emerald-600/40 text-emerald-300 px-3 py-2 sm:py-1.5 rounded-lg text-xs font-medium border border-emerald-500/30 transition cursor-pointer flex items-center">
                                    <i class="fa-solid fa-plug-circle-check mr-1"></i> Testar RB
                                </button>
                                <button onclick="appUI.openDirectConsoleModal(${eq.id})" class="justify-center bg-purple-600/20 hover:bg-purple-600/40 text-purple-300 px-3 py-2 sm:py-1.5 rounded-lg text-xs font-medium border border-purple-500/30 transition cursor-pointer flex items-center">
                                    <i class="fa-solid fa-terminal mr-1"></i> Console
                                </button>
                                <button onclick="appUI.openAuditModal(${eq.id})" class="justify-center bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 px-3 py-2 sm:py-1.5 rounded-lg text-xs font-medium border border-cyan-500/30 transition cursor-pointer flex items-center">
                                    <i class="fa-solid fa-magnifying-glass-chart mr-1"></i> Ler RB
                                </button>
                                <button onclick="appUI.initiateProvisioningFlow(${eq.id})" class="justify-center bg-amber-600/20 hover:bg-amber-600/40 text-amber-300 px-3 py-2 sm:py-1.5 rounded-lg text-xs font-medium border border-amber-500/30 transition cursor-pointer flex items-center">
                                    <i class="fa-solid fa-wand-magic-sparkles mr-1"></i> ${eq.isNew ? 'Provisionar' : 'Reconfigurar'}
                                </button>
                            </div>
                        </div>
                    `;
                }).join('');
            }
        }
    }

    renderInventoryTable() {
        const tbody = document.getElementById('rb-table-body');
        const emptyState = document.getElementById('empty-state');
        if (!tbody) return;

        const allEquipments = this.db.getEquipments();
        const searchQuery = (document.getElementById('inventory-search')?.value || '').trim().toLowerCase();
        const statusFilter = document.getElementById('inventory-status-filter')?.value || 'ALL';
        const equipments = allEquipments.filter(eq => {
            if (statusFilter === 'NEW' && !eq.isNew) return false;
            if (statusFilter === 'PROD' && eq.isNew) return false;
            if (statusFilter === 'VPN' && !eq.vpnLansoft) return false;
            if (!searchQuery) return true;
            const haystack = [eq.companyAlias, eq.companyName, eq.ip, eq.mac, eq.model, eq.routerOsVersion].filter(Boolean).join(' ').toLowerCase();
            return haystack.includes(searchQuery);
        });
        tbody.innerHTML = '';

        if (equipments.length === 0) {
            if (emptyState) {
                const p = emptyState.querySelector('p');
                if (p) p.innerText = allEquipments.length === 0 ? 'Nenhum equipamento cadastrado até o momento.' : 'Nenhum equipamento encontrado para os filtros informados.';
                emptyState.classList.remove('hidden');
            }
            return;
        }
        if (emptyState) emptyState.classList.add('hidden');

        equipments.forEach(eq => {
            const tr = document.createElement('tr');
            tr.className = 'hover:bg-gray-800/70 transition border-b border-gray-800/80';

            const statusBadge = eq.isNew
                ? `<span class="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-amber-500/15 text-amber-300 border border-amber-500/30"><i class="fa-solid fa-box-open mr-1"></i> Novo do Zero</span>`
                : `<span class="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"><i class="fa-solid fa-circle-check mr-1"></i> Produção</span>`;

            const netIfaces = Array.isArray(eq.networkInterfaces)
                ? eq.networkInterfaces
                : window.DatabaseManager.normalizeNetworkInterfaces(eq);

            let vlanBadges = netIfaces.map(iface => {
                if (iface.type === 'bridge') {
                    return `<span class="bg-blue-500/15 text-blue-200 text-[11px] px-2 py-0.5 rounded-full border border-blue-500/30 font-medium" title="Bridge ${iface.name} | IP: ${iface.ip} | Pool: ${iface.dhcpPool} | Portas: ${iface.ports}"><i class="fa-solid fa-bridge mr-1 text-[10px]"></i>${iface.name} (${iface.ip} • P:${iface.ports || '-'})</span>`;
                }
                return `<span class="bg-cyan-500/10 text-cyan-300 text-[11px] px-2 py-0.5 rounded-full border border-cyan-500/25" title="VLAN ID ${iface.vlanId} | IP: ${iface.ip} | Pool: ${iface.dhcpPool} | Sai por: ${iface.parentInterface}">${iface.name} (ID ${iface.vlanId} • ${iface.ip} • Pool:${iface.dhcpPool || '-'})</span>`;
            }).join(' ');
            if (eq.vpnLansoft) {
                const vpnTypeLabel = String((eq.vpnConfig && eq.vpnConfig.type) || 'openvpn').toLowerCase() === 'wireguard' ? 'WireGuard' : 'OpenVPN';
                vlanBadges += ` <span class="bg-emerald-500/10 text-emerald-300 text-[11px] px-2 py-0.5 rounded-full border border-emerald-500/20">VPN Lansoft (${vpnTypeLabel})</span>`;
            }

            let linksInfo = '';
            if (eq.links && eq.links.length > 0) {
                const mainLink = eq.links.find(l => l.isMain) || eq.links[0];
                linksInfo = `
                    <div class="font-semibold text-xs text-white flex items-center gap-1">
                        <span class="w-2 h-2 rounded-full bg-amber-400 inline-block"></span>
                        ${mainLink.name}: ${mainLink.provider || 'Provedor'} (${mainLink.bandwidth || 'N/I'})
                    </div>
                    <div class="text-[11px] text-gray-400">Porta: ${mainLink.port} | Modo: ${(mainLink.mode || 'pppoe').toUpperCase()}</div>
                `;
                if (eq.links.length > 1) {
                    linksInfo += `<div class="text-[11px] text-blue-400 mt-0.5">+${eq.links.length - 1} link(s) backup</div>`;
                }
            } else {
                linksInfo = '<span class="text-xs text-gray-500">Nenhum link</span>';
            }

            const esc = (v) => this._escapeHtml(v);
            tr.innerHTML = `
                <td class="p-4 align-top cursor-pointer" data-label="Empresa / Identity / Status" onclick="appUI.showDetailsModal(${eq.id})" title="Clique para ficha técnica e credenciais">
                    <div class="flex items-center gap-2">
                        <span class="font-bold text-white hover:text-blue-400 transition">${esc(eq.companyName)}</span>
                        <i class="fa-solid fa-circle-info text-xs text-gray-400"></i>
                    </div>
                    <div class="flex flex-wrap items-center gap-2 mt-1">
                        <span class="text-xs font-mono text-blue-400 font-semibold">${esc(eq.companyAlias)}</span>
                        ${statusBadge}
                    </div>
                </td>
                <td class="p-4 align-top font-mono text-xs text-gray-300" data-label="Acesso & Endereçamento L3">
                    <div class="text-white font-semibold">${esc(eq.ip)}:${esc(eq.apiPort || 8728)}</div>
                    <div class="text-[11px] text-gray-400">MAC: ${esc(eq.mac)}</div>
                    <div class="text-[11px] text-gray-500 break-words">LAN: ${esc(eq.bridgeLanIp || '192.168.1.1/24')} | CLI: ${esc(eq.vlan20ClienteIp || '172.16.0.1/22')}</div>
                </td>
                <td class="p-4 align-top" data-label="Links WAN & Provedores">${linksInfo}</td>
                <td class="p-4 align-top" data-label="VLANs / VPN Lansoft">
                    <div class="flex flex-wrap gap-1 max-w-xs">${vlanBadges}</div>
                </td>
                <td class="p-4 align-top text-center" data-label="Operações Diretas">
                    <div class="flex flex-wrap items-center justify-center gap-1 max-w-[220px] mx-auto">
                        <button onclick="appUI.runHardwareDiagnostic(${eq.id})" class="bg-emerald-600/20 hover:bg-emerald-600/40 text-emerald-300 p-2 rounded-lg transition border border-emerald-500/30 cursor-pointer" title="Diagnóstico de Hardware e Teste API 8728">
                            <i class="fa-solid fa-plug-circle-check"></i>
                        </button>
                        <button onclick="appUI.downloadRbStateDirectly(${eq.id})" class="bg-teal-600/20 hover:bg-teal-600/40 text-teal-300 p-2 rounded-lg transition border border-teal-500/30 cursor-pointer" title="Baixar Configurações Atuais da RB Física e Salvar no Cadastro">
                            <i class="fa-solid fa-cloud-arrow-down"></i>
                        </button>
                        <button onclick="appUI.openOfflineProvisioningModal(${eq.id})" class="bg-sky-600/20 hover:bg-sky-600/40 text-sky-300 p-2 rounded-lg transition border border-sky-500/30 cursor-pointer" title="Provisionamento Offline: Exportar Script .RSC + Instruções para Execução Manual (sem conexão API)">
                            <i class="fa-solid fa-file-code"></i>
                        </button>
                        <button onclick="appUI.openDirectConsoleModal(${eq.id})" class="bg-purple-600/20 hover:bg-purple-600/40 text-purple-300 p-2 rounded-lg transition border border-purple-500/30 cursor-pointer" title="Console Direto RouterOS API & WinBox Nativo (Sem .BAT)">
                            <i class="fa-solid fa-terminal"></i>
                        </button>
                        <button onclick="appUI.openAuditModal(${eq.id})" class="bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 p-2 rounded-lg transition border border-cyan-500/30 cursor-pointer" title="Comparar Cadastro vs. RB Física (Compare & Sync)">
                            <i class="fa-solid fa-magnifying-glass-chart"></i>
                        </button>
                        <button onclick="appUI.initiateProvisioningFlow(${eq.id})" class="bg-amber-600/20 hover:bg-amber-600/40 text-amber-300 p-2 rounded-lg transition border border-amber-500/30 cursor-pointer" title="${eq.isNew ? 'Implantar / Provisionar RB Nova' : 'Aplicar Atualização (Apenas o Que é Novo) ou Reconfigurar RB'}">
                            <i class="fa-solid fa-wand-magic-sparkles"></i>
                        </button>
                        <button onclick="appUI.openRoutineRunnerForEquipment(${eq.id})" class="bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-300 p-2 rounded-lg transition border border-indigo-500/30 cursor-pointer" title="Executar Rotina de Automação (Criar VLAN, Firewall com Posição, etc.)">
                            <i class="fa-solid fa-gears"></i>
                        </button>
                        <button onclick="appUI.openModalForEdit(${eq.id})" class="bg-blue-600/20 hover:bg-blue-600/40 text-blue-300 p-2 rounded-lg transition border border-blue-500/30 cursor-pointer" title="Editar Cadastro (Interfaces, Links, Firewall, Rotas)">
                            <i class="fa-solid fa-pen-to-square"></i>
                        </button>
                        <button onclick="appUI.deleteEquipment(${eq.id})" class="bg-red-600/20 hover:bg-red-600/40 text-red-400 p-2 rounded-lg transition border border-red-500/30 cursor-pointer" title="Remover Equipamento">
                            <i class="fa-solid fa-trash-can"></i>
                        </button>
                    </div>
                </td>
            `;
            tbody.appendChild(tr);
        });
    }

    addLinkRow(data = null) {
        const container = document.getElementById('links-container');
        if (!container) return;
        const linkIndex = container.children.length + 1;

        const d = data || {
            name: `WAN ${linkIndex}`,
            provider: '',
            bandwidth: '',
            hasFixedIp: false,
            fixedIp: '',
            gateway: '',
            port: linkIndex === 1 ? 'ether1' : (linkIndex === 2 ? 'ether2' : `ether${Math.min(linkIndex, 5)}`),
            mode: linkIndex === 1 ? 'pppoe' : 'dhcp',
            pppoeUser: '',
            pppoePass: '',
            isMain: linkIndex === 1
        };

        const div = document.createElement('div');
        div.className = 'link-row bg-gray-800/90 p-4 rounded-xl border border-gray-700 space-y-3 relative';

        div.innerHTML = `
            <div class="flex flex-wrap justify-between items-center gap-2 border-b border-gray-700 pb-2">
                <div class="flex flex-wrap items-center gap-2 sm:gap-3 min-w-0">
                    <input type="text" value="${d.name}" class="link-name font-bold text-xs bg-gray-900 border border-gray-700 px-2.5 py-1 rounded text-white w-28">
                    <label class="flex items-center space-x-1.5 text-xs text-amber-400 cursor-pointer font-semibold">
                        <input type="radio" name="mainLinkRadio" ${d.isMain ? 'checked' : ''} class="text-amber-500 focus:ring-amber-500 shrink-0">
                        <span>Link Principal (Distância 1 + Failover Netwatch)</span>
                    </label>
                </div>
                <button type="button" onclick="this.closest('.link-row').remove()" class="text-red-400 hover:text-red-300 text-xs px-2 py-1 rounded bg-red-600/20 border border-red-500/30 cursor-pointer shrink-0">
                    <i class="fa-solid fa-trash mr-1"></i> Remover
                </button>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                    <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">Nome do Provedor *</label>
                    <input type="text" required value="${d.provider || ''}" class="link-provider w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-1.5 text-xs text-white" placeholder="Ex: Vivo Fibra / Starlink">
                </div>
                <div>
                    <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">Largura de Banda</label>
                    <input type="text" value="${d.bandwidth || ''}" class="link-bandwidth w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-1.5 text-xs text-white" placeholder="Ex: 500 Mbps">
                </div>
                <div>
                    <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">Porta Física Associada</label>
                    <select class="link-port w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-1.5 text-xs text-white">
                        <option value="ether1" ${d.port === 'ether1' ? 'selected' : ''}>ether1 (Padrão WAN1)</option>
                        <option value="ether2" ${d.port === 'ether2' ? 'selected' : ''}>ether2 (Padrão WAN2 Backup)</option>
                        <option value="ether3" ${d.port === 'ether3' ? 'selected' : ''}>ether3</option>
                        <option value="ether4" ${d.port === 'ether4' ? 'selected' : ''}>ether4</option>
                        <option value="ether5" ${d.port === 'ether5' ? 'selected' : ''}>ether5</option>
                    </select>
                </div>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 border-t border-gray-700/50">
                <div>
                    <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">Modo de Conexão</label>
                    <select onchange="appUI.toggleLinkMode(this)" class="link-mode w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-1.5 text-xs text-white">
                        <option value="pppoe" ${d.mode === 'pppoe' ? 'selected' : ''}>PPPoE Cliente</option>
                        <option value="dhcp" ${d.mode === 'dhcp' ? 'selected' : ''}>DHCP Cliente</option>
                        <option value="ip" ${d.mode === 'ip' || d.mode === 'static' ? 'selected' : ''}>IP Estático</option>
                    </select>
                </div>
                <div class="link-fixed-ip-container ${(d.hasFixedIp || d.mode === 'ip' || d.mode === 'static') ? '' : 'hidden'} sm:col-span-2 grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div>
                        <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">IP Fixo / Máscara (CIDR)</label>
                        <input type="text" value="${d.fixedIp || ''}" class="link-fixed-ip w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-1.5 text-xs text-white" placeholder="Ex: 200.150.10.2/30">
                    </div>
                    <div>
                        <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">Gateway IP Fixo</label>
                        <input type="text" value="${d.gateway || ''}" class="link-gateway w-full bg-gray-900 border border-gray-700 rounded px-2.5 py-1.5 text-xs text-white" placeholder="Ex: 200.150.10.1">
                    </div>
                </div>
                <div class="link-pppoe-fields ${d.mode === 'pppoe' ? '' : 'hidden'} sm:col-span-2 grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <div>
                        <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">Usuário PPPoE</label>
                        <input type="text" value="${d.pppoeUser || ''}" class="link-pppoe-user w-full bg-gray-900 border border-gray-700 rounded px-2 py-1.5 text-xs text-white" placeholder="cliente@provedor.com.br">
                    </div>
                    <div>
                        <label class="block text-[11px] font-semibold uppercase text-gray-400 mb-1">Senha PPPoE</label>
                        <input type="text" value="${d.pppoePass || ''}" class="link-pppoe-pass w-full bg-gray-900 border border-gray-700 rounded px-2 py-1.5 text-xs text-white" placeholder="senha_pppoe">
                    </div>
                </div>
            </div>
        `;
        container.appendChild(div);
    }

    toggleLinkMode(selectEl) {
        const row = selectEl.closest('.link-row');
        const mode = selectEl.value;
        const pppoeFields = row.querySelector('.link-pppoe-fields');
        const fixedIpContainer = row.querySelector('.link-fixed-ip-container');

        if (mode === 'pppoe') {
            pppoeFields.classList.remove('hidden');
            fixedIpContainer.classList.add('hidden');
        } else if (mode === 'ip') {
            pppoeFields.classList.add('hidden');
            fixedIpContainer.classList.remove('hidden');
        } else {
            pppoeFields.classList.add('hidden');
            fixedIpContainer.classList.add('hidden');
        }
    }

    // =========================================================================
    // SEÇÃO 2 DO MODAL: CONSTRUTOR DINÂMICO DE INTERFACES (BRIDGES & VLANS)
    // =========================================================================

    addInterfaceRow(data = null) {
        const container = document.getElementById('interfaces-container');
        if (!container) return;

        const isVlan = data && String(data.type || '').toLowerCase() === 'vlan';
        const d = {
            type: isVlan ? 'vlan' : 'bridge',
            name: (data && data.name) ? data.name : (isVlan ? `vlan${(data && data.vlanId) || '15'}` : 'Bridge_LAN'),
            vlanId: isVlan ? String((data && data.vlanId) || '15') : '',
            ip: (data && data.ip !== undefined) ? data.ip : (isVlan ? '10.0.10.1/23' : '192.168.1.1/24'),
            dhcpPool: (data && data.dhcpPool !== undefined) ? data.dhcpPool : (isVlan ? '-' : '100-250'),
            ports: (!isVlan && data && data.ports !== undefined) ? data.ports : '3,4,5',
            parentInterface: (isVlan && data && data.parentInterface) ? data.parentInterface : 'Bridge_LAN'
        };

        const div = document.createElement('div');
        div.className = 'interface-row bg-gray-800/90 p-3.5 rounded-xl border border-gray-700 space-y-3 relative';

        div.innerHTML = `
            <div class="flex flex-wrap justify-between items-center gap-2 border-b border-gray-700/80 pb-2">
                <div class="flex flex-wrap items-center gap-2">
                    <span class="text-[11px] font-bold uppercase text-gray-400">Tipo:</span>
                    <select onchange="appUI.toggleInterfaceType(this)" class="iface-type bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1 text-xs font-bold text-blue-300 focus:outline-none focus:border-blue-500">
                        <option value="bridge" ${d.type === 'bridge' ? 'selected' : ''}>Bridge (Camada 2 / Portas)</option>
                        <option value="vlan" ${d.type === 'vlan' ? 'selected' : ''}>VLAN (802.1Q / Sub-interface)</option>
                    </select>
                    <input type="text" value="${d.name}" class="iface-name bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1 text-xs font-mono font-bold text-white flex-1 min-w-[140px] sm:flex-none sm:w-44" placeholder="Nome (ex: Bridge_LAN ou vlan15)">
                </div>
                <button type="button" onclick="this.closest('.interface-row').remove()" class="text-red-400 hover:text-red-300 text-xs px-2.5 py-1 rounded-lg bg-red-600/20 border border-red-500/30 cursor-pointer">
                    <i class="fa-solid fa-trash mr-1"></i> Remover
                </button>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-4 gap-3">
                <div class="iface-vlan-id-box ${d.type === 'vlan' ? '' : 'hidden'}">
                    <label class="block text-[11px] font-semibold uppercase text-cyan-300 mb-1">ID da VLAN (802.1Q) *</label>
                    <input type="number" min="1" max="4094" value="${d.vlanId || '15'}" oninput="appUI.onInterfaceVlanIdChanged(this)" class="iface-vlan-id w-full bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono" placeholder="Ex: 15, 10, 30, 50">
                </div>

                <div>
                    <label class="block text-[11px] font-semibold uppercase text-gray-300 mb-1">IP da Interface (CIDR)</label>
                    <input type="text" value="${d.ip}" class="iface-ip w-full bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono" placeholder="Ex: 192.168.1.1/24 ou 10.0.10.1/23">
                </div>

                <div>
                    <label class="block text-[11px] font-semibold uppercase text-amber-300 mb-1">Pool DHCP (ou <code class="text-white">-</code> sem DHCP)</label>
                    <input type="text" value="${d.dhcpPool}" class="iface-pool w-full bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono" placeholder="Ex: 100-250 ou -">
                </div>

                <div class="iface-bridge-ports-box ${d.type === 'bridge' ? 'sm:col-span-2' : 'hidden'}">
                    <label class="block text-[11px] font-semibold uppercase text-blue-300 mb-1">Portas Físicas da Bridge</label>
                    <input type="text" value="${d.ports}" class="iface-ports w-full bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono" placeholder="Ex: 3,4,5 ou ether3,ether4,ether5">
                </div>

                <div class="iface-vlan-parent-box ${d.type === 'vlan' ? '' : 'hidden'}">
                    <label class="block text-[11px] font-semibold uppercase text-cyan-300 mb-1">Por Onde Ela Sai (Bridge/Porta)</label>
                    <div class="flex gap-1">
                        <input type="text" value="${d.parentInterface}" class="iface-parent w-full bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono" placeholder="Bridge_LAN ou ether3 / porta">
                        <select onchange="if(this.value) { this.previousElementSibling.value = this.value; this.value = ''; }" class="bg-gray-900 border border-gray-700 rounded-lg px-1.5 py-1.5 text-[11px] text-gray-300 w-24" title="Escolher saída rápida">
                            <option value="">Escolher</option>
                            <option value="Bridge_LAN">Bridge_LAN</option>
                            <option value="ether3-LAN">Porta 3 (ether3-LAN)</option>
                            <option value="ether4-LAN">Porta 4 (ether4-LAN)</option>
                            <option value="ether5-LAN">Porta 5 (ether5-LAN)</option>
                            <option value="ether6">Porta 6 (ether6)</option>
                            <option value="ether7">Porta 7 (ether7)</option>
                            <option value="ether8">Porta 8 (ether8)</option>
                            <option value="ether9">Porta 9 (ether9)</option>
                            <option value="ether10">Porta 10 (ether10)</option>
                            <option value="sfp1">SFP 1 (sfp1)</option>
                        </select>
                    </div>
                </div>
            </div>
        `;

        container.appendChild(div);
    }

    toggleInterfaceType(selectEl) {
        const row = selectEl.closest('.interface-row');
        if (!row) return;
        const type = selectEl.value;
        const nameInput = row.querySelector('.iface-name');
        const vlanIdBox = row.querySelector('.iface-vlan-id-box');
        const bridgePortsBox = row.querySelector('.iface-bridge-ports-box');
        const vlanParentBox = row.querySelector('.iface-vlan-parent-box');
        const ipInput = row.querySelector('.iface-ip');
        const poolInput = row.querySelector('.iface-pool');

        if (type === 'vlan') {
            vlanIdBox.classList.remove('hidden');
            vlanParentBox.classList.remove('hidden');
            bridgePortsBox.classList.add('hidden');
            bridgePortsBox.classList.remove('sm:col-span-2');
            const vid = row.querySelector('.iface-vlan-id').value || '15';
            if (nameInput.value.startsWith('Bridge')) nameInput.value = `vlan${vid}`;
            if (ipInput.value === '192.168.1.1/24') ipInput.value = `10.0.${vid}.1/24`;
        } else {
            vlanIdBox.classList.add('hidden');
            vlanParentBox.classList.add('hidden');
            bridgePortsBox.classList.remove('hidden');
            bridgePortsBox.classList.add('sm:col-span-2');
            if (nameInput.value.startsWith('vlan')) nameInput.value = 'Bridge_LAN';
            if (poolInput.value === '-') poolInput.value = '100-250';
        }
    }

    onInterfaceVlanIdChanged(inputEl) {
        const row = inputEl.closest('.interface-row');
        if (!row) return;
        const vid = inputEl.value.trim();
        if (!vid) return;
        const nameInput = row.querySelector('.iface-name');
        if (/^vlan\d*$/i.test(nameInput.value.trim())) {
            nameInput.value = `vlan${vid}`;
        }
    }

    insertPresetInterface(presetKey) {
        const presets = window.DatabaseManager.getInterfacePresets();
        const preset = presets[presetKey];
        if (!preset) return;

        // Verifica se já existe uma linha com o mesmo nome ou mesmo VLAN ID; se existir, preenche/atualiza os dados dela
        const rows = Array.from(document.querySelectorAll('#interfaces-container .interface-row'));
        const existingRow = rows.find(r => {
            const rType = r.querySelector('.iface-type').value;
            const rName = r.querySelector('.iface-name').value.trim().toLowerCase();
            const rVid = r.querySelector('.iface-vlan-id').value.trim();
            if (preset.type === 'bridge' && rType === 'bridge' && rName === preset.name.toLowerCase()) return true;
            if (preset.type === 'vlan' && rType === 'vlan' && (rName === preset.name.toLowerCase() || rVid === String(preset.vlanId))) return true;
            return false;
        });

        if (existingRow) {
            existingRow.querySelector('.iface-type').value = preset.type;
            this.toggleInterfaceType(existingRow.querySelector('.iface-type'));
            existingRow.querySelector('.iface-name').value = preset.name;
            existingRow.querySelector('.iface-vlan-id').value = preset.vlanId || '';
            existingRow.querySelector('.iface-ip').value = preset.ip;
            existingRow.querySelector('.iface-pool').value = preset.dhcpPool;
            existingRow.querySelector('.iface-ports').value = preset.ports || '';
            existingRow.querySelector('.iface-parent').value = preset.parentInterface || 'Bridge_LAN';
            this.showToast(`Predefinição "${preset.name}" preenchida!`);
        } else {
            this.addInterfaceRow(preset);
            this.showToast(`Interface predefinida "${preset.name}" adicionada!`);
        }
    }

    // =========================================================================
    // SEÇÃO 4 DO MODAL: FIREWALL (FILTER, NAT, MANGLE), POSIÇÃO & ROTINAS VINCULADAS
    // =========================================================================

    addFirewallRuleRow(data = null) {
        const container = document.getElementById('firewall-rules-container');
        if (!container) return;

        const r = {
            table: (data && data.table) ? String(data.table).toLowerCase() : 'filter',
            chain: (data && data.chain) ? data.chain : ((data && data.table === 'nat') ? 'srcnat' : 'input'),
            action: (data && data.action) ? data.action : ((data && data.table === 'nat') ? 'masquerade' : 'drop'),
            protocol: (data && data.protocol !== undefined) ? data.protocol : 'tcp',
            srcAddress: (data && data.srcAddress !== undefined) ? data.srcAddress : '',
            dstAddress: (data && data.dstAddress !== undefined) ? data.dstAddress : '',
            dstPort: (data && data.dstPort !== undefined) ? data.dstPort : '',
            inInterface: (data && data.inInterface !== undefined) ? data.inInterface : '',
            outInterface: (data && data.outInterface !== undefined) ? data.outInterface : '',
            toAddresses: (data && data.toAddresses !== undefined) ? data.toAddresses : '',
            toPorts: (data && data.toPorts !== undefined) ? data.toPorts : '',
            position: (data && data.position !== undefined) ? data.position : '1',
            comment: (data && data.comment !== undefined) ? data.comment : 'Regra Firewall'
        };

        const isNatTarget = r.table === 'nat' && (r.action === 'dst-nat' || r.action === 'src-nat' || r.action === 'netmap');
        const div = document.createElement('div');
        div.className = 'fw-rule-row bg-gray-800/90 p-3 rounded-xl border border-gray-700 space-y-2.5';

        div.innerHTML = `
            <div class="flex flex-wrap justify-between items-center gap-2 border-b border-gray-700/80 pb-2">
                <div class="flex flex-wrap items-center gap-2">
                    <span class="text-[10px] font-bold uppercase text-amber-300">Tabela:</span>
                    <select onchange="appUI.onFirewallTableOrActionChanged(this)" class="fw-table bg-gray-900 border border-gray-700 rounded-lg px-2 py-1 text-xs font-bold text-amber-300">
                        <option value="filter" ${r.table === 'filter' ? 'selected' : ''}>Filter (/ip firewall filter)</option>
                        <option value="nat" ${r.table === 'nat' ? 'selected' : ''}>NAT (/ip firewall nat)</option>
                        <option value="mangle" ${r.table === 'mangle' ? 'selected' : ''}>Mangle (/ip firewall mangle)</option>
                    </select>

                    <span class="text-[10px] font-bold uppercase text-gray-400">Chain:</span>
                    <input type="text" value="${r.chain}" class="fw-chain bg-gray-900 border border-gray-700 rounded-lg px-2 py-1 text-xs font-mono text-white w-24" placeholder="input/forward/srcnat/dstnat">

                    <span class="text-[10px] font-bold uppercase text-gray-400">Ação:</span>
                    <select onchange="appUI.onFirewallTableOrActionChanged(this)" class="fw-action bg-gray-900 border border-gray-700 rounded-lg px-2 py-1 text-xs font-bold text-emerald-300">
                        <option value="accept" ${r.action === 'accept' ? 'selected' : ''}>accept</option>
                        <option value="drop" ${r.action === 'drop' ? 'selected' : ''}>drop</option>
                        <option value="reject" ${r.action === 'reject' ? 'selected' : ''}>reject</option>
                        <option value="masquerade" ${r.action === 'masquerade' ? 'selected' : ''}>masquerade (NAT)</option>
                        <option value="dst-nat" ${r.action === 'dst-nat' ? 'selected' : ''}>dst-nat (Port Forward)</option>
                        <option value="src-nat" ${r.action === 'src-nat' ? 'selected' : ''}>src-nat</option>
                        <option value="fasttrack-connection" ${r.action === 'fasttrack-connection' ? 'selected' : ''}>fasttrack-connection</option>
                    </select>

                    <span class="text-[10px] font-bold uppercase text-purple-300">Posição:</span>
                    <input type="text" value="${r.position}" class="fw-position bg-gray-900 border border-purple-500/40 rounded-lg px-2 py-1 text-xs font-mono font-bold text-purple-300 w-20" placeholder="1, 2, TOP, BOTTOM" title="Posição exata na tabela: 1, 2, 3..., TOP (Topo) ou BOTTOM (Fim)">
                </div>
                <button type="button" onclick="this.closest('.fw-rule-row').remove()" class="text-red-400 hover:text-red-300 text-xs px-2 py-1 rounded-lg bg-red-600/20 border border-red-500/30 cursor-pointer">
                    <i class="fa-solid fa-trash"></i>
                </button>
            </div>

            <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
                <div>
                    <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Protocolo</label>
                    <input type="text" value="${r.protocol}" class="fw-protocol w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="tcp, udp, icmp ou vazio">
                </div>
                <div>
                    <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Porta(s) Destino</label>
                    <input type="text" value="${r.dstPort}" class="fw-dst-port w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="Ex: 53, 8291, 80,443">
                </div>
                <div>
                    <label class="block text-[10px] uppercase text-gray-400 mb-0.5">IP/Rede Origem (Src)</label>
                    <input type="text" value="${r.srcAddress}" class="fw-src-addr w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="Ex: 10.10.20.0/24">
                </div>
                <div>
                    <label class="block text-[10px] uppercase text-gray-400 mb-0.5">IP/Rede Destino (Dst)</label>
                    <input type="text" value="${r.dstAddress}" class="fw-dst-addr w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="Ex: 192.168.1.0/24">
                </div>
                <div>
                    <label class="block text-[10px] uppercase text-gray-400 mb-0.5">In-Interface (ou LIST:WAN)</label>
                    <input type="text" value="${r.inInterface}" class="fw-in-iface w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="LIST:WAN ou ether1-WAN1">
                </div>
                <div>
                    <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Out-Interface (ou LIST:WAN)</label>
                    <input type="text" value="${r.outInterface}" class="fw-out-iface w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="LIST:WAN ou Bridge_LAN">
                </div>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <div class="fw-nat-to-addr-box ${isNatTarget ? '' : 'hidden'}">
                    <label class="block text-[10px] uppercase text-purple-300 mb-0.5">NAT To-Addresses (IP Interno)</label>
                    <input type="text" value="${r.toAddresses}" class="fw-to-addr w-full bg-gray-900 border border-purple-500/40 rounded px-2 py-1 text-xs text-white font-mono" placeholder="Ex: 192.168.1.200">
                </div>
                <div class="fw-nat-to-port-box ${isNatTarget ? '' : 'hidden'}">
                    <label class="block text-[10px] uppercase text-purple-300 mb-0.5">NAT To-Ports (Porta Interna)</label>
                    <input type="text" value="${r.toPorts}" class="fw-to-port w-full bg-gray-900 border border-purple-500/40 rounded px-2 py-1 text-xs text-white font-mono" placeholder="Ex: 3389 ou 80">
                </div>
                <div class="${isNatTarget ? '' : 'sm:col-span-3'} fw-comment-box">
                    <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Comentário Identificador da Regra</label>
                    <input type="text" value="${r.comment}" class="fw-comment w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white" placeholder="Comentário da regra na RB">
                </div>
            </div>
        `;

        container.appendChild(div);
    }

    onFirewallTableOrActionChanged(selectEl) {
        const row = selectEl.closest('.fw-rule-row');
        if (!row) return;
        const table = row.querySelector('.fw-table').value;
        const action = row.querySelector('.fw-action').value;
        const chainInput = row.querySelector('.fw-chain');

        if (table === 'nat' && ['input', 'forward'].includes(chainInput.value)) {
            chainInput.value = action === 'dst-nat' ? 'dstnat' : 'srcnat';
        } else if (table === 'filter' && ['srcnat', 'dstnat'].includes(chainInput.value)) {
            chainInput.value = 'input';
        }

        const isNatTarget = table === 'nat' && (action === 'dst-nat' || action === 'src-nat' || action === 'netmap');
        const toAddrBox = row.querySelector('.fw-nat-to-addr-box');
        const toPortBox = row.querySelector('.fw-nat-to-port-box');
        const commentBox = row.querySelector('.fw-comment-box');

        if (isNatTarget) {
            toAddrBox.classList.remove('hidden');
            toPortBox.classList.remove('hidden');
            commentBox.classList.remove('sm:col-span-3');
        } else {
            toAddrBox.classList.add('hidden');
            toPortBox.classList.add('hidden');
            commentBox.classList.add('sm:col-span-3');
        }
    }

    insertPresetFirewall(presetKey) {
        const presets = window.DatabaseManager.getFirewallPresets();
        const ruleList = presets[presetKey];
        if (!Array.isArray(ruleList)) return;

        ruleList.forEach(rule => {
            this.addFirewallRuleRow(rule);
        });
        this.showToast(`Predefinição de Firewall inserida! Você pode ajustar portas, IPs ou posição.`);
    }

    addAttachedRoutineRow(data = null) {
        const container = document.getElementById('attached-routines-container');
        if (!container) return;

        const routines = this.db.getAutomationRoutines();
        if (routines.length === 0) {
            this.showToast('Nenhuma rotina cadastrada na Central de Automação.', 'warning');
            return;
        }

        const selectedId = (data && data.routineId) ? data.routineId : routines[0].id;
        const savedInputs = (data && data.inputs) ? data.inputs : {};

        const div = document.createElement('div');
        div.className = 'attached-routine-row bg-indigo-950/30 p-3 rounded-xl border border-indigo-500/40 space-y-2.5';

        const optionsHtml = routines.map(rt =>
            `<option value="${rt.id}" ${rt.id === selectedId ? 'selected' : ''}>${rt.name}</option>`
        ).join('');

        div.innerHTML = `
            <div class="flex flex-wrap justify-between items-center gap-2 border-b border-indigo-500/30 pb-2">
                <div class="flex flex-wrap items-center gap-2 flex-1 min-w-0 sm:min-w-[240px]">
                    <i class="fa-solid fa-gears text-indigo-400 text-xs"></i>
                    <span class="text-[10px] font-bold uppercase text-indigo-300">Rotina Vinculada:</span>
                    <select onchange="appUI.renderAttachedRoutineInputs(this)" class="attached-routine-select bg-gray-900 border border-indigo-500/40 rounded-lg px-2.5 py-1 text-xs font-semibold text-white flex-1">
                        ${optionsHtml}
                    </select>
                </div>
                <button type="button" onclick="this.closest('.attached-routine-row').remove()" class="text-red-400 hover:text-red-300 text-xs px-2.5 py-1 rounded-lg bg-red-600/20 border border-red-500/30 cursor-pointer">
                    <i class="fa-solid fa-trash mr-1"></i> Desvincular
                </button>
            </div>
            <div class="attached-routine-inputs-box grid grid-cols-1 sm:grid-cols-3 gap-2">
                <!-- Inputs dinâmicos da rotina -->
            </div>
        `;

        container.appendChild(div);
        const selectEl = div.querySelector('.attached-routine-select');
        this.renderAttachedRoutineInputs(selectEl, savedInputs);
    }

    renderAttachedRoutineInputs(selectEl, savedInputs = {}) {
        const row = selectEl.closest('.attached-routine-row');
        if (!row) return;
        const inputsBox = row.querySelector('.attached-routine-inputs-box');
        const routineId = selectEl.value;
        const routine = this.db.getAutomationRoutines().find(r => r.id === routineId);
        if (!routine) {
            inputsBox.innerHTML = '';
            return;
        }

        const allCommands = this.db.getAutomationCommands();
        const varMap = new Map();

        (routine.steps || []).forEach(st => {
            const cmdDef = allCommands.find(c => c.id === st.commandId);
            const tpl = st.commandTemplate || (cmdDef && cmdDef.commandTemplate) || '';
            const posTpl = st.firewallPosition || '';
            const regex = /\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g;
            let m;
            while ((m = regex.exec(tpl + ' ' + posTpl)) !== null) {
                const key = m[1];
                if (!varMap.has(key)) {
                    const inputMeta = (cmdDef && Array.isArray(cmdDef.inputs))
                        ? cmdDef.inputs.find(inp => inp.key === key)
                        : null;
                    varMap.set(key, {
                        key,
                        label: (inputMeta && inputMeta.label) ? inputMeta.label : key,
                        defaultValue: (savedInputs[key] !== undefined)
                            ? savedInputs[key]
                            : ((inputMeta && inputMeta.defaultValue !== undefined) ? inputMeta.defaultValue : '')
                    });
                }
            }
        });

        if (varMap.size === 0) {
            inputsBox.innerHTML = `<div class="sm:col-span-3 text-[11px] text-gray-400">Esta rotina não requer parâmetros variáveis adicionais.</div>`;
            return;
        }

        inputsBox.innerHTML = Array.from(varMap.values()).map(v => `
            <div>
                <label class="block text-[10px] font-semibold uppercase text-indigo-200 mb-0.5">${v.label} (<code class="text-amber-300">{{${v.key}}}</code>)</label>
                <input type="text" data-var-key="${v.key}" value="${v.defaultValue}" class="attached-routine-input w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono">
            </div>
        `).join('');
    }

    // =========================================================================
    // SEÇÃO 5 DO MODAL: ROTAS ESTÁTICAS ADICIONAIS
    // =========================================================================

    addStaticRouteRow(data = null) {
        const container = document.getElementById('static-routes-container');
        if (!container) return;

        const rt = {
            dstAddress: (data && data.dstAddress) ? data.dstAddress : '192.168.100.0/24',
            gateway: (data && data.gateway) ? data.gateway : '192.168.1.254',
            distance: (data && data.distance) ? data.distance : '1',
            comment: (data && data.comment) ? data.comment : 'Rota Filial / MPLS'
        };

        const div = document.createElement('div');
        div.className = 'static-route-row bg-gray-800/90 p-2.5 rounded-xl border border-gray-700 grid grid-cols-1 sm:grid-cols-12 gap-2 items-end';

        div.innerHTML = `
            <div class="sm:col-span-4">
                <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Rede Destino (CIDR)</label>
                <input type="text" value="${rt.dstAddress}" class="route-dst w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="Ex: 192.168.100.0/24">
            </div>
            <div class="sm:col-span-3">
                <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Gateway (IP ou Interface)</label>
                <input type="text" value="${rt.gateway}" class="route-gw w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono" placeholder="Ex: 192.168.1.254">
            </div>
            <div class="sm:col-span-1">
                <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Dist.</label>
                <input type="number" min="1" max="255" value="${rt.distance}" class="route-dist w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white font-mono">
            </div>
            <div class="sm:col-span-3">
                <label class="block text-[10px] uppercase text-gray-400 mb-0.5">Comentário da Rota</label>
                <input type="text" value="${rt.comment}" class="route-comment w-full bg-gray-900 border border-gray-700 rounded px-2 py-1 text-xs text-white">
            </div>
            <div class="sm:col-span-1 flex justify-end">
                <button type="button" onclick="this.closest('.static-route-row').remove()" class="text-red-400 hover:text-red-300 text-xs px-2.5 py-1.5 rounded bg-red-600/20 border border-red-500/30 cursor-pointer">
                    <i class="fa-solid fa-trash"></i>
                </button>
            </div>
        `;

        container.appendChild(div);
    }

    _getVpnFormDefaults() {
        return {
            enabled: true,
            type: 'openvpn',
            name: 'vpn-lansoft',
            connectTo: '187.49.176.134',
            port: '1195',
            mode: 'ip',
            user: 'ary',
            password: '',
            profile: 'default',
            certificateFileName: '',
            certificateFolder: '',
            certificateName: '',
            certificatePassphrase: '',
            verifyServerCertificate: false,
            auth: 'sha1',
            cipher: 'aes256',
            usePeerDns: true,
            addDefaultRoute: false,
            wgPrivateKey: '',
            wgAddress: '',
            wgPeerPublicKey: '',
            wgPresharedKey: '',
            wgAllowedAddress: '0.0.0.0/0',
            wgPersistentKeepalive: '25s',
            wgListenPort: ''
        };
    }

    _normalizeAliasForFolder(alias) {
        return String(alias || 'equipamento').trim().toUpperCase().replace(/\s+/g, '-');
    }

    populateVpnForm(vpnCfg = {}, options = {}) {
        const defaults = this._getVpnFormDefaults();
        const cfg = { ...defaults, ...(vpnCfg && typeof vpnCfg === 'object' ? vpnCfg : {}) };
        const type = cfg.type === 'wireguard' ? 'wireguard' : 'openvpn';

        const setVal = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.value = val === undefined || val === null ? '' : String(val);
        };
        const setChk = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.checked = Boolean(val);
        };

        const typeEl = document.getElementById('eq-vpn-type');
        if (typeEl) typeEl.value = type;
        setVal('eq-vpn-name', cfg.name);
        setVal('eq-vpn-server', cfg.connectTo);
        setVal('eq-vpn-port', cfg.port);
        setVal('eq-vpn-mode', cfg.mode);
        setVal('eq-vpn-user', cfg.user);
        setVal('eq-vpn-password', cfg.password);
        setVal('eq-vpn-profile', cfg.profile);
        setVal('eq-vpn-auth', cfg.auth);
        setVal('eq-vpn-cipher', cfg.cipher);
        setChk('eq-vpn-verify-cert', cfg.verifyServerCertificate);
        setChk('eq-vpn-peer-dns', cfg.usePeerDns);
        setChk('eq-vpn-default-route', cfg.addDefaultRoute);
        setVal('eq-vpn-cert-pass', cfg.certificatePassphrase);
        setVal('eq-vpn-wg-private-key', cfg.wgPrivateKey);
        setVal('eq-vpn-wg-address', cfg.wgAddress);
        setVal('eq-vpn-wg-peer-public-key', cfg.wgPeerPublicKey);
        setVal('eq-vpn-wg-preshared-key', cfg.wgPresharedKey);
        setVal('eq-vpn-wg-allowed', cfg.wgAllowedAddress || '0.0.0.0/0');
        setVal('eq-vpn-wg-keepalive', cfg.wgPersistentKeepalive || '25s');
        setVal('eq-vpn-wg-listen-port', cfg.wgListenPort || '');

        if (options.preserveCertificate) {
            // Mantém o arquivo local já anexado ao importar estado de uma RB que não possui o arquivo físico.
            if (cfg.certificateName) setVal('eq-vpn-cert-name', cfg.certificateName);
        } else {
            setVal('eq-vpn-cert-existing', cfg.certificateFileName);
            setVal('eq-vpn-cert-folder', cfg.certificateFolder);
            setVal('eq-vpn-cert-name', cfg.certificateName);
            const fileInput = document.getElementById('eq-vpn-cert-file');
            if (fileInput) fileInput.value = '';
            this.pendingVpnCertificate = null;
        }
        if (options.clearPending !== false) this.pendingVpnCertificate = null;
        this._lastVpnType = type;
        this.onVpnTypeChanged();
        this.updateVpnCertificateStatus();
    }

    onVpnTypeChanged() {
        const typeEl = document.getElementById('eq-vpn-type');
        const type = typeEl ? typeEl.value : 'openvpn';
        const openPanel = document.getElementById('eq-vpn-openvpn-panel');
        const wgPanel = document.getElementById('eq-vpn-wireguard-panel');
        if (openPanel) openPanel.classList.toggle('hidden', type === 'wireguard');
        if (wgPanel) wgPanel.classList.toggle('hidden', type !== 'wireguard');

        const nameEl = document.getElementById('eq-vpn-name');
        const portEl = document.getElementById('eq-vpn-port');
        const prev = this._lastVpnType || 'openvpn';
        if (prev !== type) {
            if (nameEl && (!nameEl.value.trim() || nameEl.value.trim() === 'vpn-lansoft' || nameEl.value.trim() === 'wg-lansoft')) {
                nameEl.value = type === 'wireguard' ? 'wg-lansoft' : 'vpn-lansoft';
            }
            if (portEl && (!portEl.value.trim() || portEl.value.trim() === '1195' || portEl.value.trim() === '51820')) {
                portEl.value = type === 'wireguard' ? '51820' : '1195';
            }
        }
        this._lastVpnType = type;
        this.updateVpnCertificateStatus();
    }

    updateVpnCertificateStatus() {
        const statusEl = document.getElementById('eq-vpn-cert-status');
        if (!statusEl) return;
        const esc = (v) => this._escapeHtml(v);
        const alias = this._normalizeAliasForFolder(document.getElementById('companyAlias')?.value || 'equipamento');
        const existing = (document.getElementById('eq-vpn-cert-existing')?.value || '').trim();
        const existingFolder = (document.getElementById('eq-vpn-cert-folder')?.value || '').trim() || alias;
        if (this.pendingVpnCertificate) {
            statusEl.innerHTML = `<span class="text-amber-300">Arquivo selecionado: <strong>${esc(this.pendingVpnCertificate.fileName)}</strong> (${Math.max(1, Math.round(this.pendingVpnCertificate.size / 1024))} KB). Será salvo em <code>data/certificados/${esc(alias)}/</code> ao salvar o cadastro.</span>`;
        } else if (existing) {
            statusEl.innerHTML = `<span class="text-emerald-300">Certificado anexado: <strong>${esc(existing)}</strong> — pasta local <code>data/certificados/${esc(existingFolder)}/</code></span>`;
        } else {
            statusEl.innerHTML = '<span class="text-gray-400">Nenhum certificado anexado. (Obrigatório para VPN OpenVPN; armazenado em uma pasta com o nome da empresa/equipamento)</span>';
        }
    }

    onVpnCertificateFileSelected(input) {
        const file = input && input.files && input.files[0];
        if (!file) return;
        if (file.size > 2 * 1024 * 1024) {
            this.showToast('Arquivo de certificado muito grande (limite 2 MB).', 'error');
            input.value = '';
            return;
        }
        const statusEl = document.getElementById('eq-vpn-cert-status');
        if (statusEl) statusEl.innerHTML = `<span class="text-amber-300">Lendo arquivo ${this._escapeHtml(file.name)}...</span>`;
        const reader = new FileReader();
        reader.onload = () => {
            const result = String(reader.result || '');
            const base64 = result.includes(',') ? result.substring(result.indexOf(',') + 1) : '';
            if (!base64) {
                this.showToast('Não foi possível ler o arquivo de certificado selecionado.', 'error');
                return;
            }
            this.pendingVpnCertificate = { fileName: file.name, size: file.size, base64 };
            const certNameEl = document.getElementById('eq-vpn-cert-name');
            if (certNameEl) {
                const derived = file.name.replace(/\.[^.]+$/, '');
                if (!certNameEl.value.trim() || certNameEl.value.trim() === 'fbclientes-cert') {
                    certNameEl.value = derived;
                }
            }
            this.updateVpnCertificateStatus();
            this.showToast(`Certificado "${file.name}" pronto para ser salvo na pasta do equipamento.`);
        };
        reader.onerror = () => {
            this.pendingVpnCertificate = null;
            this.updateVpnCertificateStatus();
            this.showToast('Falha ao ler o arquivo de certificado.', 'error');
        };
        reader.readAsDataURL(file);
    }

    clearVpnCertificateSelection() {
        this.pendingVpnCertificate = null;
        const fileInput = document.getElementById('eq-vpn-cert-file');
        if (fileInput) fileInput.value = '';
        const existingEl = document.getElementById('eq-vpn-cert-existing');
        if (existingEl) existingEl.value = '';
        const folderEl = document.getElementById('eq-vpn-cert-folder');
        if (folderEl) folderEl.value = '';
        const nameEl = document.getElementById('eq-vpn-cert-name');
        if (nameEl) nameEl.value = '';
        this.updateVpnCertificateStatus();
        this.showToast('Certificado removido do formulário. Salve o cadastro para confirmar.', 'info');
    }

    openModalForCreate() {
        document.getElementById('modal-title').innerHTML = '<i class="fa-solid fa-microchip text-blue-500 mr-2"></i> Cadastrar Equipamento RouterBoard';
        document.getElementById('rb-form').reset();
        document.getElementById('edit-id').value = '';
        document.getElementById('isNewEquipment').checked = true;
        document.getElementById('ip').value = '192.168.88.1';
        document.getElementById('username').value = 'admin';
        document.getElementById('password').value = '';
        document.getElementById('vpnLansoft').checked = true;

        // Inicia apenas com a Bridge_LAN padrão; as VLANs 10 ADM, ID 30 Clientes, 50 Câmeras etc. ficam nos botões de predefinição rápida sem obrigar o uso!
        const ifacesContainer = document.getElementById('interfaces-container');
        if (ifacesContainer) {
            ifacesContainer.innerHTML = '';
            const presets = window.DatabaseManager.getInterfacePresets();
            this.addInterfaceRow(presets.BRIDGE_LAN);
        }

        document.getElementById('links-container').innerHTML = '';
        this.addLinkRow({
            name: 'WAN 1',
            provider: 'Provedor Principal',
            bandwidth: '500 Mbps',
            port: 'ether1',
            mode: 'pppoe',
            pppoeUser: 'cliente@provedor',
            pppoePass: '123456',
            isMain: true
        });
        this.addLinkRow({
            name: 'WAN 2',
            provider: 'Link Backup',
            bandwidth: '200 Mbps',
            port: 'ether2',
            mode: 'dhcp',
            isMain: false
        });

        // Seção 4: Inicia com as regras padrão de Firewall (NAT Masquerade + Anti-DNS Amplification), totalmente editáveis ou removíveis
        const fwContainer = document.getElementById('firewall-rules-container');
        if (fwContainer) {
            fwContainer.innerHTML = '';
            const defaultFw = window.DatabaseManager.normalizeFirewallRules({});
            defaultFw.forEach(rule => this.addFirewallRuleRow(rule));
        }

        const routinesContainer = document.getElementById('attached-routines-container');
        if (routinesContainer) {
            routinesContainer.innerHTML = '';
        }

        // Seção 5: Parâmetros avançados das demais etapas
        document.getElementById('eq-dns-servers').value = '8.8.8.8,1.1.1.1';
        document.getElementById('eq-dhcp-lease').value = '08:00:00';
        document.getElementById('eq-netwatch-enabled').checked = true;
        document.getElementById('eq-netwatch-host').value = '8.8.8.8';
        document.getElementById('eq-netwatch-interval').value = '00:00:10';
        document.getElementById('eq-netwatch-timeout').value = '1s';
        this.populateVpnForm(this._getVpnFormDefaults());
        document.getElementById('eq-port-renaming-enabled').checked = true;
        document.getElementById('eq-port-ether1').value = 'ether1-WAN1';
        document.getElementById('eq-port-ether2').value = 'ether2-WAN2';
        document.getElementById('eq-port-ether3').value = 'ether3-LAN';
        document.getElementById('eq-port-ether4').value = 'ether4-LAN';
        document.getElementById('eq-port-ether5').value = 'ether5-LAN';

        const routesContainer = document.getElementById('static-routes-container');
        if (routesContainer) {
            routesContainer.innerHTML = '';
        }

        document.getElementById('rb-modal').classList.remove('hidden');
    }

    openModalForEdit(id) {
        const eq = this.db.getEquipmentById(id);
        if (!eq) return;

        document.getElementById('modal-title').innerHTML = `<i class="fa-solid fa-pen-to-square text-blue-500 mr-2"></i> Editar Equipamento — ${eq.companyAlias}`;
        document.getElementById('edit-id').value = eq.id;
        document.getElementById('companyName').value = eq.companyName;
        document.getElementById('companyAlias').value = eq.companyAlias;
        document.getElementById('ip').value = eq.ip;
        document.getElementById('mac').value = eq.mac;
        document.getElementById('username').value = eq.username || 'admin';
        document.getElementById('password').value = eq.password || '';
        document.getElementById('isNewEquipment').checked = Boolean(eq.isNew);
        document.getElementById('vpnLansoft').checked = Boolean(eq.vpnLansoft);

        const ifacesContainer = document.getElementById('interfaces-container');
        if (ifacesContainer) {
            ifacesContainer.innerHTML = '';
            const netIfaces = Array.isArray(eq.networkInterfaces)
                ? eq.networkInterfaces
                : window.DatabaseManager.normalizeNetworkInterfaces(eq);
            if (netIfaces.length > 0) {
                netIfaces.forEach(iface => this.addInterfaceRow(iface));
            } else {
                this.addInterfaceRow(window.DatabaseManager.getInterfacePresets().BRIDGE_LAN);
            }
        }

        document.getElementById('links-container').innerHTML = '';
        if (eq.links && eq.links.length > 0) {
            eq.links.forEach(l => this.addLinkRow(l));
        } else {
            this.addLinkRow();
        }

        // Seção 4: Firewall Rules e Rotinas Vinculadas
        const fwContainer = document.getElementById('firewall-rules-container');
        if (fwContainer) {
            fwContainer.innerHTML = '';
            const fwRules = Array.isArray(eq.firewallRules)
                ? eq.firewallRules
                : window.DatabaseManager.normalizeFirewallRules(eq);
            fwRules.forEach(rule => this.addFirewallRuleRow(rule));
        }

        const routinesContainer = document.getElementById('attached-routines-container');
        if (routinesContainer) {
            routinesContainer.innerHTML = '';
            const attached = Array.isArray(eq.attachedRoutines)
                ? eq.attachedRoutines
                : window.DatabaseManager.normalizeAttachedRoutines(eq);
            attached.forEach(ar => this.addAttachedRoutineRow(ar));
        }

        // Seção 5: Parâmetros das demais etapas
        const adv = window.DatabaseManager.normalizeAdvancedProfile(eq);
        document.getElementById('eq-dns-servers').value = adv.dnsServers || '8.8.8.8,1.1.1.1';
        document.getElementById('eq-dhcp-lease').value = adv.dhcpLeaseTime || '08:00:00';
        document.getElementById('eq-netwatch-enabled').checked = Boolean(adv.netwatchConfig.enabled);
        document.getElementById('eq-netwatch-host').value = adv.netwatchConfig.host || '8.8.8.8';
        document.getElementById('eq-netwatch-interval').value = adv.netwatchConfig.interval || '00:00:10';
        document.getElementById('eq-netwatch-timeout').value = adv.netwatchConfig.timeout || '1s';
        this.populateVpnForm(adv.vpnConfig);
        document.getElementById('eq-port-renaming-enabled').checked = Boolean(adv.portRenaming.enabled);
        document.getElementById('eq-port-ether1').value = adv.portRenaming.ether1 || 'ether1-WAN1';
        document.getElementById('eq-port-ether2').value = adv.portRenaming.ether2 || 'ether2-WAN2';
        document.getElementById('eq-port-ether3').value = adv.portRenaming.ether3 || 'ether3-LAN';
        document.getElementById('eq-port-ether4').value = adv.portRenaming.ether4 || 'ether4-LAN';
        document.getElementById('eq-port-ether5').value = adv.portRenaming.ether5 || 'ether5-LAN';

        const routesContainer = document.getElementById('static-routes-container');
        if (routesContainer) {
            routesContainer.innerHTML = '';
            (adv.staticRoutes || []).forEach(rt => this.addStaticRouteRow(rt));
        }

        document.getElementById('rb-modal').classList.remove('hidden');
    }

    closeModal() {
        document.getElementById('rb-modal').classList.add('hidden');
    }

    /**
     * Conecta na RB física em tempo real a partir dos campos de IP/MAC/Usuário/Senha do Modal
     * e importa todo o estado configurado nela (Interfaces Bridge/VLAN, Links WAN, Regras de Firewall com posição,
     * Rotas Estáticas, DNS, Lease DHCP, Netwatch, VPN e Nomes das Portas) diretamente para o formulário!
     */
    async importLiveStateIntoModalForm() {
        const ip = (document.getElementById('ip')?.value || '').trim();
        const mac = (document.getElementById('mac')?.value || '').trim();
        const username = (document.getElementById('username')?.value || 'admin').trim();
        const password = document.getElementById('password')?.value || '';

        if (!ip && !mac) {
            this.showToast('Informe o IP ou Endereço MAC da RouterBoard antes de importar.', 'error');
            return;
        }

        this.showToast(`Lendo estado completo da RB física (${ip || mac})...`, 'info');
        try {
            const res = await fetch('/api/routeros/audit', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    ip: ip || '0.0.0.0',
                    mac,
                    port: 8728,
                    username,
                    password,
                    fallbackHosts: [ip, '192.168.88.1', '192.168.1.1'].filter(Boolean)
                })
            });
            const data = await res.json();
            if (!data.ok || !data.liveState) {
                throw new Error(data.error || 'Falha ao ler configurações da RB.');
            }

            const live = data.liveState;
            if (live.identity && !document.getElementById('companyAlias').value.trim()) {
                document.getElementById('companyAlias').value = live.identity;
            }
            if (live.identity && !document.getElementById('companyName').value.trim()) {
                document.getElementById('companyName').value = live.identity;
            }

            // Preenche Seção 2: Interfaces (Bridges & VLANs)
            if (Array.isArray(live.networkInterfaces) && live.networkInterfaces.length > 0) {
                const ifacesContainer = document.getElementById('interfaces-container');
                ifacesContainer.innerHTML = '';
                live.networkInterfaces.forEach(iface => this.addInterfaceRow(iface));
            }

            // Preenche Seção 3: Links WAN
            if (Array.isArray(live.links) && live.links.length > 0) {
                const linksContainer = document.getElementById('links-container');
                linksContainer.innerHTML = '';
                live.links.forEach(l => this.addLinkRow(l));
            }

            // Preenche Seção 4: Regras de Firewall Reais (NAT, Filter, Mangle) com Posição
            if (Array.isArray(live.firewallRules)) {
                const fwContainer = document.getElementById('firewall-rules-container');
                fwContainer.innerHTML = '';
                live.firewallRules.forEach(rule => this.addFirewallRuleRow(rule));
            }

            // Preenche Seção 5: DNS, Lease DHCP, Netwatch, VPN, Portas e Rotas Estáticas
            if (live.dnsServers) document.getElementById('eq-dns-servers').value = live.dnsServers;
            if (live.dhcpLeaseTime) document.getElementById('eq-dhcp-lease').value = live.dhcpLeaseTime;

            if (live.netwatchConfig) {
                document.getElementById('eq-netwatch-enabled').checked = Boolean(live.netwatchConfig.enabled);
                document.getElementById('eq-netwatch-host').value = live.netwatchConfig.host || '8.8.8.8';
                document.getElementById('eq-netwatch-interval').value = live.netwatchConfig.interval || '00:00:10';
                document.getElementById('eq-netwatch-timeout').value = live.netwatchConfig.timeout || '1s';
            }

            if (live.vpnConfig) {
                document.getElementById('vpnLansoft').checked = Boolean(live.vpnConfig.enabled);
                this.populateVpnForm(live.vpnConfig, { preserveCertificate: true, clearPending: false });
            }

            if (live.portRenaming) {
                document.getElementById('eq-port-ether1').value = live.portRenaming.ether1 || 'ether1-WAN1';
                document.getElementById('eq-port-ether2').value = live.portRenaming.ether2 || 'ether2-WAN2';
                document.getElementById('eq-port-ether3').value = live.portRenaming.ether3 || 'ether3-LAN';
                document.getElementById('eq-port-ether4').value = live.portRenaming.ether4 || 'ether4-LAN';
                document.getElementById('eq-port-ether5').value = live.portRenaming.ether5 || 'ether5-LAN';
            }

            if (Array.isArray(live.staticRoutes)) {
                const routesContainer = document.getElementById('static-routes-container');
                routesContainer.innerHTML = '';
                live.staticRoutes.forEach(rt => this.addStaticRouteRow(rt));
            }

            this.showToast(`Estado completo da RB "${live.identity}" (${live.boardName} • RouterOS ${live.routerOsVersion}) importado para o formulário!`);
        } catch (err) {
            this.showToast(`Erro ao importar estado da RB: ${err.message}`, 'error');
        }
    }

    async saveEquipmentForm(event) {
        event.preventDefault();

        const editId = document.getElementById('edit-id').value;
        const companyName = document.getElementById('companyName').value;
        const companyAlias = document.getElementById('companyAlias').value;
        const ip = document.getElementById('ip').value;
        const mac = document.getElementById('mac').value;
        const username = document.getElementById('username').value || 'admin';
        const password = document.getElementById('password').value;
        const isNew = document.getElementById('isNewEquipment').checked;
        const vpnLansoft = document.getElementById('vpnLansoft').checked;

        const networkInterfaces = [];
        document.querySelectorAll('#interfaces-container .interface-row').forEach((row, idx) => {
            const type = row.querySelector('.iface-type').value;
            const isVlan = type === 'vlan';
            const vlanId = isVlan ? (row.querySelector('.iface-vlan-id').value.trim() || '10') : '';
            const defaultName = isVlan ? `vlan${vlanId}` : (idx === 0 ? 'Bridge_LAN' : `Bridge_${idx + 1}`);
            const name = row.querySelector('.iface-name').value.trim() || defaultName;
            const ifaceIp = row.querySelector('.iface-ip').value.trim();
            const dhcpPool = row.querySelector('.iface-pool').value.trim() || '-';
            const ports = isVlan ? '' : (row.querySelector('.iface-ports').value.trim() || '3,4,5');
            const parentInterface = isVlan ? (row.querySelector('.iface-parent').value.trim() || 'Bridge_LAN') : '';

            networkInterfaces.push({
                type,
                name,
                vlanId,
                ip: ifaceIp,
                dhcpPool,
                ports,
                parentInterface
            });
        });

        const links = [];
        document.querySelectorAll('.link-row').forEach((row, idx) => {
            const fixedIpVal = row.querySelector('.link-fixed-ip') ? row.querySelector('.link-fixed-ip').value.trim() : '';
            links.push({
                name: row.querySelector('.link-name').value || `WAN ${idx + 1}`,
                provider: row.querySelector('.link-provider').value,
                bandwidth: row.querySelector('.link-bandwidth').value,
                hasFixedIp: fixedIpVal !== '',
                fixedIp: fixedIpVal,
                gateway: row.querySelector('.link-gateway') ? row.querySelector('.link-gateway').value.trim() : '',
                port: row.querySelector('.link-port').value,
                mode: row.querySelector('.link-mode').value,
                pppoeUser: row.querySelector('.link-pppoe-user') ? row.querySelector('.link-pppoe-user').value : '',
                pppoePass: row.querySelector('.link-pppoe-pass') ? row.querySelector('.link-pppoe-pass').value : '',
                isMain: row.querySelector('input[name="mainLinkRadio"]').checked
            });
        });

        // Seção 4: Coleta Regras de Firewall declarativas e Rotinas Vinculadas
        const firewallRules = [];
        document.querySelectorAll('#firewall-rules-container .fw-rule-row').forEach((row, idx) => {
            firewallRules.push({
                table: row.querySelector('.fw-table').value,
                chain: row.querySelector('.fw-chain').value.trim() || 'input',
                action: row.querySelector('.fw-action').value,
                protocol: row.querySelector('.fw-protocol').value.trim(),
                dstPort: row.querySelector('.fw-dst-port').value.trim(),
                srcAddress: row.querySelector('.fw-src-addr').value.trim(),
                dstAddress: row.querySelector('.fw-dst-addr').value.trim(),
                inInterface: row.querySelector('.fw-in-iface').value.trim(),
                outInterface: row.querySelector('.fw-out-iface').value.trim(),
                toAddresses: row.querySelector('.fw-to-addr') ? row.querySelector('.fw-to-addr').value.trim() : '',
                toPorts: row.querySelector('.fw-to-port') ? row.querySelector('.fw-to-port').value.trim() : '',
                position: row.querySelector('.fw-position').value.trim().toUpperCase() || String(idx + 1),
                comment: row.querySelector('.fw-comment').value.trim() || `Regra_${idx + 1}`
            });
        });

        const attachedRoutines = [];
        document.querySelectorAll('#attached-routines-container .attached-routine-row').forEach(row => {
            const selectEl = row.querySelector('.attached-routine-select');
            const routineId = selectEl ? selectEl.value : '';
            const routineObj = this.db.getAutomationRoutines().find(r => r.id === routineId);
            const inputs = {};
            row.querySelectorAll('.attached-routine-input').forEach(inp => {
                const k = inp.getAttribute('data-var-key');
                if (k) inputs[k] = inp.value.trim();
            });
            if (routineId) {
                attachedRoutines.push({
                    routineId,
                    routineName: (routineObj && routineObj.name) ? routineObj.name : routineId,
                    inputs
                });
            }
        });

        // Seção 5: Coleta DNS, Lease DHCP, Netwatch Failover, VPN L2TP, Nomenclatura de Portas e Rotas Estáticas
        const dnsServers = (document.getElementById('eq-dns-servers')?.value || '8.8.8.8,1.1.1.1').trim();
        const dhcpLeaseTime = (document.getElementById('eq-dhcp-lease')?.value || '08:00:00').trim();
        const netwatchConfig = {
            enabled: Boolean(document.getElementById('eq-netwatch-enabled')?.checked),
            host: (document.getElementById('eq-netwatch-host')?.value || '8.8.8.8').trim(),
            interval: (document.getElementById('eq-netwatch-interval')?.value || '00:00:10').trim(),
            timeout: (document.getElementById('eq-netwatch-timeout')?.value || '1s').trim(),
            upScript: '/ip route enable [find comment="LinkPrincipal"]',
            downScript: '/ip route disable [find comment="LinkPrincipal"]'
        };
        const vpnType = (document.getElementById('eq-vpn-type')?.value || 'openvpn').trim().toLowerCase() === 'wireguard' ? 'wireguard' : 'openvpn';
        const vpnName = (document.getElementById('eq-vpn-name')?.value || (vpnType === 'wireguard' ? 'wg-lansoft' : 'vpn-lansoft')).trim();
        const vpnServer = (document.getElementById('eq-vpn-server')?.value || '187.49.176.134').trim();
        const vpnPort = (document.getElementById('eq-vpn-port')?.value || (vpnType === 'wireguard' ? '51820' : '1195')).trim();
        const vpnMode = (document.getElementById('eq-vpn-mode')?.value || 'ip').trim().toLowerCase();
        const vpnUser = (document.getElementById('eq-vpn-user')?.value || 'ary').trim();
        const vpnPassword = document.getElementById('eq-vpn-password')?.value || '';
        const vpnProfile = (document.getElementById('eq-vpn-profile')?.value || 'default').trim();
        const vpnAuth = (document.getElementById('eq-vpn-auth')?.value || 'sha1').trim().toLowerCase();
        const vpnCipher = (document.getElementById('eq-vpn-cipher')?.value || 'aes256').trim().toLowerCase();
        const vpnVerifyCert = Boolean(document.getElementById('eq-vpn-verify-cert')?.checked);
        const vpnPeerDns = Boolean(document.getElementById('eq-vpn-peer-dns')?.checked);
        const vpnDefaultRoute = Boolean(document.getElementById('eq-vpn-default-route')?.checked);
        const vpnCertPass = document.getElementById('eq-vpn-cert-pass')?.value || '';
        const wgPrivateKey = (document.getElementById('eq-vpn-wg-private-key')?.value || '').trim();
        const wgAddress = (document.getElementById('eq-vpn-wg-address')?.value || '').trim();
        const wgPeerPublicKey = (document.getElementById('eq-vpn-wg-peer-public-key')?.value || '').trim();
        const wgPresharedKey = (document.getElementById('eq-vpn-wg-preshared-key')?.value || '').trim();
        const wgAllowedAddress = (document.getElementById('eq-vpn-wg-allowed')?.value || '0.0.0.0/0').trim();
        const wgKeepalive = (document.getElementById('eq-vpn-wg-keepalive')?.value || '25s').trim();
        const wgListenPort = (document.getElementById('eq-vpn-wg-listen-port')?.value || '').trim();

        let certFileName = (document.getElementById('eq-vpn-cert-existing')?.value || '').trim();
        let certFolder = (document.getElementById('eq-vpn-cert-folder')?.value || '').trim();
        let certName = (document.getElementById('eq-vpn-cert-name')?.value || '').trim();

        if (vpnLansoft) {
            if (vpnType === 'openvpn' && !certFileName && !this.pendingVpnCertificate) {
                this.showToast('Anexe o arquivo de certificado OpenVPN antes de salvar o cadastro.', 'error');
                return;
            }
            if (vpnType === 'wireguard' && (!wgPrivateKey || !wgAddress || !wgPeerPublicKey)) {
                this.showToast('Preencha a chave privada, o IP da interface e a chave pública do peer WireGuard.', 'warning');
                return;
            }
        }

        // Persiste o certificado na pasta data/certificados/<EMPRESA/ALIAS>/ antes de salvar o cadastro.
        if (this.pendingVpnCertificate && this.pendingVpnCertificate.base64) {
            try {
                const upload = await this._postJsonSafe('/api/vpn/certificates/upload', {
                    alias: this._normalizeAliasForFolder(companyAlias),
                    fileName: this.pendingVpnCertificate.fileName,
                    contentBase64: this.pendingVpnCertificate.base64
                });
                if (!upload || !upload.ok) {
                    throw new Error((upload && upload.error) || 'Falha ao gravar o certificado no servidor.');
                }
                certFileName = upload.fileName;
                certFolder = upload.folderName;
                this.pendingVpnCertificate = null;
            } catch (err) {
                this.showToast(`Erro ao salvar certificado OpenVPN: ${err.message}`, 'error');
                return;
            }
        }
        if (vpnLansoft && vpnType === 'openvpn' && !certFileName) {
            this.showToast('Anexe o arquivo de certificado OpenVPN antes de salvar o cadastro.', 'error');
            return;
        }
        if (!certName && certFileName) certName = certFileName.replace(/\.[^.]+$/, '');

        const vpnConfig = {
            enabled: vpnLansoft,
            type: vpnType,
            name: vpnName,
            connectTo: vpnServer,
            port: vpnPort,
            mode: vpnMode,
            user: vpnUser,
            password: vpnPassword,
            profile: vpnProfile,
            certificateFileName: certFileName,
            certificateFolder: certFolder || (certFileName ? this._normalizeAliasForFolder(companyAlias) : ''),
            certificateName: certName,
            certificatePassphrase: vpnCertPass,
            verifyServerCertificate: vpnVerifyCert,
            auth: vpnAuth,
            cipher: vpnCipher,
            usePeerDns: vpnPeerDns,
            addDefaultRoute: vpnDefaultRoute,
            wgPrivateKey,
            wgAddress,
            wgPeerPublicKey,
            wgPresharedKey,
            wgAllowedAddress,
            wgPersistentKeepalive: wgKeepalive,
            wgListenPort
        };
        const portRenaming = {
            enabled: Boolean(document.getElementById('eq-port-renaming-enabled')?.checked),
            ether1: (document.getElementById('eq-port-ether1')?.value || 'ether1-WAN1').trim(),
            ether2: (document.getElementById('eq-port-ether2')?.value || 'ether2-WAN2').trim(),
            ether3: (document.getElementById('eq-port-ether3')?.value || 'ether3-LAN').trim(),
            ether4: (document.getElementById('eq-port-ether4')?.value || 'ether4-LAN').trim(),
            ether5: (document.getElementById('eq-port-ether5')?.value || 'ether5-LAN').trim()
        };

        const staticRoutes = [];
        document.querySelectorAll('#static-routes-container .static-route-row').forEach((row, idx) => {
            const dstAddress = row.querySelector('.route-dst').value.trim();
            const gateway = row.querySelector('.route-gw').value.trim();
            const distance = row.querySelector('.route-dist').value.trim() || '1';
            const comment = row.querySelector('.route-comment').value.trim() || `Rota_${idx + 1}`;
            if (dstAddress && gateway) {
                staticRoutes.push({ dstAddress, gateway, distance, comment });
            }
        });

        const savedEquipment = await this.db.saveEquipment({
            id: editId ? Number(editId) : null,
            companyName,
            companyAlias,
            ip,
            mac,
            username,
            password,
            isNew,
            networkInterfaces,
            firewallRules,
            attachedRoutines,
            dnsServers,
            dhcpLeaseTime,
            netwatchConfig,
            vpnConfig,
            portRenaming,
            staticRoutes,
            vpnLansoft,
            links
        });

        this.closeModal();
        this.renderInventoryTable();
        this.updateDashboardStats();
        this.showToast(editId ? 'Equipamento atualizado com sucesso!' : 'Equipamento cadastrado com sucesso!');
        return savedEquipment;
    }

    /**
     * Fluxo de cadastro (1ª ação possível): Salva o cadastro e IMEDIATAMENTE baixa todas as configurações
     * reais da RB física (Interfaces, Links, Firewall, Rotas, DNS, Netwatch, VPN) guardando-as no banco local.
     */
    async saveEquipmentFormAndDownloadFromRb() {
        const form = document.getElementById('rb-form');
        if (form && !form.reportValidity()) return;
        const saved = await this.saveEquipmentForm({ preventDefault() {} });
        if (saved) await this.downloadRbStateDirectly(saved.id);
    }

    /**
     * Fluxo de cadastro (2ª ação possível): Salva o cadastro e já abre a aplicação na RB
     * (RB nova => Implantação completa; RB em produção => Atualização incremental).
     */
    async saveEquipmentFormAndProvisionNow() {
        const form = document.getElementById('rb-form');
        if (form && !form.reportValidity()) return;
        const saved = await this.saveEquipmentForm({ preventDefault() {} });
        if (saved) this.initiateProvisioningFlow(saved.id);
    }

    /**
     * Fluxo de cadastro (3ª ação possível): Salva o cadastro e abre o Provisionamento Offline
     * (gera/registra senhas no cofre e exporta script .rsc + instruções para execução manual).
     */
    async saveEquipmentFormAndExportOffline() {
        const form = document.getElementById('rb-form');
        if (form && !form.reportValidity()) return;
        const saved = await this.saveEquipmentForm({ preventDefault() {} });
        if (saved) await this.openOfflineProvisioningModal(saved.id);
    }

    /**
     * Baixa o estado real atual da RB física e grava no cadastro local (Importação / Backup Declarativo).
     */
    async downloadRbStateDirectly(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;
        this.showToast(`Baixando configurações reais da RB ${eq.companyAlias}...`, 'info');
        try {
            await this.audit.inspectAndCompare(equipmentId);
            const updated = await this.audit.syncRbToLocalDatabase(equipmentId);
            // RB que já possui configuração baixada passa a ser tratada como RB em produção (atualizações incrementais)
            await this.db.saveEquipment({ ...updated, isNew: false });
            this.renderInventoryTable();
            this.updateDashboardStats();
            this.updateDatabasePanel();
            this.showToast(`Configurações da RB ${eq.companyAlias} baixadas e salvas no cadastro! Agora você pode usar "Atualizar" apenas com o que for novo.`);
        } catch (err) {
            this.showToast(`Não foi possível baixar da RB: ${err.message}`, 'error');
        }
    }

    async deleteEquipment(id) {
        const eq = this.db.getEquipmentById(id);
        if (!eq) return;
        if (confirm(`Deseja realmente excluir o equipamento ${eq.companyAlias} (${eq.companyName})?`)) {
            await this.db.deleteEquipment(id);
            this.renderInventoryTable();
            this.updateDashboardStats();
            this.showToast('Equipamento removido do inventário.');
        }
    }

    scrollDetailsTo(sectionId) {
        const scroll = document.getElementById('details-scroll');
        const target = document.getElementById(sectionId);
        if (!scroll || !target) return;
        scroll.scrollTo({ top: Math.max(0, target.offsetTop - 8), behavior: 'smooth' });
        document.querySelectorAll('#details-content .details-menu-btn').forEach(btn => {
            btn.classList.toggle('details-menu-active', btn.getAttribute('data-target') === sectionId);
        });
    }

    showDetailsModal(id) {
        const eq = this.db.getEquipmentById(id);
        if (!eq) return;

        const esc = (v) => this._escapeHtml(v);
        const content = document.getElementById('details-content');
        const netIfaces = Array.isArray(eq.networkInterfaces)
            ? eq.networkInterfaces
            : window.DatabaseManager.normalizeNetworkInterfaces(eq);
        const vpnCfg = (eq.vpnConfig && typeof eq.vpnConfig === 'object') ? eq.vpnConfig : {};
        const vpnType = String(vpnCfg.type || 'openvpn').toLowerCase() === 'wireguard' ? 'wireguard' : 'openvpn';
        const vpnPort = vpnCfg.port || (vpnType === 'wireguard' ? '51820' : '1195');
        const vpnServer = vpnCfg.connectTo || '187.49.176.134';
        const vpnCertMissing = Boolean(eq.vpnLansoft && vpnType === 'openvpn' && !vpnCfg.certificateFileName);
        const vpnWgMissing = Boolean(eq.vpnLansoft && vpnType === 'wireguard' && (!vpnCfg.wgPrivateKey || !vpnCfg.wgPeerPublicKey || !vpnCfg.wgAddress));

        const bridges = netIfaces.filter(i => i.type === 'bridge');
        const vlans = netIfaces.filter(i => i.type === 'vlan');
        const dhcpCount = netIfaces.filter(i => i.dhcpPool && i.dhcpPool !== '-' && i.ip).length;
        const links = Array.isArray(eq.links) ? eq.links : [];
        const mainLink = links.find(l => l.isMain) || links[0];
        const fwRules = Array.isArray(eq.firewallRules) ? eq.firewallRules : [];
        const offline = eq.offlineProvisioning || null;
        const logs = (this.db.state.logs || []).filter(l => Number(l.equipmentId) === Number(eq.id)).slice(0, 8);
        const diag = eq.lastDiagnostic || null;
        const devInfo = diag && diag.deviceInfo ? diag.deviceInfo : null;
        const cpuPct = devInfo && devInfo.cpuLoadPercent !== undefined ? Math.max(0, Math.min(100, Number(devInfo.cpuLoadPercent) || 0)) : null;
        const memPct = devInfo && Number(devInfo.totalMemory) > 0 ? Math.round(((Number(devInfo.totalMemory) - Number(devInfo.freeMemory || 0)) / Number(devInfo.totalMemory)) * 100) : null;
        const hddPct = devInfo && Number(devInfo.totalHdd) > 0 ? Math.round(((Number(devInfo.totalHdd) - Number(devInfo.freeHdd || 0)) / Number(devInfo.totalHdd)) * 100) : null;
        const fmtBytes = (bytes) => {
            const n = Number(bytes) || 0;
            if (n >= 1024 * 1024 * 1024) return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
            if (n >= 1024 * 1024) return `${Math.round(n / (1024 * 1024))} MB`;
            return `${Math.round(n / 1024)} KB`;
        };
        const metricBar = (pct) => `<div class="h-1.5 w-full rounded-full bg-gray-700 overflow-hidden mt-2"><div class="h-full rounded-full bg-blue-500" style="width:${Math.max(0, Math.min(100, pct || 0))}%"></div></div>`;

        const ifacesHtml = netIfaces.map(iface => {
            const isBridge = iface.type === 'bridge';
            return `
                <div class="bg-gray-800/80 p-3 rounded-xl border ${isBridge ? 'border-blue-500/30' : 'border-cyan-500/30'} text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div class="flex items-center gap-2 min-w-0">
                        <span class="px-2 py-0.5 rounded ${isBridge ? 'bg-blue-500/20 text-blue-300' : 'bg-cyan-500/20 text-cyan-300'} font-bold text-[10px] shrink-0">${isBridge ? 'BRIDGE' : `VLAN ${esc(iface.vlanId)}`}</span>
                        <strong class="text-white font-mono break-all">${esc(iface.name)}</strong>
                    </div>
                    <div class="text-gray-300 font-mono text-[11px] flex flex-wrap gap-x-3 gap-y-0.5">
                        <span>IP: <span class="${isBridge ? 'text-blue-300' : 'text-cyan-300'}">${esc(iface.ip || '-')}</span></span>
                        <span>Pool: <span class="text-amber-300">${esc(iface.dhcpPool || '-')}</span></span>
                        ${isBridge ? `<span>Portas: <span class="text-emerald-300">${esc(iface.ports || '-')}</span></span>` : `<span>Saída: <span class="text-purple-300">${esc(iface.parentInterface || 'Bridge_LAN')}</span></span>`}
                    </div>
                </div>`;
        }).join('');

        const linksHtml = links.map(l => `
            <div class="bg-gray-800/90 p-3 rounded-xl border border-gray-700 text-xs space-y-1">
                <div class="flex flex-wrap justify-between gap-2 font-bold text-white">
                    <span>${esc(l.name)} — ${esc(l.provider || 'Provedor')} (${esc(l.bandwidth || 'N/I')})</span>
                    ${l.isMain ? '<span class="text-amber-300 bg-amber-500/10 px-2 py-0.5 rounded border border-amber-500/30">Link Principal (Dist 1)</span>' : '<span class="text-gray-400">Backup (Dist 2)</span>'}
                </div>
                <div class="text-gray-300">Porta Física: <code class="text-blue-300">${esc(l.port)}</code> | Modo: <strong class="uppercase">${esc(l.mode)}</strong></div>
                ${l.fixedIp ? `<div class="text-gray-400">IP Estático: ${esc(l.fixedIp)} (GW: ${esc(l.gateway || 'Auto')})</div>` : ''}
                ${l.mode === 'pppoe' ? `<div class="text-gray-400">Credencial PPPoE: <code class="text-emerald-300">${esc(l.pppoeUser || 'N/I')}</code></div>` : ''}
            </div>
        `).join('') || '<div class="text-xs text-gray-500">Nenhum link WAN cadastrado.</div>';

        const fwHtml = fwRules.map(fw => `
            <div class="bg-gray-800/80 p-2 rounded-lg border border-amber-500/30 text-[11px] font-mono flex flex-wrap justify-between gap-2">
                <span class="break-all"><strong class="text-amber-300 uppercase">[${esc(fw.table)}/${esc(fw.chain)}]</strong> <span class="text-emerald-300">${esc(fw.action)}</span> ${fw.protocol ? `proto=${esc(fw.protocol)}` : ''} ${fw.dstPort ? `port=${esc(fw.dstPort)}` : ''} ${fw.sourceAddress || fw.srcAddress ? `src=${esc(fw.srcAddress)}` : ''} ${fw.dstAddress ? `dst=${esc(fw.dstAddress)}` : ''} ${fw.toAddresses ? `to=${esc(fw.toAddresses)}:${esc(fw.toPorts || '')}` : ''}</span>
                <span class="text-purple-300 font-bold shrink-0">Pos: #${esc(fw.position || 'AUTO')}</span>
            </div>
        `).join('') || '<div class="text-xs text-gray-500">Nenhuma regra de firewall declarada.</div>';

        const logsHtml = logs.map(log => {
            const badgeClass = log.type === 'SUCCESS' ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30'
                : log.type === 'WARNING' ? 'bg-amber-500/20 text-amber-300 border-amber-500/30'
                : log.type === 'ERROR' ? 'bg-red-500/20 text-red-300 border-red-500/30'
                : 'bg-blue-500/20 text-blue-300 border-blue-500/30';
            return `<div class="py-2 border-b border-gray-800 last:border-0 text-[11px] flex flex-col sm:flex-row gap-1 sm:gap-2">
                <span class="text-gray-500 shrink-0">${esc(log.timestamp)}</span>
                <span class="px-1.5 py-0.5 rounded border ${badgeClass} font-bold h-fit w-fit shrink-0">${esc(log.type)}</span>
                <span class="text-cyan-300 font-semibold shrink-0">${esc(log.step)}</span>
                <span class="text-gray-300 break-all">${esc(log.message)}</span>
            </div>`;
        }).join('') || '<div class="text-xs text-gray-500 py-3">Nenhum registro de histórico para este equipamento.</div>';

        content.innerHTML = `
            <div class="grid grid-cols-1 lg:grid-cols-[190px_minmax(0,1fr)] gap-4 h-full">
                <!-- Submenu lateral estilo MKController -->
                <aside class="bg-gray-900/60 border border-gray-700 rounded-xl p-2 flex lg:flex-col gap-1 overflow-x-auto lg:overflow-visible nav-scroll">
                    <div class="hidden lg:flex items-center gap-2 px-2 py-1.5 mb-1 text-[10px] font-bold uppercase tracking-wider text-gray-400 border-b border-gray-700">
                        <i class="fa-solid fa-sliders text-blue-400"></i> Menu do Dispositivo
                    </div>
                    ${[
                        ['det-geral', 'fa-circle-info', 'General information'],
                        ['det-interfaces', 'fa-network-wired', 'Interfaces / IP'],
                        ['det-wan', 'fa-globe', 'Internet Link'],
                        ['det-vpn', 'fa-shield-halved', 'VPN Corporativa'],
                        ['det-security', 'fa-fire-flame-curved', 'Firewall & Serviços'],
                        ['det-backups', 'fa-cloud-arrow-down', 'Backups / Offline'],
                        ['det-history', 'fa-clock-rotate-left', 'Histórico']
                    ].map(([sid, icon, label], idx) => `
                        <button data-target="${sid}" onclick="appUI.scrollDetailsTo('${sid}')" class="details-menu-btn ${idx === 0 ? 'details-menu-active' : ''} flex items-center gap-2 px-2.5 py-2 rounded-lg text-left text-[11px] font-semibold text-gray-300 hover:bg-blue-600/10 hover:text-blue-300 transition whitespace-nowrap shrink-0">
                            <i class="fa-solid ${icon} w-3.5 text-center text-blue-400"></i><span>${label}</span>
                        </button>
                    `).join('')}
                </aside>

                <div id="details-scroll" class="relative overflow-y-auto pr-1 space-y-3 max-h-[70vh] lg:max-h-[74vh] min-w-0">
                    <!-- Cabeçalho do dispositivo -->
                    <section id="det-geral" class="mk-card p-4 space-y-4">
                        <div class="flex flex-col md:flex-row md:items-center justify-between gap-3">
                            <div class="flex items-center gap-3 min-w-0">
                                <div class="w-11 h-11 rounded-xl bg-blue-600/15 text-blue-500 flex items-center justify-center shrink-0">
                                    <i class="fa-solid fa-server text-lg"></i>
                                </div>
                                <div class="min-w-0">
                                    <div class="flex flex-wrap items-center gap-2">
                                        <h4 class="text-lg font-bold text-white truncate">${esc(eq.companyAlias)}</h4>
                                        <span class="px-2.5 py-0.5 rounded-full text-[10px] font-bold ${eq.isNew ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30' : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'}">${eq.isNew ? 'Novo / do zero' : 'Em produção'}</span>
                                        ${eq.vpnLansoft ? `<span class="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">VPN ${vpnType === 'wireguard' ? 'WireGuard' : 'OpenVPN'}</span>` : ''}
                                    </div>
                                    <p class="text-xs text-gray-400 mt-0.5 truncate">${esc(eq.companyName)} • MikroTik RouterOS ${esc(eq.routerOsVersion || 'N/D')}</p>
                                </div>
                            </div>
                            <div class="flex flex-wrap gap-2">
                                <button onclick="appUI.closeDetailsModal(); appUI.openDirectConsoleModal(${eq.id})" class="bg-blue-600 hover:bg-blue-500 text-white px-3 py-2 rounded-lg text-xs font-semibold flex items-center gap-1.5 cursor-pointer">
                                    <i class="fa-solid fa-terminal"></i> Access Device
                                </button>
                                <button onclick="appUI.launchWinbox(${eq.id}, false)" class="bg-gray-700/60 hover:bg-gray-600/60 text-gray-200 px-3 py-2 rounded-lg text-xs font-semibold border border-gray-600 flex items-center gap-1.5 cursor-pointer">
                                    <i class="fa-solid fa-window-restore"></i> WinBox
                                </button>
                                <button onclick="appUI.openOfflineProvisioningModal(${eq.id})" class="bg-gray-700/60 hover:bg-gray-600/60 text-gray-200 px-3 py-2 rounded-lg text-xs font-semibold border border-gray-600 flex items-center gap-1.5 cursor-pointer">
                                    <i class="fa-solid fa-file-code"></i> Offline .RSC
                                </button>
                                <button onclick="appUI.closeDetailsModal(); appUI.initiateProvisioningFlow(${eq.id})" class="bg-amber-600/20 hover:bg-amber-600/40 text-amber-300 px-3 py-2 rounded-lg text-xs font-bold border border-amber-500/40 flex items-center gap-1.5 cursor-pointer">
                                    <i class="fa-solid fa-wand-magic-sparkles"></i> ${eq.isNew ? 'Provisionar' : 'Reconfigurar'}
                                </button>
                            </div>
                        </div>
                        <div class="grid grid-cols-2 lg:grid-cols-4 gap-2 text-[11px]">
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                <span class="text-gray-400 block">IP de Acesso</span>
                                <strong class="text-blue-400 font-mono text-sm">${esc(eq.ip)}</strong>
                            </div>
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                <span class="text-gray-400 block">MAC Address</span>
                                <strong class="text-gray-200 font-mono text-xs select-all">${esc(eq.mac)}</strong>
                            </div>
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                <span class="text-gray-400 block">Modelo / RouterOS</span>
                                <strong class="text-gray-200 text-xs">${esc(eq.model || 'RouterBoard')} • ${esc(eq.routerOsVersion || 'N/D')}</strong>
                            </div>
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                <span class="text-gray-400 block">Bridge Principal</span>
                                <strong class="text-emerald-300 font-mono text-xs">${esc(eq.bridgeLanIp || '192.168.1.1/24')}</strong>
                            </div>
                        </div>
                    </section>

                    <!-- Cards de resumo estilo console MKController -->
                    <section class="grid grid-cols-1 md:grid-cols-3 gap-3">
                        <button onclick="appUI.scrollDetailsTo('det-wan')" class="mk-stat-card text-left p-4 group cursor-pointer">
                            <div class="flex justify-between items-start gap-2">
                                <div>
                                    <span class="text-[11px] font-semibold uppercase text-gray-400">Links WAN &amp; Failover</span>
                                    <div class="text-2xl font-bold text-white mt-1">${links.length}</div>
                                    <div class="text-[11px] text-gray-400 mt-0.5">${mainLink ? `${esc(mainLink.provider || 'Provedor')} • ${esc(mainLink.bandwidth || 'N/I')}` : 'Nenhum link cadastrado'}</div>
                                </div>
                                <span class="w-9 h-9 rounded-lg bg-blue-500/15 text-blue-400 flex items-center justify-center group-hover:bg-blue-600 group-hover:text-white transition"><i class="fa-solid fa-globe"></i></span>
                            </div>
                        </button>
                        <button onclick="appUI.scrollDetailsTo('det-vpn')" class="mk-stat-card text-left p-4 group cursor-pointer">
                            <div class="flex justify-between items-start gap-2">
                                <div class="min-w-0">
                                    <span class="text-[11px] font-semibold uppercase text-gray-400">VPN Corporativa Lansoft</span>
                                    <div class="text-lg font-bold ${eq.vpnLansoft ? 'text-emerald-600' : 'text-gray-400'} mt-1">${eq.vpnLansoft ? (vpnType === 'wireguard' ? 'WireGuard ativa' : 'OpenVPN ativa') : 'Desativada'}</div>
                                    <div class="text-[11px] text-gray-400 mt-0.5 truncate">${eq.vpnLansoft ? `${esc(vpnServer)}:${esc(vpnPort)}` : 'Cliente → Empresa de TI'}</div>
                                </div>
                                <span class="w-9 h-9 rounded-lg bg-emerald-500/15 text-emerald-500 flex items-center justify-center group-hover:bg-emerald-600 group-hover:text-white transition"><i class="fa-solid fa-shield-halved"></i></span>
                            </div>
                        </button>
                        <button onclick="appUI.scrollDetailsTo('det-interfaces')" class="mk-stat-card text-left p-4 group cursor-pointer">
                            <div class="flex justify-between items-start gap-2">
                                <div>
                                    <span class="text-[11px] font-semibold uppercase text-gray-400">Interfaces &amp; DHCP</span>
                                    <div class="text-2xl font-bold text-white mt-1">${netIfaces.length}</div>
                                    <div class="text-[11px] text-gray-400 mt-0.5">${bridges.length} bridge(s) • ${vlans.length} VLAN(s) • ${dhcpCount} DHCP</div>
                                </div>
                                <span class="w-9 h-9 rounded-lg bg-cyan-500/15 text-cyan-600 flex items-center justify-center group-hover:bg-cyan-600 group-hover:text-white transition"><i class="fa-solid fa-network-wired"></i></span>
                            </div>
                        </button>
                    </section>

                    <!-- Telemetria do último diagnóstico (CPU, memória, storage, uptime) -->
                    <section id="det-metrics" class="space-y-2">
                        ${diag && devInfo ? `
                            <div class="grid grid-cols-2 lg:grid-cols-4 gap-3">
                                <div class="mk-card p-3.5">
                                    <div class="flex items-center justify-between gap-2">
                                        <span class="text-[11px] font-semibold uppercase text-gray-400">CPU</span>
                                        <i class="fa-solid fa-microchip text-blue-500"></i>
                                    </div>
                                    <div class="text-xl font-bold text-white mt-1">${cpuPct !== null ? `${cpuPct}%` : (esc(devInfo.cpuLoad) || 'N/D')}</div>
                                    ${metricBar(cpuPct || 0)}
                                    <div class="text-[10px] text-gray-400 mt-2 truncate">${esc(devInfo.cpuCount || '')} ${esc(devInfo.cpuFrequency || '')} ${esc(devInfo.architecture || '')}</div>
                                </div>
                                <div class="mk-card p-3.5">
                                    <div class="flex items-center justify-between gap-2">
                                        <span class="text-[11px] font-semibold uppercase text-gray-400">Memória</span>
                                        <i class="fa-solid fa-memory text-cyan-500"></i>
                                    </div>
                                    <div class="text-xl font-bold text-white mt-1">${memPct !== null ? `${memPct}%` : 'N/D'}</div>
                                    ${metricBar(memPct || 0)}
                                    <div class="text-[10px] text-gray-400 mt-2 truncate">${devInfo.totalMemory ? `${fmtBytes(Number(devInfo.totalMemory) - Number(devInfo.freeMemory || 0))} de ${fmtBytes(devInfo.totalMemory)}` : 'Sem dados de memória'}</div>
                                </div>
                                <div class="mk-card p-3.5">
                                    <div class="flex items-center justify-between gap-2">
                                        <span class="text-[11px] font-semibold uppercase text-gray-400">Storage</span>
                                        <i class="fa-solid fa-hard-drive text-amber-500"></i>
                                    </div>
                                    <div class="text-xl font-bold text-white mt-1">${hddPct !== null ? `${hddPct}%` : 'N/D'}</div>
                                    ${metricBar(hddPct || 0)}
                                    <div class="text-[10px] text-gray-400 mt-2 truncate">${devInfo.totalHdd ? `${fmtBytes(Number(devInfo.totalHdd) - Number(devInfo.freeHdd || 0))} de ${fmtBytes(devInfo.totalHdd)}` : 'Sem dados de storage'}</div>
                                </div>
                                <div class="mk-card p-3.5">
                                    <div class="flex items-center justify-between gap-2">
                                        <span class="text-[11px] font-semibold uppercase text-gray-400">Uptime</span>
                                        <i class="fa-solid fa-clock text-emerald-500"></i>
                                    </div>
                                    <div class="text-base sm:text-lg font-bold text-white mt-1 break-words">${esc(devInfo.uptime || 'N/D')}</div>
                                    <div class="text-[10px] text-emerald-600 mt-2 flex items-center gap-1"><i class="fa-solid fa-circle-check"></i> Última leitura: ${diag.at ? new Date(diag.at).toLocaleString('pt-BR') : 'N/D'}</div>
                                </div>
                            </div>
                            <div class="flex flex-wrap items-center justify-between gap-2 text-[10px] text-gray-400 px-1">
                                <span>Serial: <strong class="text-gray-200 font-mono">${esc(devInfo.serialNumber || 'N/D')}</strong> • Board: <strong class="text-gray-200">${esc(devInfo.boardName || 'N/D')}</strong> • RouterOS: <strong class="text-gray-200">${esc(devInfo.version || 'N/D')}</strong></span>
                                <button onclick="appUI.runHardwareDiagnostic(${eq.id})" class="text-blue-500 hover:text-blue-400 font-semibold cursor-pointer"><i class="fa-solid fa-rotate mr-1"></i>Atualizar telemetria</button>
                            </div>
                        ` : `
                            <div class="mk-card p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                                <div class="text-xs text-gray-400 flex items-center gap-2"><i class="fa-solid fa-chart-line text-blue-500"></i> Sem telemetria recente (CPU, memória, storage e uptime). Execute um diagnóstico real na RB para preencher estes indicadores.</div>
                                <button onclick="appUI.runHardwareDiagnostic(${eq.id})" class="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-1.5 rounded-lg text-xs font-bold cursor-pointer shrink-0"><i class="fa-solid fa-plug-circle-check mr-1"></i> Testar Hardware Real</button>
                            </div>
                        `}
                    </section>

                    <section id="det-interfaces" class="mk-card p-4 space-y-3">
                        <div class="flex flex-wrap justify-between items-center gap-2">
                            <h5 class="text-sm font-bold text-white flex items-center gap-2"><i class="fa-solid fa-network-wired text-blue-500"></i> Interfaces e Endereçamento IP</h5>
                            <span class="text-[11px] text-gray-400">${netIfaces.length} interface(s) lógica(s)</span>
                        </div>
                        <div class="space-y-2">${ifacesHtml || '<div class="text-xs text-gray-500">Nenhuma interface lógica configurada.</div>'}</div>
                    </section>

                    <section id="det-wan" class="mk-card p-4 space-y-3">
                        <div class="flex flex-wrap justify-between items-center gap-2">
                            <h5 class="text-sm font-bold text-white flex items-center gap-2"><i class="fa-solid fa-globe text-blue-500"></i> Internet Link / Provedores WAN</h5>
                            <span class="text-[11px] text-gray-400">DNS: ${esc(eq.dnsServers || '8.8.8.8,1.1.1.1')}</span>
                        </div>
                        <div class="grid grid-cols-1 md:grid-cols-2 gap-2">${linksHtml}</div>
                        <div class="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                <span class="text-gray-400 block">Lease DHCP</span>
                                <strong class="text-blue-300 font-mono">${esc(eq.dhcpLeaseTime || '08:00:00')}</strong>
                            </div>
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                <span class="text-gray-400 block">Failover Netwatch</span>
                                <strong class="text-emerald-300 font-mono">${eq.netwatchConfig && eq.netwatchConfig.enabled === false ? 'Desativado' : `${esc((eq.netwatchConfig && eq.netwatchConfig.host) || '8.8.8.8')} (${esc((eq.netwatchConfig && eq.netwatchConfig.interval) || '00:00:10')})`}</strong>
                            </div>
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                <span class="text-gray-400 block">Rotas Estáticas Extras</span>
                                <strong class="text-amber-300 font-mono">${(eq.staticRoutes || []).length} rota(s)</strong>
                            </div>
                        </div>
                    </section>

                    <section id="det-vpn" class="mk-card p-4 space-y-3">
                        <div class="flex flex-wrap justify-between items-center gap-2">
                            <h5 class="text-sm font-bold text-white flex items-center gap-2"><i class="fa-solid fa-shield-halved text-emerald-500"></i> VPN Corporativa Lansoft <span class="text-[10px] font-normal text-gray-400">(túnel de saída do cliente para a empresa de TI)</span></h5>
                            <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${eq.vpnLansoft ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30' : 'bg-gray-700/60 text-gray-400 border border-gray-600'}">${eq.vpnLansoft ? 'Ativa' : 'Inativa'}</span>
                        </div>
                        ${eq.vpnLansoft ? `
                            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-xs">
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block text-[10px] uppercase">Tipo</span>
                                    <strong class="text-emerald-300">${vpnType === 'wireguard' ? 'WireGuard (RouterOS v7)' : 'OpenVPN (com certificado)'}</strong>
                                </div>
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block text-[10px] uppercase">Servidor / Endpoint</span>
                                    <strong class="text-blue-300 font-mono">${esc(vpnServer)}:${esc(vpnPort)}</strong>
                                </div>
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block text-[10px] uppercase">Interface</span>
                                    <strong class="text-white font-mono">${esc(vpnCfg.name || (vpnType === 'wireguard' ? 'wg-lansoft' : 'vpn-lansoft'))}</strong>
                                </div>
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block text-[10px] uppercase">${vpnType === 'wireguard' ? 'IP WireGuard' : 'Certificado'}</span>
                                    <strong class="text-white font-mono">${esc(vpnType === 'wireguard' ? (vpnCfg.wgAddress || 'N/I') : (vpnCfg.certificateName || vpnCfg.certificateFileName || 'N/I'))}</strong>
                                </div>
                            </div>
                            ${vpnType === 'openvpn' ? `<div class="text-[11px] text-gray-400 flex flex-wrap gap-x-4 gap-y-1">
                                <span>Usuário: <strong class="text-gray-200 font-mono">${esc(vpnCfg.user || 'ary')}</strong></span>
                                <span>Porta: <strong class="text-gray-200 font-mono">${esc(vpnPort)}</strong></span>
                                <span>Modo: <strong class="text-gray-200 font-mono">${esc(vpnCfg.mode || 'ip')}</strong></span>
                                <span>Auth/Cipher: <strong class="text-gray-200 font-mono">${esc(vpnCfg.auth || 'sha1')} / ${esc(vpnCfg.cipher || 'aes256')}</strong></span>
                                <span>Arquivo: <strong class="text-gray-200 font-mono">${esc(vpnCfg.certificateFileName || 'não anexado')}</strong></span>
                            </div>` : ''}
                            ${vpnCertMissing ? '<div class="bg-amber-950/40 border border-amber-500/40 rounded-lg p-2.5 text-[11px] text-amber-200"><i class="fa-solid fa-triangle-exclamation mr-1"></i> VPN OpenVPN ativa, porém sem certificado anexado. Edite o cadastro e anexe o arquivo de certificado.</div>' : ''}
                            ${vpnWgMissing ? '<div class="bg-amber-950/40 border border-amber-500/40 rounded-lg p-2.5 text-[11px] text-amber-200"><i class="fa-solid fa-triangle-exclamation mr-1"></i> VPN WireGuard incompleta: preencha chave privada, IP da interface e chave pública do peer.</div>' : ''}
                        ` : '<div class="text-xs text-gray-500">VPN Corporativa Lansoft desativada no cadastro. Edite o equipamento para configurar OpenVPN (certificado) ou WireGuard.</div>'}
                    </section>

                    <section id="det-security" class="grid grid-cols-1 lg:grid-cols-2 gap-3">
                        <div class="mk-card p-4 space-y-2">
                            <h5 class="text-sm font-bold text-white flex items-center gap-2"><i class="fa-solid fa-fire-flame-curved text-amber-500"></i> Regras de Firewall &amp; NAT <span class="text-[10px] font-normal text-gray-400">(${fwRules.length})</span></h5>
                            <div class="space-y-1.5 max-h-56 overflow-y-auto pr-1">${fwHtml}</div>
                        </div>
                        <div class="mk-card p-4 space-y-3">
                            <h5 class="text-sm font-bold text-white flex items-center gap-2"><i class="fa-solid fa-gears text-cyan-500"></i> Serviços, Rotinas e Credenciais</h5>
                            <div class="grid grid-cols-2 gap-2 text-[11px]">
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block">Rotinas Vinculadas</span>
                                    <strong class="text-indigo-300">${(eq.attachedRoutines || []).length} rotina(s)</strong>
                                </div>
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block">Portas Físicas</span>
                                    <strong class="text-blue-300">${eq.portRenaming && eq.portRenaming.enabled === false ? 'Sem renomeação' : 'Padrão WAN/LAN'}</strong>
                                </div>
                            </div>
                            <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700 text-[11px] space-y-1">
                                <div class="flex justify-between gap-2"><span class="text-gray-400">Credencial admin:</span><strong class="text-amber-300 font-mono select-all break-all">${esc(eq.password || '(vazia / etiqueta)')}</strong></div>
                                <div class="flex justify-between gap-2"><span class="text-gray-400">Credencial Lansoft:</span><strong class="text-emerald-300 font-mono select-all break-all">${esc(eq.lansoftPassword || '(gerada no provisionamento)')}</strong></div>
                            </div>
                        </div>
                    </section>

                    <section id="det-backups" class="mk-card p-4 space-y-3">
                        <div class="flex flex-wrap justify-between items-center gap-2">
                            <h5 class="text-sm font-bold text-white flex items-center gap-2"><i class="fa-solid fa-cloud-arrow-down text-sky-500"></i> Backups / Provisionamento Offline</h5>
                            <button onclick="appUI.openOfflineProvisioningModal(${eq.id})" class="bg-sky-600 hover:bg-sky-500 text-white px-3 py-1.5 rounded-lg text-xs font-bold cursor-pointer"><i class="fa-solid fa-file-code mr-1"></i> Gerar / Exportar Pacote Offline</button>
                        </div>
                        ${offline ? `
                            <div class="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block">Script .RSC</span>
                                    <strong class="text-sky-300 font-mono break-all">${esc(offline.scriptFileName || 'N/I')}</strong>
                                </div>
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block">Instruções</span>
                                    <strong class="text-sky-300 font-mono break-all">${esc(offline.instructionsFileName || 'N/I')}</strong>
                                </div>
                                <div class="bg-gray-900/60 p-2.5 rounded-lg border border-gray-700">
                                    <span class="text-gray-400 block">Exportado em</span>
                                    <strong class="text-gray-200">${offline.exportedAt ? new Date(offline.exportedAt).toLocaleString('pt-BR') : 'N/I'}</strong>
                                </div>
                            </div>
                            ${offline.savedRscPath ? `<div class="text-[11px] text-gray-400 break-all"><i class="fa-solid fa-folder-open text-amber-500 mr-1"></i> Cópia local: <code class="text-gray-200">${esc(offline.savedRscPath)}</code></div>` : ''}
                        ` : '<div class="text-xs text-gray-500">Nenhum pacote offline exportado para este equipamento ainda. Use o botão acima para gerar o script .rsc + instruções (backup/restauração e aplicação manual).</div>'}
                    </section>

                    <section id="det-history" class="mk-card p-4 space-y-2">
                        <h5 class="text-sm font-bold text-white flex items-center gap-2"><i class="fa-solid fa-clock-rotate-left text-purple-500"></i> Histórico Recente do Equipamento</h5>
                        <div class="max-h-52 overflow-y-auto pr-1">${logsHtml}</div>
                    </section>

                    <div class="flex flex-wrap justify-end gap-2 pt-1">
                        <button onclick="appUI.runHardwareDiagnostic(${eq.id})" class="bg-emerald-600/20 hover:bg-emerald-600/40 text-emerald-300 px-3 py-2 rounded-lg text-xs font-semibold border border-emerald-500/40 cursor-pointer">
                            <i class="fa-solid fa-plug-circle-check mr-1"></i> Testar Hardware Real
                        </button>
                        <button onclick="appUI.launchWinbox(${eq.id}, true)" class="bg-indigo-600/20 hover:bg-indigo-600/40 text-indigo-300 px-3 py-2 rounded-lg text-xs font-semibold border border-indigo-500/40 cursor-pointer">
                            <i class="fa-solid fa-ethernet mr-1"></i> MAC-WinBox (${esc(eq.mac)})
                        </button>
                        <button onclick="appUI.closeDetailsModal(); appUI.openModalForEdit(${eq.id})" class="bg-blue-600/20 hover:bg-blue-600/40 text-blue-300 px-3 py-2 rounded-lg text-xs font-semibold border border-blue-500/40 cursor-pointer">
                            <i class="fa-solid fa-pen-to-square mr-1"></i> Editar Cadastro
                        </button>
                    </div>
                </div>
            </div>
        `;

        document.getElementById('details-modal').classList.remove('hidden');
        const scrollEl = document.getElementById('details-scroll');
        if (scrollEl) scrollEl.scrollTop = 0;
    }

    closeDetailsModal() {
        document.getElementById('details-modal').classList.add('hidden');
    }

    // =========================================================================
    // SEÇÃO 5 (inicio.md) & ARQUITETURA DOS 3 CENÁRIOS DE OPERAÇÃO NA RB
    // (1: RB Zerada p/ Implantar | 2: Troca/Reconfig Completa | 3: Apenas Específica/Incremental)
    // =========================================================================

    initiateProvisioningFlow(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;

        this.pendingProvisionEquipmentId = eq.id;

        if (eq.isNew) {
            document.getElementById('new-rb-popup-alias').innerText = `${eq.companyAlias} (${eq.companyName})`;
            document.getElementById('new-rb-access-ip').value = eq.ip || '0.0.0.0';
            document.getElementById('new-rb-current-pass').value = eq.password || '';
            document.getElementById('new-rb-bridge-ip').value = eq.bridgeLanIp || '192.168.1.1/24';
            document.getElementById('new-rb-vlan20-ip').value = eq.vlan20ClienteIp || '172.16.0.1/22';
            const scenSelect = document.getElementById('new-rb-operation-scenario');
            if (scenSelect) {
                scenSelect.value = 'CASE_1_FRESH_DEPLOY';
                this.onOperationScenarioChanged('new');
            }
            document.getElementById('new-rb-modal').classList.remove('hidden');
        } else {
            document.getElementById('prod-risk-rb-alias').innerText = `${eq.companyAlias} — ${eq.companyName} (${eq.ip} | MAC: ${eq.mac})`;
            document.getElementById('prod-rb-bridge-ip').value = eq.bridgeLanIp || '192.168.1.1/24';
            document.getElementById('prod-rb-vlan20-ip').value = eq.vlan20ClienteIp || '172.16.0.1/22';

            const scenSelect = document.getElementById('prod-rb-operation-scenario');
            if (scenSelect) {
                scenSelect.value = 'CASE_3_INCREMENTAL_ONLY';
                this.onOperationScenarioChanged('prod');
            }

            const checkbox = document.getElementById('prod-risk-checkbox');
            if (checkbox) checkbox.checked = false;

            document.getElementById('prod-risk-modal').classList.remove('hidden');
        }
    }

    /**
     * Ajusta a interface conforme o cenário: Incremental (Cenário 3) => atualização rápida em 1 clique, sem checkbox de risco;
     * Reconfiguração Completa (Cenários 1 e 2) => exige confirmação explícita de risco.
     */
    onOperationScenarioChanged(modalPrefix = 'new') {
        const selectEl = document.getElementById(`${modalPrefix}-rb-operation-scenario`);
        const selectivePanel = document.getElementById(`${modalPrefix}-rb-selective-panel`);
        if (!selectEl || !selectivePanel) return;

        const scenario = selectEl.value;
        const isIncremental = scenario === 'CASE_3_INCREMENTAL_ONLY';

        if (isIncremental) {
            selectivePanel.classList.remove('hidden');
            this.loadDeltaPreviewForModal(modalPrefix);
        } else {
            selectivePanel.classList.add('hidden');
        }

        if (modalPrefix === 'prod') {
            const fullIps = document.getElementById('prod-rb-full-ips-box');
            const riskBox = document.getElementById('prod-full-reconfig-risk-box');
            const safeNotice = document.getElementById('prod-incremental-safe-notice');
            const btn = document.getElementById('prod-risk-confirm-btn');
            const checkbox = document.getElementById('prod-risk-checkbox');

            if (fullIps) fullIps.classList.toggle('hidden', isIncremental);
            if (riskBox) riskBox.classList.toggle('hidden', isIncremental);
            if (safeNotice) safeNotice.classList.toggle('hidden', !isIncremental);
            if (checkbox) checkbox.checked = false;

            if (btn) {
                if (isIncremental) {
                    btn.disabled = false;
                    btn.className = 'px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white font-bold rounded-lg text-sm transition shadow-lg cursor-pointer flex items-center gap-2';
                    btn.innerHTML = '<i class="fa-solid fa-bolt"></i> <span>Aplicar Apenas Itens Selecionados na RB</span>';
                } else {
                    btn.disabled = true;
                    btn.className = 'px-5 py-2.5 bg-gray-700 text-gray-500 font-bold rounded-lg text-sm transition cursor-not-allowed flex items-center gap-2';
                    btn.innerHTML = '<i class="fa-solid fa-bolt"></i> <span>Reconfigurar RB Completa (8 Etapas)</span>';
                }
            }
        }
    }

    /**
     * Faz POST JSON resiliente: se o servidor Node antigo ainda estiver rodando e devolver texto/HTML 404,
     * retorna um erro amigável orientando a reiniciar `node server.js` em vez de "Unexpected non-whitespace character".
     */
    async _postJsonSafe(url, payload) {
        const res = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const text = await res.text();
        try {
            return JSON.parse(text);
        } catch (_) {
            throw new Error(`O servidor local respondeu algo inesperado em ${url} (HTTP ${res.status}). Reinicie o servidor (feche e rode "node server.js" novamente) para carregar a v5.1.0.`);
        }
    }

    async loadDeltaPreviewForModal(modalPrefix = 'new') {
        const eq = this.db.getEquipmentById(this.pendingProvisionEquipmentId);
        if (!eq) return;
        const listContainer = document.getElementById(`${modalPrefix}-rb-delta-list`);
        if (!listContainer) return;

        listContainer.innerHTML = `<div class="text-xs text-cyan-300 py-2"><i class="fa-solid fa-spinner fa-spin mr-1.5"></i> Lendo estado atual da RB física para identificar o que é novo ou alterado...</div>`;

        const accessIp = modalPrefix === 'new'
            ? (document.getElementById('new-rb-access-ip')?.value.trim() || eq.ip)
            : eq.ip;
        const currentPass = modalPrefix === 'new'
            ? (document.getElementById('new-rb-current-pass')?.value || eq.password || '')
            : (eq.password || '');

        try {
            const data = await this._postJsonSafe('/api/routeros/provision-stage', {
                subAction: 'DELTA_PREVIEW',
                ip: accessIp,
                mac: eq.mac || '',
                port: Number(eq.apiPort) || 8728,
                username: eq.username || 'admin',
                password: currentPass,
                equipment: eq,
                allRoutines: this.db.getAutomationRoutines()
            });

            if (!data.ok) throw new Error(data.error || 'Falha ao comparar com a RB.');

            this._deltaState = this._deltaState || {};
            this._deltaState[modalPrefix] = {
                items: Array.isArray(data.deltaItems) ? data.deltaItems : [],
                liveReachable: Boolean(data.liveReachable),
                showUnchanged: false
            };
            this.renderDeltaList(modalPrefix);
        } catch (err) {
            listContainer.innerHTML = `<div class="text-xs text-red-400 py-2">Não foi possível comparar com a RB: ${err.message}</div>`;
        }
    }

    toggleShowUnchangedDeltaItems(modalPrefix = 'prod') {
        if (!this._deltaState || !this._deltaState[modalPrefix]) return;
        this._deltaState[modalPrefix].showUnchanged = !this._deltaState[modalPrefix].showUnchanged;
        const btn = document.getElementById(`${modalPrefix}-toggle-unchanged-btn`);
        if (btn) {
            btn.innerText = this._deltaState[modalPrefix].showUnchanged
                ? 'Ocultar itens que já existem na RB'
                : 'Mostrar itens que já existem na RB';
        }
        this.renderDeltaList(modalPrefix);
    }

    renderDeltaList(modalPrefix = 'new') {
        const listContainer = document.getElementById(`${modalPrefix}-rb-delta-list`);
        const state = this._deltaState && this._deltaState[modalPrefix];
        if (!listContainer || !state) return;

        const all = state.items;
        const changed = all.filter(i => i.isNewOrModified);
        const visible = state.showUnchanged ? all : changed;

        let header = '';
        if (!state.liveReachable) {
            header = `<div class="text-[11px] text-amber-300 bg-amber-950/40 border border-amber-500/30 rounded-lg p-2 mb-1.5">A RB não respondeu agora; todos os itens do cadastro estão marcados como pendentes. Verifique IP/senha e clique em "Comparar com a RB Agora".</div>`;
        }

        if (all.length === 0) {
            listContainer.innerHTML = `<div class="text-xs text-gray-400 py-2">Nenhum item cadastrado neste equipamento.</div>`;
            return;
        }

        if (visible.length === 0) {
            listContainer.innerHTML = header + `<div class="text-xs text-emerald-300 py-3 flex items-center gap-2"><i class="fa-solid fa-circle-check"></i> RB 100% em conformidade com o cadastro. Nada novo para aplicar (${all.length} item(ns) já existem).</div>`;
            return;
        }

        listContainer.innerHTML = header + visible.map(item => {
            const badgeClass = item.isNewOrModified
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
            return `
                <label class="flex items-start gap-2.5 p-2 rounded-lg bg-gray-900/90 border ${item.isNewOrModified ? 'border-amber-500/40' : 'border-gray-800'} hover:border-cyan-500/40 cursor-pointer text-xs">
                    <input type="checkbox" value="${item.id}" ${item.isNewOrModified ? 'checked' : ''} class="${modalPrefix}-delta-item-cb mt-0.5 rounded bg-gray-950 border-gray-700 text-cyan-500">
                    <div class="flex-1 min-w-0">
                        <div class="flex flex-wrap justify-between items-center gap-1">
                            <span class="font-bold text-cyan-300 text-[10px] uppercase">${item.categoryLabel}</span>
                            <span class="px-1.5 rounded text-[10px] font-bold border ${badgeClass}">${item.statusReason}</span>
                        </div>
                        <div class="text-gray-200 font-mono text-[11px] truncate" title="${item.title}">${item.title}</div>
                    </div>
                </label>
            `;
        }).join('');

        const badge = document.getElementById(`${modalPrefix}-rb-delta-summary-badge`);
        if (badge) {
            badge.innerHTML = `<i class="fa-solid fa-code-compare"></i> ${changed.length} item(ns) novo(s)/alterado(s) de ${all.length} no cadastro:`;
        }
    }

    toggleAllDeltaCheckboxes(modalPrefix = 'new', checkedState = true) {
        document.querySelectorAll(`.${modalPrefix}-delta-item-cb`).forEach(cb => {
            cb.checked = Boolean(checkedState);
        });
    }

    toggleProdRiskButton(checkboxEl) {
        const btn = document.getElementById('prod-risk-confirm-btn');
        if (checkboxEl.checked) {
            btn.disabled = false;
            btn.className = 'px-5 py-2.5 bg-red-600 hover:bg-red-500 text-white font-bold rounded-lg text-sm transition shadow-lg shadow-red-600/30 cursor-pointer flex items-center gap-2';
        } else {
            btn.disabled = true;
            btn.className = 'px-5 py-2.5 bg-gray-700 text-gray-500 font-bold rounded-lg text-sm transition cursor-not-allowed flex items-center gap-2';
        }
    }

    closeNewRbModal() {
        document.getElementById('new-rb-modal').classList.add('hidden');
    }

    closeProdRiskModal() {
        document.getElementById('prod-risk-modal').classList.add('hidden');
    }

    async confirmNewRbProvisioning(event) {
        event.preventDefault();
        const eq = this.db.getEquipmentById(this.pendingProvisionEquipmentId);
        if (!eq) return;

        const accessIp = document.getElementById('new-rb-access-ip').value.trim() || '0.0.0.0';
        const currentPassword = document.getElementById('new-rb-current-pass').value;
        const bridgeLanIp = document.getElementById('new-rb-bridge-ip').value.trim() || '192.168.1.1/24';
        const vlan20ClienteIp = document.getElementById('new-rb-vlan20-ip').value.trim() || '172.16.0.1/22';
        const scenario = document.getElementById('new-rb-operation-scenario')?.value || 'CASE_1_FRESH_DEPLOY';

        if (scenario === 'CASE_3_INCREMENTAL_ONLY') {
            const selectedItemIds = Array.from(document.querySelectorAll('.new-delta-item-cb:checked')).map(cb => cb.value);
            if (selectedItemIds.length === 0) {
                this.showToast('Selecione pelo menos uma configuração específica para aplicar na RB.', 'warning');
                return;
            }
            this.closeNewRbModal();
            await this.runSelectiveProvisioningModal(eq, {
                accessIp,
                currentPassword,
                selectedItemIds
            });
            return;
        }

        this.closeNewRbModal();
        await this.runStepByStepProvisioningModal(eq, {
            accessIp,
            currentPassword,
            bridgeLanIp,
            vlan20ClienteIp,
            resetMode: 'LIVE_SAFE',
            operationScenario: scenario
        });
    }

    async confirmProdRbProvisioning() {
        const eq = this.db.getEquipmentById(this.pendingProvisionEquipmentId);
        if (!eq) return;

        const scenario = document.getElementById('prod-rb-operation-scenario')?.value || 'CASE_3_INCREMENTAL_ONLY';

        // Reconfiguração completa (Cenários 1/2) exige confirmação explícita; atualização incremental (Cenário 3) não.
        if (scenario !== 'CASE_3_INCREMENTAL_ONLY') {
            const checkbox = document.getElementById('prod-risk-checkbox');
            if (!checkbox || !checkbox.checked) {
                this.showToast('Marque a confirmação de risco para reconfigurar a RB completa.', 'warning');
                return;
            }
        }

        const bridgeLanIp = document.getElementById('prod-rb-bridge-ip').value.trim() || eq.bridgeLanIp || '192.168.1.1/24';
        const vlan20ClienteIp = document.getElementById('prod-rb-vlan20-ip').value.trim() || eq.vlan20ClienteIp || '172.16.0.1/22';

        if (scenario === 'CASE_3_INCREMENTAL_ONLY') {
            const selectedItemIds = Array.from(document.querySelectorAll('.prod-delta-item-cb:checked')).map(cb => cb.value);
            if (selectedItemIds.length === 0) {
                this.showToast('Selecione pelo menos uma configuração específica/nova na lista para executar na RB.', 'warning');
                return;
            }
            this.closeProdRiskModal();
            await this.runSelectiveProvisioningModal(eq, {
                accessIp: eq.ip,
                currentPassword: eq.password,
                selectedItemIds
            });
            return;
        }

        this.closeProdRiskModal();
        await this.runStepByStepProvisioningModal(eq, {
            accessIp: eq.ip,
            currentPassword: eq.password,
            bridgeLanIp,
            vlan20ClienteIp,
            resetMode: 'LIVE_SAFE',
            operationScenario: scenario
        });
    }

    async runSelectiveProvisioningModal(equipment, connectionParams) {
        const modal = document.getElementById('automation-modal');
        const terminal = document.getElementById('automation-terminal');
        const statusText = document.getElementById('automation-status');
        const closeBtn = document.getElementById('close-auto-btn');
        const credBanner = document.getElementById('automation-cred-banner');
        const progressFill = document.getElementById('automation-progress-fill');

        modal.classList.remove('hidden');
        terminal.innerHTML = '';
        credBanner.classList.add('hidden');
        progressFill.style.width = '15%';

        statusText.innerHTML = '<i class="fa-solid fa-spinner fa-spin mr-1.5"></i> Conectando na RB em Produção para Aplicação Seletiva / Incremental...';
        statusText.className = 'text-xs text-cyan-400 font-semibold';
        closeBtn.disabled = true;
        closeBtn.className = 'px-4 py-2 bg-gray-700 text-gray-500 rounded-lg text-sm transition cursor-not-allowed';

        const appendLine = (html, cls = 'text-gray-300') => {
            const div = document.createElement('div');
            div.className = cls;
            div.innerHTML = html;
            terminal.appendChild(div);
            terminal.scrollTop = terminal.scrollHeight;
        };

        appendLine(`[CENÁRIO 3 — APLICAÇÃO ESPECÍFICA / INCREMENTAL] RB Alvo: <strong>${equipment.companyAlias}</strong> (${connectionParams.accessIp}:8728) | MAC: ${equipment.mac}`, 'text-cyan-400 font-bold');
        appendLine(`Modo seguro ativo: Nenhuma senha será alterada e as configurações já existentes na RB serão preservadas.`, 'text-gray-400');

        try {
            await this.conn.executeSelectiveProvisioning(equipment, connectionParams, (event) => {
                if (event.phase === 'SELECTIVE_START') {
                    progressFill.style.width = '45%';
                    if (event.deviceInfo) {
                        appendLine(`✔ Hardware Autenticado: <strong>${event.deviceInfo.boardName}</strong> | RouterOS <strong>${event.deviceInfo.version}</strong> | Identity: <strong>${event.deviceInfo.identity}</strong>`, 'text-emerald-400 font-bold');
                    }
                    appendLine(event.message, 'text-amber-300 font-semibold mt-1');
                } else if (event.phase === 'SELECTIVE_DONE') {
                    progressFill.style.width = '100%';
                    (event.executionLogs || []).forEach(line => {
                        appendLine(`  ✔ ${line}`, 'text-emerald-300 font-bold bg-emerald-950/30 px-2 py-1 rounded border border-emerald-500/30 my-1');
                    });
                }
            });

            progressFill.style.width = '100%';
            statusText.innerHTML = '<i class="fa-solid fa-circle-check mr-1.5"></i> Configuração Específica / Incremental Aplicada e Garantida na RB Física!';
            statusText.className = 'text-xs text-emerald-400 font-bold';
            this.showToast(`Alterações específicas aplicadas na RB ${equipment.companyAlias}!`);
        } catch (err) {
            appendLine(`\n✖ [ERRO REAL DA RB]: ${err.message}`, 'text-red-400 font-bold bg-red-950/50 p-2.5 rounded border border-red-500/40 mt-2');
            statusText.innerHTML = `<i class="fa-solid fa-circle-xmark mr-1.5"></i> Operação interrompida: ${err.message}`;
            statusText.className = 'text-xs text-red-400 font-bold';
        } finally {
            closeBtn.disabled = false;
            closeBtn.className = 'px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-sm transition cursor-pointer font-medium';
            this.renderInventoryTable();
            this.updateDashboardStats();
            this.updateDatabasePanel();
        }
    }

    async runStepByStepProvisioningModal(equipment, connectionParams) {
        const modal = document.getElementById('automation-modal');
        const terminal = document.getElementById('automation-terminal');
        const statusText = document.getElementById('automation-status');
        const closeBtn = document.getElementById('close-auto-btn');
        const resumeValidateBtn = document.getElementById('resume-validate-auto-btn');
        const retryCurrentBtn = document.getElementById('retry-current-auto-btn');
        const credBanner = document.getElementById('automation-cred-banner');
        const progressFill = document.getElementById('automation-progress-fill');

        this.pausedStageContext = null;
        this.pausedStageDecisionResolver = null;

        modal.classList.remove('hidden');
        terminal.innerHTML = '';
        credBanner.classList.add('hidden');
        if (resumeValidateBtn) resumeValidateBtn.classList.add('hidden');
        if (retryCurrentBtn) retryCurrentBtn.classList.add('hidden');
        progressFill.style.width = '5%';

        statusText.innerHTML = '<i class="fa-solid fa-spinner fa-spin mr-1.5"></i> Autenticando na RB física via API Binária (8728)...';
        statusText.className = 'text-xs text-amber-400 font-semibold';
        closeBtn.disabled = true;
        closeBtn.className = 'px-4 py-2 bg-gray-700 text-gray-500 rounded-lg text-sm transition cursor-not-allowed';

        const appendLine = (html, cls = 'text-gray-300') => {
            const div = document.createElement('div');
            div.className = cls;
            div.innerHTML = html;
            terminal.appendChild(div);
            terminal.scrollTop = terminal.scrollHeight;
        };

        appendLine(`[CONECTANDO] RB Alvo: <strong>${equipment.companyAlias}</strong> (${connectionParams.accessIp}:8728) | MAC: ${equipment.mac}`, 'text-blue-400 font-semibold');

        // Callback invocado pelo ConnectionEngine caso uma etapa falhe após as 3 tentativas automáticas
        connectionParams.onStagePausedForDecision = (pauseCtx) => {
            return new Promise((resolve) => {
                this.pausedStageContext = pauseCtx;
                this.pausedStageDecisionResolver = resolve;

                appendLine(`\n⚠ [PAUSA DE SEGURANÇA NA ETAPA ${pauseCtx.stage.stepNumber}/8]: Após 3 tentativas automáticas, a sessão reportou: "${pauseCtx.lastError}".`, 'text-amber-300 font-bold bg-amber-950/60 p-2.5 rounded border border-amber-500/50 mt-2');
                appendLine(`  ↳ Clique em <strong>"Validar Etapa na RB e Prosseguir"</strong> para verificar se a Etapa ${pauseCtx.stage.stepNumber} já foi aplicada na RB e continuar para a próxima etapa, ou <strong>"Tentar Etapa Novamente"</strong>.`, 'text-cyan-300 text-xs');

                statusText.innerHTML = `<i class="fa-solid fa-circle-pause mr-1.5"></i> Aguardando confirmação na Etapa ${pauseCtx.stage.stepNumber}: Clique em "Validar Etapa na RB e Prosseguir"`;
                statusText.className = 'text-xs text-amber-300 font-bold';

                if (resumeValidateBtn) resumeValidateBtn.classList.remove('hidden');
                if (retryCurrentBtn) retryCurrentBtn.classList.remove('hidden');
                closeBtn.disabled = false;
                closeBtn.className = 'px-4 py-2 bg-gray-700 hover:bg-gray-600 text-gray-200 rounded-lg text-sm transition cursor-pointer';
            });
        };

        try {
            await this.conn.executeProvisioningByStages(equipment, connectionParams, (event) => {
                if (event.phase === 'PRE_CREDENTIALS_SAVED') {
                    const c = event.credRecord;
                    if (event.deviceInfo) {
                        appendLine(`✔ Hardware Autenticado: <strong>${event.deviceInfo.boardName}</strong> | RouterOS <strong>${event.deviceInfo.version}</strong> | Identity Atual: <strong>${event.deviceInfo.identity}</strong>`, 'text-emerald-400 font-bold');
                    }
                    credBanner.classList.remove('hidden');
                    credBanner.innerHTML = `
                        <div class="font-bold text-amber-300 mb-1"><i class="fa-solid fa-key mr-1"></i> SENHAS GERADAS E SALVAS NO BANCO/TXT (ANTES DA APLICAÇÃO NA RB):</div>
                        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-xs">
                            <div class="bg-black/40 p-2 rounded border border-amber-500/30">Usuário <strong>admin</strong>: <span class="text-emerald-400 font-bold select-all">${c.adminPassword}</span></div>
                            <div class="bg-black/40 p-2 rounded border border-amber-500/30">Usuário <strong>Lansoft</strong>: <span class="text-emerald-400 font-bold select-all">${c.lansoftPassword}</span></div>
                        </div>
                    `;
                    appendLine(event.message, 'text-amber-300 font-bold bg-amber-950/40 p-1.5 rounded border border-amber-500/30 my-1');
                } else if (event.phase === 'STAGE_START') {
                    if (resumeValidateBtn) resumeValidateBtn.classList.add('hidden');
                    if (retryCurrentBtn) retryCurrentBtn.classList.add('hidden');
                    const pct = Math.round(((event.stageIndex + 0.5) / event.totalStages) * 100);
                    progressFill.style.width = `${pct}%`;
                    statusText.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1.5"></i> Aplicando na RB Física: ${event.stage.title}...`;
                    statusText.className = 'text-xs text-amber-400 font-semibold';
                    appendLine(`\n▶ [${event.stage.code}] ${event.stage.title}`, 'text-cyan-400 font-bold mt-2');
                    event.stage.commands.forEach(cmd => {
                        if (!cmd.startsWith('#')) {
                            appendLine(`  <span class="text-gray-500">[admin@${equipment.companyAlias}] &gt;</span> ${cmd}`, 'text-green-400');
                        }
                    });
                } else if (event.phase === 'STAGE_RETRY') {
                    statusText.innerHTML = `<i class="fa-solid fa-rotate fa-spin mr-1.5"></i> Reconectando à RB — Tentativa automática ${event.attempt}/${event.maxAttempts} na Etapa ${event.stage.stepNumber}...`;
                    appendLine(`  ⟳ [TENTATIVA AUTOMÁTICA ${event.attempt}/${event.maxAttempts}] Reconectando na RB após convergência de porta/bridge (${event.lastError})...`, 'text-amber-300 font-semibold');
                } else if (event.phase === 'STAGE_DONE') {
                    const pct = Math.round(((event.stageIndex + 1) / event.totalStages) * 100);
                    progressFill.style.width = `${pct}%`;
                    appendLine(`  ✔ ${event.hardwareMessage}`, 'text-emerald-300 font-bold bg-emerald-950/30 px-2 py-1 rounded border border-emerald-500/30');
                }
            });

            progressFill.style.width = '100%';
            statusText.innerHTML = '<i class="fa-solid fa-circle-check mr-1.5"></i> Provisionamento de 8 Etapas Aplicado e Confirmado na RB Física!';
            statusText.className = 'text-xs text-emerald-400 font-bold';
            this.showToast(`RB ${equipment.companyAlias} configurada com sucesso!`);
        } catch (err) {
            appendLine(`\n✖ [ERRO REAL DA RB]: ${err.message}`, 'text-red-400 font-bold bg-red-950/50 p-2.5 rounded border border-red-500/40 mt-2');
            statusText.innerHTML = `<i class="fa-solid fa-circle-xmark mr-1.5"></i> Operação interrompida: ${err.message}`;
            statusText.className = 'text-xs text-red-400 font-bold';
        } finally {
            if (resumeValidateBtn) resumeValidateBtn.classList.add('hidden');
            if (retryCurrentBtn) retryCurrentBtn.classList.add('hidden');
            closeBtn.disabled = false;
            closeBtn.className = 'px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-sm transition cursor-pointer font-medium';
            this.renderInventoryTable();
            this.updateDashboardStats();
            this.updateDatabasePanel();
        }
    }

    /**
     * Botão "Validar Etapa na RB e Prosseguir":
     * Conecta na RB real, verifica se a etapa onde ocorreu a perda momentânea de conexão já foi concluída;
     * - Se já estiver concluída na RB, avança imediatamente para a próxima etapa!
     * - Se estiver parcial/incompleta na RB, reexecuta a etapa idempotentemente para completá-la e prossegue!
     */
    async validateAndContinuePausedStage() {
        if (!this.pausedStageContext || !this.pausedStageDecisionResolver) return;
        const ctx = this.pausedStageContext;
        const terminal = document.getElementById('automation-terminal');
        const statusText = document.getElementById('automation-status');
        const resumeValidateBtn = document.getElementById('resume-validate-auto-btn');
        const retryCurrentBtn = document.getElementById('retry-current-auto-btn');

        const appendLine = (html, cls = 'text-gray-300') => {
            const div = document.createElement('div');
            div.className = cls;
            div.innerHTML = html;
            terminal.appendChild(div);
            terminal.scrollTop = terminal.scrollHeight;
        };

        if (resumeValidateBtn) resumeValidateBtn.classList.add('hidden');
        if (retryCurrentBtn) retryCurrentBtn.classList.add('hidden');
        statusText.innerHTML = `<i class="fa-solid fa-spinner fa-spin mr-1.5"></i> Validando estado real da Etapa ${ctx.stage.stepNumber} diretamente na RB...`;

        try {
            const verifyData = await this._postJsonSafe('/api/routeros/provision-stage', {
                subAction: 'VERIFY_STAGE',
                ip: ctx.accessIp,
                mac: ctx.mac,
                port: 8728,
                username: ctx.workingEquipment.username || 'admin',
                password: ctx.activeRbPassword,
                fallbackPasswords: ctx.fallbackPasswords,
                stepNumber: ctx.stage.stepNumber,
                equipment: ctx.workingEquipment
            });

            if (verifyData.ok && verifyData.verified) {
                appendLine(`  ✔ [VALIDAÇÃO NA RB CONFIRMADA]: ${verifyData.details} Prosseguindo para a Etapa ${ctx.stage.stepNumber + 1}...`, 'text-emerald-300 font-bold bg-emerald-950/40 p-2 rounded border border-emerald-500/40 my-1');
                const resolver = this.pausedStageDecisionResolver;
                this.pausedStageContext = null;
                this.pausedStageDecisionResolver = null;
                resolver({
                    action: 'PROCEED_VERIFIED',
                    verifiedMessage: verifyData.details
                });
            } else {
                appendLine(`  ⟳ [VALIDAÇÃO NA RB]: ${verifyData.details || 'Etapa parcial na RB. Completando comandos restantes da etapa e prosseguindo...'}`, 'text-cyan-300 font-semibold my-1');
                const resolver = this.pausedStageDecisionResolver;
                this.pausedStageContext = null;
                this.pausedStageDecisionResolver = null;
                resolver({
                    action: 'RETRY_STAGE'
                });
            }
        } catch (err) {
            appendLine(`  ⚠ Não foi possível validar ainda (${err.message}). Tentando reexecutar a etapa...`, 'text-amber-300');
            const resolver = this.pausedStageDecisionResolver;
            this.pausedStageContext = null;
            this.pausedStageDecisionResolver = null;
            resolver({
                action: 'RETRY_STAGE'
            });
        }
    }

    retryPausedStage() {
        if (!this.pausedStageDecisionResolver) return;
        const resumeValidateBtn = document.getElementById('resume-validate-auto-btn');
        const retryCurrentBtn = document.getElementById('retry-current-auto-btn');
        if (resumeValidateBtn) resumeValidateBtn.classList.add('hidden');
        if (retryCurrentBtn) retryCurrentBtn.classList.add('hidden');

        const resolver = this.pausedStageDecisionResolver;
        this.pausedStageContext = null;
        this.pausedStageDecisionResolver = null;
        resolver({ action: 'RETRY_STAGE' });
    }

    closeAutomationModal() {
        if (this.pausedStageDecisionResolver) {
            const resolver = this.pausedStageDecisionResolver;
            this.pausedStageContext = null;
            this.pausedStageDecisionResolver = null;
            resolver({ action: 'ABORT' });
        }
        document.getElementById('automation-modal').classList.add('hidden');
    }

    // =========================================================================
    // SEÇÃO 3 (inicio.md): CONEXÃO DIRETA & CONSOLE INTERATIVO (100% REAL)
    // =========================================================================

    async openDirectConsoleModal(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;

        this.activeConsoleEquipmentId = eq.id;
        const modal = document.getElementById('direct-console-modal');
        const output = document.getElementById('direct-console-output');
        const scriptArea = document.getElementById('direct-console-rsc');
        const headerTitle = document.getElementById('direct-console-title');

        modal.classList.remove('hidden');
        headerTitle.innerHTML = `<i class="fa-solid fa-terminal text-purple-400 mr-2"></i> Console Direto RouterOS API — ${eq.companyAlias} (${eq.ip})`;

        const plan = window.RouterOSGenerator.generateProvisioningPlan(eq, {}, {
            allRoutines: this.db.getAutomationRoutines()
        });
        scriptArea.value = plan.fullScript;

        output.innerHTML = `<div class="text-amber-300"><i class="fa-solid fa-spinner fa-spin mr-1"></i> Conectando à RB física ${eq.ip}:${eq.apiPort || 8728}...</div>`;

        try {
            const session = await this.conn.connectDirect(eq);
            this.activeConsoleIdentity = session.deviceInfo?.identity || eq.companyAlias;
            output.innerHTML = [
                `<div class="text-emerald-400 font-bold">[CONECTADO À RB FÍSICA VIA ${session.transportMode}]</div>`,
                `<div class="text-gray-300">Modelo: <strong>${session.deviceInfo?.boardName}</strong> | RouterOS: <strong>${session.deviceInfo?.version}</strong> | Identity: <strong>${this.activeConsoleIdentity}</strong></div>`,
                `<div class="text-gray-400 border-b border-gray-800 pb-2 mb-2">IP: <span class="text-blue-400">${eq.ip}</span> | MAC: ${eq.mac}</div>`
            ].join('\n');

            await this.sendConsoleCommand('/system resource print');
        } catch (err) {
            output.innerHTML = `<div class="text-red-400 font-bold bg-red-950/40 p-3 rounded border border-red-500/40">[ERRO DE CONEXÃO COM A RB ${eq.ip}]: ${err.message}</div>`;
        }
    }

    async sendConsoleCommand(customCmd = null) {
        const eq = this.db.getEquipmentById(this.activeConsoleEquipmentId);
        if (!eq) return;

        const input = document.getElementById('direct-console-input');
        const output = document.getElementById('direct-console-output');
        const cmd = customCmd !== null ? customCmd : input.value.trim();
        if (!cmd) return;

        if (customCmd === null) input.value = '';

        const promptDiv = document.createElement('div');
        promptDiv.className = 'text-cyan-300 mt-2';
        promptDiv.innerText = `[${eq.username || 'admin'}@${this.activeConsoleIdentity}] > ${cmd}`;
        output.appendChild(promptDiv);

        try {
            const responseText = await this.conn.executeInteractiveCommand(eq, cmd);
            const respDiv = document.createElement('pre');
            respDiv.className = 'text-green-400 whitespace-pre-wrap font-mono text-xs mt-0.5';
            respDiv.innerText = responseText;
            output.appendChild(respDiv);
        } catch (err) {
            const errDiv = document.createElement('div');
            errDiv.className = 'text-red-400 font-mono text-xs mt-0.5';
            errDiv.innerText = `[ERRO ROUTEROS]: ${err.message}`;
            output.appendChild(errDiv);
        }
        output.scrollTop = output.scrollHeight;
    }

    copyGeneratedScript() {
        const scriptArea = document.getElementById('direct-console-rsc');
        if (!scriptArea) return;
        navigator.clipboard.writeText(scriptArea.value);
        this.showToast('Script CLI RouterOS (.rsc) copiado para a área de transferência!');
    }

    downloadGeneratedScript() {
        const eq = this.db.getEquipmentById(this.activeConsoleEquipmentId);
        const scriptArea = document.getElementById('direct-console-rsc');
        if (!scriptArea) return;
        const blob = new Blob([scriptArea.value], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `provisionamento_${eq ? eq.companyAlias.toLowerCase() : 'rb'}.rsc`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        this.showToast('Arquivo .rsc exportado com sucesso!');
    }

    closeDirectConsoleModal() {
        document.getElementById('direct-console-modal').classList.add('hidden');
    }

    // =========================================================================
    // PROVISIONAMENTO OFFLINE: SCRIPT .RSC PARA /IMPORT + INSTRUÇÕES MANUAIS
    // =========================================================================

    _escapeHtml(value) {
        return String(value === undefined || value === null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    async openOfflineProvisioningModal(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;

        const vpnCheck = (eq.vpnConfig && typeof eq.vpnConfig === 'object') ? eq.vpnConfig : {};
        const vpnCheckEnabled = eq.vpnLansoft || vpnCheck.enabled;
        const vpnCheckType = String(vpnCheck.type || 'openvpn').toLowerCase() === 'wireguard' ? 'wireguard' : 'openvpn';
        if (vpnCheckEnabled && vpnCheckType === 'openvpn' && !vpnCheck.certificateFileName) {
            this.showToast('Anexe o arquivo de certificado OpenVPN no cadastro do equipamento antes de gerar o provisionamento offline.', 'error');
            return;
        }
        if (vpnCheckEnabled && vpnCheckType === 'wireguard' && (!vpnCheck.wgPrivateKey || !vpnCheck.wgPeerPublicKey || !vpnCheck.wgAddress)) {
            this.showToast('Complete os dados WireGuard (chave privada, IP da interface e chave pública do peer) antes de provisionar.', 'warning');
            return;
        }

        this.activeOfflineEquipmentId = eq.id;

        // Regra crítica: senhas geradas/registradas no cofre/TXT/Log ANTES da exportação do script.
        const canReuseOfflineCreds = Boolean(
            eq.offlineProvisioning &&
            eq.offlineProvisioning.adminPassword &&
            eq.offlineProvisioning.lansoftPassword &&
            eq.offlineProvisioning.companyAlias === eq.companyAlias
        );
        let offlineMeta = canReuseOfflineCreds ? { ...eq.offlineProvisioning } : null;
        let adminPass;
        let lansoftPass;

        if (offlineMeta) {
            adminPass = offlineMeta.adminPassword;
            lansoftPass = offlineMeta.lansoftPassword;
        } else {
            adminPass = this.db.generateStandardPassword(eq.companyAlias, 'Adm');
            lansoftPass = this.db.generateStandardPassword(eq.companyAlias, 'Ls');
            await this.db.registerGeneratedCredentialsBeforeApply(eq.id, eq.companyAlias, eq.ip, adminPass, lansoftPass);
            offlineMeta = {
                companyAlias: eq.companyAlias,
                adminPassword: adminPass,
                lansoftPassword: lansoftPass,
                generatedAt: new Date().toISOString()
            };
        }

        const workingEquipment = { ...eq, password: adminPass, lansoftPassword: lansoftPass };
        const plan = window.RouterOSGenerator.generateOfflineProvisioningPackage(
            workingEquipment,
            { adminPassword: adminPass, lansoftPassword: lansoftPass },
            { allRoutines: this.db.getAutomationRoutines() }
        );
        const pkg = plan.offline;
        this.activeOfflinePackage = pkg;

        let savedCopy = null;
        let saveWarning = '';
        try {
            const res = await this._postJsonSafe('/api/offline/export', {
                equipmentId: eq.id,
                alias: eq.companyAlias,
                scriptFileName: pkg.scriptFileName,
                rscContent: pkg.scriptContent,
                instructionsFileName: pkg.instructionsFileName,
                instructionsContent: pkg.instructionsContent
            });
            if (res && res.ok) {
                savedCopy = res;
            } else {
                saveWarning = (res && res.error) ? res.error : 'Não foi possível salvar cópia no servidor.';
            }
        } catch (err) {
            saveWarning = err.message;
        }

        const updatedMeta = {
            ...offlineMeta,
            scriptFileName: pkg.scriptFileName,
            instructionsFileName: pkg.instructionsFileName,
            exportedAt: new Date().toISOString(),
            savedRscPath: savedCopy ? savedCopy.savedRscPath : '',
            savedInstructionsPath: savedCopy ? savedCopy.savedInstructionsPath : ''
        };

        await this.db.saveEquipment({
            ...workingEquipment,
            offlineProvisioning: updatedMeta
        });

        await this.db.addStructuredLog({
            equipmentId: eq.id,
            equipmentAlias: eq.companyAlias,
            type: saveWarning ? 'WARNING' : 'SUCCESS',
            step: 'PROVISIONAMENTO_OFFLINE_EXPORTADO',
            message: `[OFFLINE] Script ${pkg.scriptFileName} e instruções ${pkg.instructionsFileName} gerados para ${eq.companyAlias} (${eq.ip}). Cópia em data/scripts: ${savedCopy ? savedCopy.savedRscPath : `não salva (${saveWarning})`}`
        });

        const esc = (v) => this._escapeHtml(v);
        const titleEl = document.getElementById('offline-modal-title');
        if (titleEl) {
            titleEl.innerHTML = `<i class="fa-solid fa-file-code text-sky-400 mr-2"></i> Provisionamento Offline — ${esc(eq.companyAlias)} <span class="text-gray-400 font-normal text-xs ml-1">(${esc(eq.companyName)})</span>`;
        }

        const summaryEl = document.getElementById('offline-eq-summary');
        if (summaryEl) {
            summaryEl.innerHTML = `
                <div class="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px]">
                    <div class="bg-gray-900/80 border border-gray-700 rounded-lg p-2.5">
                        <span class="text-gray-400 block">Identity / Alias</span>
                        <strong class="text-sky-300 font-mono">${esc(eq.companyAlias)}</strong>
                    </div>
                    <div class="bg-gray-900/80 border border-gray-700 rounded-lg p-2.5">
                        <span class="text-gray-400 block">IP Cadastrado / MAC</span>
                        <strong class="text-blue-300 font-mono">${esc(eq.ip)}</strong>
                        <span class="text-gray-500 font-mono block">${esc(eq.mac)}</span>
                    </div>
                    <div class="bg-gray-900/80 border border-gray-700 rounded-lg p-2.5">
                        <span class="text-gray-400 block">Arquivos Gerados</span>
                        <strong class="text-emerald-300 font-mono block truncate" title="${esc(pkg.scriptFileName)}">${esc(pkg.scriptFileName)}</strong>
                        <span class="text-gray-400 font-mono block truncate" title="${esc(pkg.instructionsFileName)}">${esc(pkg.instructionsFileName)}</span>
                    </div>
                </div>
            `;
        }

        const credEl = document.getElementById('offline-credentials-banner');
        if (credEl) {
            credEl.innerHTML = `
                <div class="font-bold text-amber-300 mb-1"><i class="fa-solid fa-key mr-1"></i> SENHAS REGISTRADAS NO COFRE/TXT ANTES DA EXPORTAÇÃO (SERÃO APLICADAS NA ETAPA 1):</div>
                <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-xs">
                    <div class="bg-black/40 p-2 rounded border border-amber-500/30">Usuário <strong>admin</strong>: <span class="text-emerald-400 font-bold select-all">${esc(adminPass)}</span></div>
                    <div class="bg-black/40 p-2 rounded border border-amber-500/30">Usuário <strong>Lansoft</strong>: <span class="text-emerald-400 font-bold select-all">${esc(lansoftPass)}</span></div>
                </div>
                <div class="text-[11px] text-gray-400 mt-1.5">
                    Reset obrigatório antes do /import: <code class="text-rose-300 select-all">${esc(pkg.resetCommand)}</code>
                </div>
            `;
        }

        const statusEl = document.getElementById('offline-saved-status');
        if (statusEl) {
            if (savedCopy) {
                statusEl.innerHTML = `<div class="bg-emerald-950/40 border border-emerald-500/40 text-emerald-200 rounded-lg px-3 py-2 text-[11px]">
                    <i class="fa-solid fa-circle-check mr-1"></i> Cópia física salva em <code class="text-white font-mono select-all">${esc(savedCopy.savedRscPath)}</code> e <code class="text-white font-mono select-all">${esc(savedCopy.savedInstructionsPath)}</code>
                </div>`;
            } else {
                statusEl.innerHTML = `<div class="bg-amber-950/40 border border-amber-500/50 text-amber-200 rounded-lg px-3 py-2 text-[11px]">
                    <i class="fa-solid fa-triangle-exclamation mr-1"></i> Cópia em <code>data/scripts/</code> não foi salva (${esc(saveWarning)}). Reinicie o servidor (<code>node server.js</code>) para carregar a rota /api/offline/export. Os downloads diretos no navegador continuam funcionando.
                </div>`;
            }
        }

        const certBanner = document.getElementById('offline-cert-banner');
        if (certBanner) {
            if (pkg.certificate) {
                certBanner.classList.remove('hidden');
                certBanner.innerHTML = `<div class="bg-amber-950/40 border border-amber-500/50 text-amber-100 rounded-lg px-3 py-2.5 text-[11px] flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <span><i class="fa-solid fa-certificate mr-1 text-amber-300"></i> Certificado OpenVPN anexado: <strong class="font-mono text-white">${esc(pkg.certificate.fileName)}</strong> — salvo em <code class="text-amber-200">${esc(pkg.certificate.relativePath)}</code>. Envie esse arquivo para <strong>Files</strong> da RB junto com o .rsc.</span>
                    <button onclick="appUI.downloadOfflineCertificate()" class="bg-amber-600 hover:bg-amber-500 text-white px-3 py-1.5 rounded-lg text-[11px] font-bold transition cursor-pointer shrink-0">
                        <i class="fa-solid fa-download mr-1"></i> Baixar Certificado
                    </button>
                </div>`;
            } else {
                certBanner.classList.add('hidden');
                certBanner.innerHTML = '';
            }
        }

        const instructionsEl = document.getElementById('offline-instructions-preview');
        if (instructionsEl) instructionsEl.textContent = pkg.instructionsContent;

        const rscEl = document.getElementById('offline-rsc-preview');
        if (rscEl) rscEl.value = pkg.scriptContent;

        document.getElementById('offline-provisioning-modal').classList.remove('hidden');
        this.renderInventoryTable();
        this.updateDashboardStats();
        this.updateDatabasePanel();
        this.showToast(`Pacote offline de ${eq.companyAlias} gerado: ${pkg.scriptFileName} + instruções.`);
    }

    closeOfflineProvisioningModal() {
        document.getElementById('offline-provisioning-modal').classList.add('hidden');
    }

    copyOfflineScript() {
        if (!this.activeOfflinePackage) return;
        navigator.clipboard.writeText(this.activeOfflinePackage.scriptContent);
        this.showToast('Script .RSC copiado para a área de transferência!');
    }

    copyOfflineInstructions() {
        if (!this.activeOfflinePackage) return;
        navigator.clipboard.writeText(this.activeOfflinePackage.instructionsContent);
        this.showToast('Instruções de execução manual copiadas!');
    }

    copyOfflineResetCommand() {
        if (!this.activeOfflinePackage) return;
        navigator.clipboard.writeText(this.activeOfflinePackage.resetCommand);
        this.showToast('Comando de reset copiado!');
    }

    _downloadTextFile(fileName, content, mimeType = 'text/plain;charset=utf-8') {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    }

    downloadOfflineScript() {
        if (!this.activeOfflinePackage) return;
        this._downloadTextFile(
            this.activeOfflinePackage.scriptFileName,
            this.activeOfflinePackage.scriptContent,
            'text/plain;charset=utf-8'
        );
        this.showToast(`Arquivo ${this.activeOfflinePackage.scriptFileName} exportado com sucesso!`);
    }

    downloadOfflineInstructions() {
        if (!this.activeOfflinePackage) return;
        this._downloadTextFile(
            this.activeOfflinePackage.instructionsFileName,
            this.activeOfflinePackage.instructionsContent,
            'text/markdown;charset=utf-8'
        );
        this.showToast(`Arquivo ${this.activeOfflinePackage.instructionsFileName} exportado com sucesso!`);
    }

    downloadOfflineBundle() {
        if (!this.activeOfflinePackage) return;
        this._downloadTextFile(
            this.activeOfflinePackage.scriptFileName,
            this.activeOfflinePackage.scriptContent,
            'text/plain;charset=utf-8'
        );
        this._downloadTextFile(
            this.activeOfflinePackage.instructionsFileName,
            this.activeOfflinePackage.instructionsContent,
            'text/markdown;charset=utf-8'
        );
        this.showToast('Download do script .RSC e das instruções iniciado!');
    }

    downloadOfflineCertificate() {
        const cert = this.activeOfflinePackage && this.activeOfflinePackage.certificate;
        if (!cert) return;
        const a = document.createElement('a');
        a.href = cert.downloadUrl;
        a.download = cert.fileName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        this.showToast(`Download do certificado ${cert.fileName} iniciado!`);
    }

    // =========================================================================
    // SEÇÃO 6 (inicio.md): FUNÇÃO DE AUDITORIA E LEITURA DA RB (100% REAL)
    // =========================================================================

    renderAuditSelector() {
        const select = document.getElementById('audit-rb-select');
        const reportContainer = document.getElementById('audit-report-container');
        if (!select) return;
        const equipments = this.db.getEquipments();

        if (equipments.length === 0) {
            select.innerHTML = '<option value="">Nenhum equipamento cadastrado</option>';
            if (reportContainer) {
                reportContainer.innerHTML = '<div class="text-gray-400 text-sm py-8 text-center">Cadastre um equipamento para realizar a auditoria em tempo real.</div>';
            }
            return;
        }

        select.innerHTML = equipments.map(eq =>
            `<option value="${eq.id}" ${Number(this.activeAuditEquipmentId) === Number(eq.id) ? 'selected' : ''}>${eq.companyAlias} — ${eq.companyName} (${eq.ip}) [${eq.isNew ? 'Nova' : 'Produção'}]</option>`
        ).join('');

        if (!this.activeAuditEquipmentId || !this.db.getEquipmentById(this.activeAuditEquipmentId)) {
            this.activeAuditEquipmentId = equipments[0].id;
        }
        this.runAuditOnSelected(this.activeAuditEquipmentId);
    }

    async openAuditModal(equipmentId) {
        this.activeAuditEquipmentId = equipmentId;
        this.switchTab('audit');
        await this.runAuditOnSelected(equipmentId);
    }

    async runAuditOnSelected(equipmentId = null) {
        const select = document.getElementById('audit-rb-select');
        const targetId = equipmentId || (select ? select.value : this.activeAuditEquipmentId);
        if (!targetId) return;
        this.activeAuditEquipmentId = Number(targetId);
        if (select) select.value = String(this.activeAuditEquipmentId);

        const reportContainer = document.getElementById('audit-report-container');
        if (!reportContainer) return;

        reportContainer.innerHTML = `
            <div class="bg-gray-900/60 rounded-xl border border-gray-700 p-8 text-center text-xs text-gray-300">
                <i class="fa-solid fa-spinner fa-spin text-2xl text-cyan-400 mb-2 block"></i>
                Conectando via API 8728 e extraindo configurações em tempo real da RB física...
            </div>
        `;

        try {
            const report = await this.audit.inspectAndCompare(this.activeAuditEquipmentId);

            const rowsHtml = report.fieldsComparison.map(f => {
                const badge = f.isMatch
                    ? `<span class="px-2 py-0.5 rounded-full text-[11px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 font-semibold"><i class="fa-solid fa-check mr-1"></i> Igual</span>`
                    : `<span class="px-2 py-0.5 rounded-full text-[11px] bg-red-500/20 text-red-300 border border-red-500/30 font-semibold"><i class="fa-solid fa-triangle-exclamation mr-1"></i> Divergente</span>`;
                const esc = (v) => this._escapeHtml(v);
                return `
                    <tr class="border-b border-gray-800 ${f.isMatch ? '' : 'bg-red-950/20'}">
                        <td class="p-3 font-medium text-white text-xs" data-label="Parâmetro / Camada RouterOS">${esc(f.label)}</td>
                        <td class="p-3 font-mono text-xs text-blue-300 break-words" data-label="Base Local (Esperado)">${esc(f.localValue)}</td>
                        <td class="p-3 font-mono text-xs break-words ${f.isMatch ? 'text-emerald-300' : 'text-amber-300 font-bold'}" data-label="RB Física (Lido via API 8728)">${esc(f.realValue)}</td>
                        <td class="p-3 text-center" data-label="Status">${badge}</td>
                    </tr>
                `;
            }).join('');

            const decisionHtml = report.hasDivergences ? `
                <div class="bg-amber-950/40 border border-amber-500/50 rounded-xl p-5 mt-5 space-y-4">
                    <div class="flex items-start gap-3">
                        <i class="fa-solid fa-triangle-exclamation text-amber-400 text-xl mt-0.5"></i>
                        <div>
                            <h4 class="text-sm font-bold text-amber-300 uppercase tracking-wide">
                                Divergências Detectadas (${report.divergences.length} campo(s) diferem entre o Cadastro Local e a RB Real)
                            </h4>
                            <p class="text-xs text-gray-300 mt-1">
                                Escolha uma das duas ações corretivas abaixo para sincronizar o ambiente:
                            </p>
                        </div>
                    </div>

                    <div class="bg-red-950/60 border border-red-500/50 p-3.5 rounded-lg text-xs text-red-200 flex items-center gap-3">
                        <i class="fa-solid fa-user-shield text-red-400 text-lg"></i>
                        <span>
                            <strong>AVISO CRÍTICO DE SEGURANÇA:</strong> Certifique-se de que o técnico está fisicamente no mesmo local da RB (conectado na porta local). Isso garante que, caso ocorra perda de rota WAN, o acesso local via MAC-Winbox/Ethernet esteja garantido até o fim do processo.
                        </span>
                    </div>

                    <div class="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
                        <button onclick="appUI.handleAuditUpdateLocal(${report.equipment.id})" class="bg-blue-600 hover:bg-blue-500 text-white p-3.5 rounded-xl text-xs font-bold transition shadow-lg flex items-center justify-center gap-2 cursor-pointer">
                            <i class="fa-solid fa-database text-base"></i>
                            <span>1. Atualizar Base Local com o Estado Atual da RB</span>
                        </button>
                        <button onclick="appUI.initiateSelectiveFlowFromAudit(${report.equipment.id})" class="bg-cyan-600 hover:bg-cyan-500 text-white p-3.5 rounded-xl text-xs font-bold transition shadow-lg flex items-center justify-center gap-2 cursor-pointer">
                            <i class="fa-solid fa-list-check text-base"></i>
                            <span>2. Aplicar Apenas o Que é Novo / Divergente (Sem Refazer o Resto)</span>
                        </button>
                        <button onclick="appUI.initiateFullReconfigFromAudit(${report.equipment.id})" class="bg-amber-600 hover:bg-amber-500 text-white p-3.5 rounded-xl text-xs font-bold transition shadow-lg flex items-center justify-center gap-2 cursor-pointer">
                            <i class="fa-solid fa-wand-magic-sparkles text-base"></i>
                            <span>3. Reconfigurar RB Completa (Aplicar Todas as 8 Etapas)</span>
                        </button>
                    </div>
                </div>
            ` : `
                <div class="bg-emerald-950/40 border border-emerald-500/40 rounded-xl p-4 mt-5 flex items-center justify-between">
                    <div class="flex items-center gap-3">
                        <i class="fa-solid fa-circle-check text-emerald-400 text-2xl"></i>
                        <div>
                            <h4 class="text-sm font-bold text-emerald-300">100% em Conformidade na RB Física</h4>
                            <p class="text-xs text-gray-300">Todas as configurações lidas da RB (${report.rbReal.boardName} — RouterOS ${report.rbReal.routerOsVersion}) correspondem rigorosamente ao cadastro local.</p>
                        </div>
                    </div>
                </div>
            `;

            reportContainer.innerHTML = `
                <div class="bg-gray-900/60 rounded-xl border border-gray-700 p-4">
                    <div class="flex flex-col sm:flex-row justify-between items-start sm:items-center mb-4 gap-2">
                        <div>
                            <div class="flex items-center gap-2 flex-wrap">
                                <h3 class="text-base font-bold text-white">
                                    Relatório Comparativo Real: <span class="text-blue-400">${report.equipment.companyAlias}</span>
                                </h3>
                                <span class="px-2.5 py-1 rounded-full text-xs font-bold bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                                    <i class="fa-solid fa-microchip mr-1"></i> ${report.rbReal.boardName} — RouterOS ${report.rbReal.routerOsVersion} (${report.answeredIp})
                                </span>
                            </div>
                            <p class="text-xs text-gray-400 mt-1">MAC: ${report.equipment.mac} | Leitura realizada em: ${report.inspectedAt}</p>
                        </div>
                        <button onclick="appUI.runAuditOnSelected(${report.equipment.id})" class="bg-cyan-600 hover:bg-cyan-500 text-white px-3 py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer">
                            <i class="fa-solid fa-rotate mr-1"></i> Reler RB Agora
                        </button>
                    </div>

                    <div class="overflow-x-auto rounded-lg border border-gray-700">
                        <table class="responsive-table w-full text-left border-collapse">
                            <thead>
                                <tr class="bg-gray-800 text-gray-300 text-xs uppercase border-b border-gray-700">
                                    <th class="p-3">Parâmetro / Camada RouterOS</th>
                                    <th class="p-3">Base de Dados Local (Esperado)</th>
                                    <th class="p-3">RB Física em Tempo Real (Lido via API 8728)</th>
                                    <th class="p-3 text-center">Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${rowsHtml}
                            </tbody>
                        </table>
                    </div>

                    ${decisionHtml}
                </div>
            `;
        } catch (err) {
            reportContainer.innerHTML = `
                <div class="bg-red-950/50 border border-red-500/50 rounded-xl p-5 text-xs text-red-200 space-y-3">
                    <div class="font-bold text-sm text-red-400"><i class="fa-solid fa-circle-xmark mr-1"></i> Erro ao Ler a RB Física</div>
                    <p>${err.message}</p>
                    <button onclick="appUI.runAuditOnSelected(${this.activeAuditEquipmentId})" class="bg-red-600 hover:bg-red-500 text-white px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer">
                        Tentar Novamente
                    </button>
                </div>
            `;
        }
    }

    async handleAuditUpdateLocal(equipmentId) {
        await this.audit.syncRbToLocalDatabase(equipmentId);
        await this.runAuditOnSelected(equipmentId);
        this.renderInventoryTable();
        this.updateDashboardStats();
        this.showToast('Base local atualizada com os dados atuais da RB física!');
    }

    initiateSelectiveFlowFromAudit(equipmentId) {
        this.initiateProvisioningFlow(equipmentId);
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;
        const prefix = eq.isNew ? 'new' : 'prod';
        const scenSelect = document.getElementById(`${prefix}-rb-operation-scenario`);
        if (scenSelect) {
            scenSelect.value = 'CASE_3_INCREMENTAL_ONLY';
            this.onOperationScenarioChanged(prefix);
        }
    }

    initiateFullReconfigFromAudit(equipmentId) {
        this.initiateProvisioningFlow(equipmentId);
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;
        const prefix = eq.isNew ? 'new' : 'prod';
        const scenSelect = document.getElementById(`${prefix}-rb-operation-scenario`);
        if (scenSelect) {
            scenSelect.value = 'CASE_2_REPLACE_OR_RECONFIG';
            this.onOperationScenarioChanged(prefix);
        }
    }

    renderLogs() {
        const container = document.getElementById('logs-container');
        if (!container) return;

        const filterType = document.getElementById('log-filter-type') ? document.getElementById('log-filter-type').value : 'ALL';
        const logs = this.db.state.logs || [];
        const filtered = filterType === 'ALL' ? logs : logs.filter(l => l.type === filterType);

        if (filtered.length === 0) {
            container.innerHTML = '<div class="text-gray-500 text-center py-8">Nenhum registro de log encontrado para o filtro selecionado.</div>';
            return;
        }

        container.innerHTML = filtered.map(log => {
            let badgeClass = 'bg-blue-500/20 text-blue-300 border-blue-500/30';
            if (log.type === 'SUCCESS') badgeClass = 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30';
            if (log.type === 'WARNING') badgeClass = 'bg-amber-500/20 text-amber-300 border-amber-500/30';
            if (log.type === 'ERROR') badgeClass = 'bg-red-500/20 text-red-300 border-red-500/30';

            return `
                <div class="border-b border-gray-800/80 py-2 px-2 hover:bg-gray-800/40 rounded transition flex flex-col sm:flex-row sm:items-center gap-1.5">
                    <span class="text-gray-500 shrink-0">[${log.timestamp}]</span>
                    <span class="px-1.5 py-0.5 rounded text-[10px] font-bold border ${badgeClass} shrink-0">${log.type}</span>
                    <span class="text-purple-400 font-semibold shrink-0">[EQ:${log.equipmentAlias || log.equipmentId}]</span>
                    <span class="text-cyan-400 font-semibold shrink-0">[${log.step}]</span>
                    <span class="text-gray-200 break-all">${log.message}</span>
                </div>
            `;
        }).join('');
    }

    async clearLogs() {
        if (confirm('Deseja limpar todo o histórico de logs?')) {
            await this.db.clearLogs();
            this.renderLogs();
            this.showToast('Histórico de logs reiniciado.');
        }
    }

    updateDatabasePanel() {
        const jsonArea = document.getElementById('json-export-area');
        if (jsonArea) {
            jsonArea.value = this.db.exportJsonDatabase();
        }
        const txtArea = document.getElementById('credentials-txt-area');
        if (txtArea) {
            txtArea.value = this.db.getCredentialsTxtContent();
        }
    }

    copyJsonData() {
        const area = document.getElementById('json-export-area');
        if (!area) return;
        navigator.clipboard.writeText(area.value);
        this.showToast('Banco de dados JSON copiado para a área de transferência!');
    }

    downloadJsonBackup() {
        const content = this.db.exportJsonDatabase();
        const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `rbm_pro_database_${Date.now()}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        this.showToast('Backup JSON baixado com sucesso!');
    }

    downloadCredentialsTxt() {
        const content = this.db.getCredentialsTxtContent();
        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `senhas_provisionadas_rb_${Date.now()}.txt`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        this.showToast('Cofre de senhas (.txt) baixado com sucesso!');
    }

    async importJsonFromInput(event) {
        const file = event.target.files[0];
        if (!file) return;
        const text = await file.text();
        try {
            await this.db.importJsonDatabase(text);
            this.updateDatabasePanel();
            this.renderInventoryTable();
            this.updateDashboardStats();
            this.showToast('Base de dados importada com sucesso!');
        } catch (err) {
            alert('Erro ao importar JSON: ' + err.message);
        }
    }

    // =========================================================================
    // MENU DE AUTOMAÇÃO: BASE DE COMANDOS, ETAPAS, ROTINAS E GARANTIA NA RB
    // =========================================================================

    renderAutomationCatalog() {
        const routinesContainer = document.getElementById('automation-routines-container');
        const commandsTbody = document.getElementById('automation-commands-tbody');
        if (!routinesContainer || !commandsTbody) return;

        const routines = this.db.getAutomationRoutines();
        const commands = this.db.getAutomationCommands();

        // 1. Renderiza os Cards de Rotinas
        if (routines.length === 0) {
            routinesContainer.innerHTML = `
                <div class="col-span-2 bg-gray-900/50 border border-gray-700 rounded-xl p-6 text-center text-gray-400 text-xs">
                    Nenhuma rotina cadastrada. Clique em <strong>+ Criar Nova Rotina</strong> para agrupar comandos e etapas.
                </div>
            `;
        } else {
            routinesContainer.innerHTML = routines.map(rot => {
                const stepsHtml = (rot.steps || []).map((st, idx) => {
                    const inputBadge = st.requiresInput
                        ? '<span class="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[10px] font-semibold">Necessário Input</span>'
                        : '<span class="px-1.5 py-0.5 rounded bg-gray-800 text-gray-400 text-[10px]">Fixo</span>';
                    const fwBadge = st.isFirewall
                        ? `<span class="px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/40 text-[10px] font-semibold"><i class="fa-solid fa-arrow-up-1-9 mr-0.5"></i>Posição FW: ${st.firewallPosition || '1 (Topo)'}</span>`
                        : '';
                    return `
                        <div class="bg-gray-950/70 p-2.5 rounded-lg border border-gray-800 text-xs space-y-1">
                            <div class="flex flex-wrap justify-between items-center gap-1">
                                <span class="font-semibold text-gray-200"><span class="text-emerald-400 font-mono">#${idx + 1}</span> ${st.name}</span>
                                <div class="flex gap-1">${inputBadge}${fwBadge}</div>
                            </div>
                            <div class="font-mono text-[11px] text-cyan-300 break-all">${st.commandTemplate}</div>
                        </div>
                    `;
                }).join('');

                return `
                    <div class="bg-gray-900/60 border border-gray-700 hover:border-emerald-500/50 transition rounded-xl p-4 flex flex-col justify-between space-y-4">
                        <div class="space-y-2.5">
                            <div class="flex justify-between items-start gap-2">
                                <div>
                                    <h3 class="text-sm font-bold text-white flex items-center gap-2">
                                        <i class="fa-solid fa-layer-group text-emerald-400"></i>
                                        <span>${rot.name}</span>
                                    </h3>
                                    <p class="text-xs text-gray-400 mt-1">${rot.description || 'Rotina sequencial com verificação pós-comando na RB.'}</p>
                                </div>
                                <span class="px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-700/50 text-[10px] font-bold shrink-0">
                                    ${(rot.steps || []).length} Etapa(s)
                                </span>
                            </div>
                            <div class="space-y-1.5 max-h-60 overflow-y-auto pr-1">
                                ${stepsHtml}
                            </div>
                        </div>

                        <div class="flex flex-wrap justify-between items-center gap-2 pt-3 border-t border-gray-800">
                            <div class="flex gap-1.5">
                                <button onclick="appUI.openRoutineEditorModal('${rot.id}')" class="bg-gray-800 hover:bg-gray-700 text-gray-200 px-2.5 py-1.5 rounded-lg text-xs border border-gray-700 cursor-pointer">
                                    <i class="fa-solid fa-pen-to-square mr-1 text-blue-400"></i> Editar Passos
                                </button>
                                <button onclick="appUI.deleteAutomationRoutine('${rot.id}')" class="bg-red-950/40 hover:bg-red-900/50 text-red-300 px-2.5 py-1.5 rounded-lg text-xs border border-red-700/40 cursor-pointer">
                                    <i class="fa-solid fa-trash-can"></i>
                                </button>
                            </div>
                            <button onclick="appUI.openRoutineRunnerModal('${rot.id}')" class="bg-emerald-600 hover:bg-emerald-500 text-white px-3.5 py-1.5 rounded-lg text-xs font-bold shadow-md shadow-emerald-600/20 cursor-pointer flex items-center gap-1.5">
                                <i class="fa-solid fa-play"></i> Executar Rotina na RB
                            </button>
                        </div>
                    </div>
                `;
            }).join('');
        }

        // 2. Renderiza a Tabela da Base de Comandos e Etapas
        if (commands.length === 0) {
            commandsTbody.innerHTML = `
                <tr>
                    <td colspan="4" class="p-6 text-center text-gray-500">Nenhum comando cadastrado na base.</td>
                </tr>
            `;
        } else {
            commandsTbody.innerHTML = commands.map(cmd => {
                const vars = this.db.extractVariablesFromTemplate(cmd.commandTemplate || '');
                const varBadges = vars.map(v => `<span class="px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-700/50 font-mono text-[10px]">{{${v}}}</span>`).join(' ');
                const reqBadge = cmd.requiresInput
                    ? '<span class="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/40 text-[10px] font-semibold">Necessário Input</span>'
                    : '<span class="px-2 py-0.5 rounded bg-gray-800 text-gray-400 text-[10px]">Sem Input</span>';
                const fwBadge = cmd.isFirewall
                    ? `<span class="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/40 text-[10px] font-semibold">Posição FW: ${cmd.firewallPosition || '1 (Topo)'}</span>`
                    : '';

                const esc = (v) => this._escapeHtml(v);
                return `
                    <tr class="hover:bg-gray-800/50 transition">
                        <td class="p-3.5" data-label="Nome da Etapa / Categoria">
                            <div class="font-bold text-white text-xs">${esc(cmd.name)}</div>
                            <div class="text-[11px] text-gray-400 mt-0.5">${esc(cmd.category)} <span class="font-mono text-gray-500">(${esc(cmd.id)})</span></div>
                        </td>
                        <td class="p-3.5 font-mono text-[11px] text-cyan-300 break-all max-w-md" data-label="Template de Comando RouterOS">
                            ${esc(cmd.commandTemplate)}
                        </td>
                        <td class="p-3.5" data-label="Inputs & Posição Firewall">
                            <div class="flex flex-wrap gap-1 mb-1">${reqBadge} ${fwBadge}</div>
                            <div class="flex flex-wrap gap-1">${varBadges || '<span class="text-gray-500 text-[11px]">Comando estático</span>'}</div>
                        </td>
                        <td class="p-3.5 text-center" data-label="Ações">
                            <div class="flex flex-wrap items-center justify-center gap-1.5">
                                <button onclick="appUI.runSingleCommandAsRoutine('${cmd.id}')" class="bg-emerald-600/20 hover:bg-emerald-600/40 text-emerald-300 px-2.5 py-1.5 rounded-lg border border-emerald-500/30 cursor-pointer font-semibold" title="Executar este comando diretamente em uma RB com garantia">
                                    <i class="fa-solid fa-play mr-1"></i> Executar
                                </button>
                                <button onclick="appUI.openCommandEditorModal('${cmd.id}')" class="bg-blue-600/20 hover:bg-blue-600/40 text-blue-300 p-1.5 rounded-lg border border-blue-500/30 cursor-pointer" title="Editar Comando">
                                    <i class="fa-solid fa-pen-to-square"></i>
                                </button>
                                <button onclick="appUI.deleteAutomationCommand('${cmd.id}')" class="bg-red-600/20 hover:bg-red-600/40 text-red-400 p-1.5 rounded-lg border border-red-500/30 cursor-pointer" title="Excluir Comando">
                                    <i class="fa-solid fa-trash-can"></i>
                                </button>
                            </div>
                        </td>
                    </tr>
                `;
            }).join('');
        }
    }

    openCommandEditorModal(cmdId = null) {
        const modal = document.getElementById('command-editor-modal');
        if (!modal) return;

        const existing = cmdId ? this.db.getAutomationCommandById(cmdId) : null;
        document.getElementById('command-editor-title').innerHTML = existing
            ? `<i class="fa-solid fa-pen-to-square mr-2"></i> Editar Comando / Etapa — ${existing.name}`
            : `<i class="fa-solid fa-terminal mr-2"></i> Cadastrar Novo Comando / Etapa na Base`;

        document.getElementById('cmd-edit-id').value = existing ? existing.id : '';
        document.getElementById('cmd-edit-name').value = existing ? existing.name : '';
        document.getElementById('cmd-edit-category').value = existing ? existing.category : 'VLAN & Camada 2';
        document.getElementById('cmd-edit-template').value = existing
            ? existing.commandTemplate
            : '/interface vlan add name={{vlan_name}} vlan-id={{vlan_id}} interface={{parent_interface}} comment="{{comment}}"';
        document.getElementById('cmd-edit-requires-input').checked = existing ? Boolean(existing.requiresInput) : true;
        document.getElementById('cmd-edit-fw-pos').value = existing ? (existing.firewallPosition || '') : '';

        this.commandEditorInputsCache = existing && Array.isArray(existing.inputs)
            ? JSON.parse(JSON.stringify(existing.inputs))
            : [];

        this.onCommandTemplateChanged();
        modal.classList.remove('hidden');
    }

    closeCommandEditorModal() {
        document.getElementById('command-editor-modal').classList.add('hidden');
    }

    onCommandTemplateChanged() {
        const template = document.getElementById('cmd-edit-template').value || '';
        const category = document.getElementById('cmd-edit-category').value || '';
        const vars = this.db.extractVariablesFromTemplate(template);
        const isFw = /\/ip\s+firewall|\/ip\/firewall/i.test(template) || category.toLowerCase().includes('firewall');

        if (isFw && !vars.includes('fw_position')) {
            vars.push('fw_position');
        }

        const listEl = document.getElementById('cmd-edit-inputs-list');
        if (!listEl) return;

        if (vars.length === 0) {
            listEl.innerHTML = '<div class="text-xs text-gray-500 italic">Nenhuma variável {{...}} detectada no comando acima.</div>';
            return;
        }

        listEl.innerHTML = vars.map(vKey => {
            const cached = this.commandEditorInputsCache.find(i => i.key === vKey) || {};
            const defaultLabel = vKey === 'fw_position'
                ? 'Posição da Regra no Firewall (TOP, BOTTOM, 1, 2, 3...)'
                : (cached.label || vKey);
            const defaultVal = vKey === 'fw_position'
                ? (cached.defaultValue || document.getElementById('cmd-edit-fw-pos').value || '1')
                : (cached.defaultValue || '');

            return `
                <div class="cmd-var-row grid grid-cols-1 sm:grid-cols-3 gap-2 bg-gray-900 p-2.5 rounded-lg border border-gray-700" data-var-key="${vKey}">
                    <div>
                        <span class="text-[10px] uppercase text-gray-400 block">Variável</span>
                        <code class="text-xs text-cyan-300 font-bold">{{${vKey}}}</code>
                    </div>
                    <div>
                        <label class="text-[10px] uppercase text-gray-400 block">Rótulo da Pergunta (Input)</label>
                        <input type="text" class="cmd-var-label w-full bg-gray-950 border border-gray-700 rounded px-2 py-1 text-xs text-white" value="${defaultLabel}">
                    </div>
                    <div>
                        <label class="text-[10px] uppercase text-gray-400 block">Valor Padrão / Sugerido</label>
                        <input type="text" class="cmd-var-default w-full bg-gray-950 border border-gray-700 rounded px-2 py-1 text-xs text-emerald-300 font-mono" value="${defaultVal}" placeholder="Ex: 10 ou 10.10.10.1/24">
                    </div>
                </div>
            `;
        }).join('');
    }

    async saveCommandEditorForm(event) {
        event.preventDefault();
        const id = document.getElementById('cmd-edit-id').value;
        const name = document.getElementById('cmd-edit-name').value;
        const category = document.getElementById('cmd-edit-category').value;
        const commandTemplate = document.getElementById('cmd-edit-template').value;
        const requiresInput = document.getElementById('cmd-edit-requires-input').checked;
        const firewallPosition = document.getElementById('cmd-edit-fw-pos').value.trim();

        const inputs = [];
        document.querySelectorAll('.cmd-var-row').forEach(row => {
            const key = row.getAttribute('data-var-key');
            const label = row.querySelector('.cmd-var-label').value.trim() || key;
            const defaultValue = row.querySelector('.cmd-var-default').value.trim();
            inputs.push({ key, label, defaultValue, placeholder: defaultValue });
        });

        await this.db.saveAutomationCommand({
            id: id || null,
            name,
            category,
            commandTemplate,
            requiresInput,
            firewallPosition,
            inputs
        });

        this.closeCommandEditorModal();
        this.renderAutomationCatalog();
        this.updateDatabasePanel();
        this.showToast('Comando salvo na Base de Automação!');
    }

    async deleteAutomationCommand(cmdId) {
        const cmd = this.db.getAutomationCommandById(cmdId);
        if (!cmd) return;
        if (confirm(`Deseja remover o comando "${cmd.name}" da Base de Automação?`)) {
            await this.db.deleteAutomationCommand(cmdId);
            this.renderAutomationCatalog();
            this.updateDatabasePanel();
            this.showToast('Comando removido da base.');
        }
    }

    openRoutineEditorModal(routineId = null) {
        const modal = document.getElementById('routine-editor-modal');
        if (!modal) return;

        const existing = routineId ? this.db.getAutomationRoutineById(routineId) : null;
        document.getElementById('routine-editor-title').innerHTML = existing
            ? `<i class="fa-solid fa-pen-to-square mr-2"></i> Editar Rotina — ${existing.name}`
            : `<i class="fa-solid fa-layer-group mr-2"></i> Criar Nova Rotina de Automação`;

        document.getElementById('rot-edit-id').value = existing ? existing.id : '';
        document.getElementById('rot-edit-name').value = existing ? existing.name : '';
        document.getElementById('rot-edit-desc').value = existing ? (existing.description || '') : '';

        // Popula o select com todos os comandos da base
        const selectEl = document.getElementById('rot-add-cmd-select');
        const commands = this.db.getAutomationCommands();
        selectEl.innerHTML = commands.map(c => `<option value="${c.id}">[${c.category}] ${c.name} — ${c.commandTemplate.substring(0, 65)}...</option>`).join('');

        this.routineBuilderSteps = existing && Array.isArray(existing.steps)
            ? JSON.parse(JSON.stringify(existing.steps))
            : [];

        this.renderRoutineBuilderSteps();
        modal.classList.remove('hidden');
    }

    closeRoutineEditorModal() {
        document.getElementById('routine-editor-modal').classList.add('hidden');
    }

    addCommandStepToRoutineBuilder() {
        const selectEl = document.getElementById('rot-add-cmd-select');
        if (!selectEl || !selectEl.value) return;
        const cmd = this.db.getAutomationCommandById(selectEl.value);
        if (!cmd) return;

        this.routineBuilderSteps.push({
            stepId: `STEP-${this.routineBuilderSteps.length + 1}-${Date.now()}`,
            commandId: cmd.id,
            name: `${this.routineBuilderSteps.length + 1}. ${cmd.name}`,
            commandTemplate: cmd.commandTemplate,
            requiresInput: Boolean(cmd.requiresInput),
            isFirewall: Boolean(cmd.isFirewall),
            firewallPosition: cmd.isFirewall ? (cmd.firewallPosition || '{{fw_position}}') : ''
        });
        this.renderRoutineBuilderSteps();
    }

    moveRoutineStep(idx, delta) {
        const targetIdx = idx + delta;
        if (targetIdx < 0 || targetIdx >= this.routineBuilderSteps.length) return;
        const temp = this.routineBuilderSteps[idx];
        this.routineBuilderSteps[idx] = this.routineBuilderSteps[targetIdx];
        this.routineBuilderSteps[targetIdx] = temp;
        this.renderRoutineBuilderSteps();
    }

    removeRoutineStep(idx) {
        this.routineBuilderSteps.splice(idx, 1);
        this.renderRoutineBuilderSteps();
    }

    syncRoutineBuilderFromDom() {
        document.querySelectorAll('.routine-builder-step-card').forEach((card, idx) => {
            if (!this.routineBuilderSteps[idx]) return;
            this.routineBuilderSteps[idx].name = card.querySelector('.rb-step-name').value.trim();
            this.routineBuilderSteps[idx].commandTemplate = card.querySelector('.rb-step-template').value.trim();
            this.routineBuilderSteps[idx].requiresInput = card.querySelector('.rb-step-req-input').checked;
            const fwInput = card.querySelector('.rb-step-fw-pos');
            if (fwInput) {
                this.routineBuilderSteps[idx].firewallPosition = fwInput.value.trim();
            }
            this.routineBuilderSteps[idx].isFirewall = Boolean(
                /\/ip\s+firewall|\/ip\/firewall/i.test(this.routineBuilderSteps[idx].commandTemplate)
            );
        });
    }

    renderRoutineBuilderSteps() {
        const container = document.getElementById('rot-edit-steps-container');
        if (!container) return;

        if (this.routineBuilderSteps.length === 0) {
            container.innerHTML = `
                <div class="bg-gray-900/50 border border-dashed border-gray-700 rounded-xl p-6 text-center text-xs text-gray-400">
                    Nenhuma etapa adicionada. Selecione um comando acima e clique em <strong>Adicionar Etapa na Rotina</strong>.
                </div>
            `;
            return;
        }

        container.innerHTML = this.routineBuilderSteps.map((st, idx) => {
            const isFw = Boolean(st.isFirewall || /\/ip\s+firewall|\/ip\/firewall/i.test(st.commandTemplate || ''));
            return `
                <div class="routine-builder-step-card bg-gray-900 p-3.5 rounded-xl border border-gray-700 space-y-2.5">
                    <div class="flex flex-wrap justify-between items-center gap-2">
                        <div class="flex items-center gap-2 flex-1 min-w-0">
                            <span class="bg-emerald-600/20 text-emerald-300 border border-emerald-500/40 px-2 py-0.5 rounded font-mono text-xs font-bold shrink-0">Passo #${idx + 1}</span>
                            <input type="text" class="rb-step-name flex-1 min-w-0 bg-gray-950 border border-gray-700 rounded px-2.5 py-1 text-xs text-white font-semibold" value="${st.name}">
                        </div>
                        <div class="flex items-center flex-wrap gap-2">
                            <label class="flex items-center space-x-1.5 text-xs bg-amber-500/15 text-amber-300 border border-amber-500/30 px-2.5 py-1 rounded cursor-pointer font-semibold">
                                <input type="checkbox" class="rb-step-req-input rounded bg-gray-950 border-gray-600 text-amber-500" ${st.requiresInput ? 'checked' : ''}>
                                <span>Necessário Input</span>
                            </label>
                            <button type="button" onclick="appUI.syncRoutineBuilderFromDom(); appUI.moveRoutineStep(${idx}, -1)" class="bg-gray-800 hover:bg-gray-700 text-gray-300 px-2 py-1 rounded text-xs cursor-pointer" title="Subir Passo">↑</button>
                            <button type="button" onclick="appUI.syncRoutineBuilderFromDom(); appUI.moveRoutineStep(${idx}, 1)" class="bg-gray-800 hover:bg-gray-700 text-gray-300 px-2 py-1 rounded text-xs cursor-pointer" title="Descer Passo">↓</button>
                            <button type="button" onclick="appUI.syncRoutineBuilderFromDom(); appUI.removeRoutineStep(${idx})" class="bg-red-950/50 hover:bg-red-900/60 text-red-300 px-2 py-1 rounded text-xs cursor-pointer" title="Remover Passo">✕</button>
                        </div>
                    </div>
                    <div>
                        <input type="text" class="rb-step-template w-full bg-gray-950 border border-gray-700 rounded px-2.5 py-1.5 font-mono text-xs text-cyan-300" value="${(st.commandTemplate || '').replace(/"/g, '&quot;')}">
                    </div>
                    ${isFw ? `
                        <div class="flex flex-wrap items-center gap-2 pt-1">
                            <span class="text-[11px] font-semibold text-purple-300"><i class="fa-solid fa-arrow-up-1-9 mr-1"></i>Posição desta Regra no Firewall (1, 2, 3, TOP, BOTTOM ou {{fw_position}}):</span>
                            <input type="text" class="rb-step-fw-pos bg-gray-950 border border-purple-500/40 rounded px-2.5 py-1 text-xs text-purple-200 font-mono w-36 sm:w-44" value="${st.firewallPosition || '{{fw_position}}'}">
                        </div>
                    ` : ''}
                </div>
            `;
        }).join('');
    }

    async saveRoutineEditorForm(event) {
        event.preventDefault();
        this.syncRoutineBuilderFromDom();

        if (this.routineBuilderSteps.length === 0) {
            alert('Adicione pelo menos 1 etapa na rotina antes de salvar.');
            return;
        }

        const id = document.getElementById('rot-edit-id').value;
        const name = document.getElementById('rot-edit-name').value;
        const description = document.getElementById('rot-edit-desc').value;

        await this.db.saveAutomationRoutine({
            id: id || null,
            name,
            description,
            steps: this.routineBuilderSteps
        });

        this.closeRoutineEditorModal();
        this.renderAutomationCatalog();
        this.updateDatabasePanel();
        this.showToast('Rotina de Automação salva com sucesso!');
    }

    async deleteAutomationRoutine(routineId) {
        const rot = this.db.getAutomationRoutineById(routineId);
        if (!rot) return;
        if (confirm(`Deseja remover a rotina "${rot.name}"?`)) {
            await this.db.deleteAutomationRoutine(routineId);
            this.renderAutomationCatalog();
            this.updateDatabasePanel();
            this.showToast('Rotina removida.');
        }
    }

    runSingleCommandAsRoutine(cmdId) {
        const cmd = this.db.getAutomationCommandById(cmdId);
        if (!cmd) return;
        const tempRoutine = {
            id: 'TEMP-SINGLE-' + cmd.id,
            name: `Execução Direta: ${cmd.name}`,
            description: `Comando da categoria ${cmd.category} com verificação Read-After-Write na RB.`,
            steps: [
                {
                    stepId: 'STEP-1',
                    commandId: cmd.id,
                    name: `1. ${cmd.name}`,
                    commandTemplate: cmd.commandTemplate,
                    requiresInput: Boolean(cmd.requiresInput),
                    isFirewall: Boolean(cmd.isFirewall),
                    firewallPosition: cmd.isFirewall ? (cmd.firewallPosition || '{{fw_position}}') : ''
                }
            ]
        };
        this._launchRoutineRunnerWithObject(tempRoutine, null);
    }

    openRoutineRunnerForEquipment(equipmentId) {
        const routines = this.db.getAutomationRoutines();
        if (routines.length === 0) {
            this.switchTab('automation');
            return;
        }
        this.openRoutineRunnerModal(routines[0].id, equipmentId);
    }

    openRoutineRunnerModal(routineId, preselectedRbId = null) {
        const rot = this.db.getAutomationRoutineById(routineId);
        if (!rot) return;
        this._launchRoutineRunnerWithObject(rot, preselectedRbId);
    }

    _launchRoutineRunnerWithObject(routine, preselectedRbId = null) {
        this.activeRunnerRoutine = routine;
        const modal = document.getElementById('routine-runner-modal');
        if (!modal) return;

        document.getElementById('routine-runner-title').innerHTML = `<i class="fa-solid fa-bolt text-emerald-400 mr-2"></i> Executar Rotina — ${routine.name}`;
        document.getElementById('routine-runner-subtitle').innerText = routine.description || '';
        document.getElementById('routine-runner-results-box').classList.add('hidden');
        document.getElementById('routine-runner-results-log').innerHTML = '';

        // Popula lista de RBs
        const rbSelect = document.getElementById('routine-runner-rb-select');
        const equipments = this.db.getEquipments();
        if (equipments.length === 0) {
            rbSelect.innerHTML = '<option value="">Nenhum equipamento cadastrado — Cadastre uma RB primeiro</option>';
        } else {
            rbSelect.innerHTML = equipments.map(eq => {
                const selected = (preselectedRbId && Number(preselectedRbId) === Number(eq.id)) ? 'selected' : '';
                return `<option value="${eq.id}" ${selected}>${eq.companyAlias} (${eq.companyName}) — IP: ${eq.ip} | MAC: ${eq.mac} [${eq.model || 'MikroTik'}]</option>`;
            }).join('');
        }

        // Coleta todas as variáveis únicas dos passos da rotina
        const allCommands = this.db.getAutomationCommands();
        const varDefinitions = new Map();

        for (const step of (routine.steps || [])) {
            const cmdRef = allCommands.find(c => c.id === step.commandId);
            const stepVars = this.db.extractVariablesFromTemplate(step.commandTemplate || '');
            if (step.isFirewall || /\/ip\s+firewall|\/ip\/firewall/i.test(step.commandTemplate || '')) {
                if (!stepVars.includes('fw_position')) stepVars.push('fw_position');
            }

            for (const vKey of stepVars) {
                if (!varDefinitions.has(vKey)) {
                    const inputMeta = (cmdRef && Array.isArray(cmdRef.inputs))
                        ? cmdRef.inputs.find(i => i.key === vKey)
                        : null;
                    varDefinitions.set(vKey, {
                        key: vKey,
                        label: (inputMeta && inputMeta.label)
                            ? inputMeta.label
                            : (vKey === 'fw_position' ? 'Posição da Regra no Firewall (1=Topo, 2, 3, BOTTOM=Fim)' : vKey),
                        defaultValue: (inputMeta && inputMeta.defaultValue !== undefined)
                            ? inputMeta.defaultValue
                            : (vKey === 'fw_position' ? (step.firewallPosition && !step.firewallPosition.includes('{{') ? step.firewallPosition : '1') : ''),
                        requiresInput: Boolean(step.requiresInput)
                    });
                }
            }
        }

        const inputsGrid = document.getElementById('routine-runner-inputs-grid');
        if (varDefinitions.size === 0) {
            inputsGrid.innerHTML = '<div class="col-span-3 text-xs text-gray-400">Esta rotina possui comandos fixos e não requer preenchimento de variáveis.</div>';
        } else {
            inputsGrid.innerHTML = Array.from(varDefinitions.values()).map(v => `
                <div class="bg-gray-950/90 p-3 rounded-xl border ${v.key === 'fw_position' ? 'border-purple-500/50' : 'border-gray-700'}">
                    <label class="block text-[11px] font-bold ${v.key === 'fw_position' ? 'text-purple-300' : 'text-amber-300'} mb-1">
                        ${v.label} <code class="text-gray-400 font-normal">({{${v.key}}})</code>
                    </label>
                    <input
                        type="text"
                        data-runner-var="${v.key}"
                        value="${v.defaultValue}"
                        oninput="appUI.onRunnerInputChanged('${v.key}', this.value)"
                        class="runner-var-input w-full bg-gray-900 border border-gray-700 rounded-lg px-2.5 py-1.5 text-xs text-white font-mono focus:outline-none focus:border-emerald-500"
                    >
                </div>
            `).join('');
        }

        this.updateRoutineRunnerPreview();
        modal.classList.remove('hidden');
    }

    closeRoutineRunnerModal() {
        document.getElementById('routine-runner-modal').classList.add('hidden');
    }

    /**
     * Quando o engenheiro altera por exemplo o vlan_id (ex: 10 -> 25), recalcula sugestões inteligentes
     * e atualiza o preview dos comandos RouterOS em tempo real.
     */
    onRunnerInputChanged(changedKey, newValue) {
        if (changedKey === 'vlan_id' && /^\d+$/.test(newValue.trim())) {
            const vid = newValue.trim();
            const setIfDefault = (key, patternRegex, replacement) => {
                const el = document.querySelector(`.runner-var-input[data-runner-var="${key}"]`);
                if (el && patternRegex.test(el.value)) {
                    el.value = replacement;
                }
            };
            setIfDefault('vlan_name', /^vlan\d+(-[A-Za-z0-9_]+)?$/i, `vlan${vid}-CORP`);
            setIfDefault('pool_name', /^pool-vlan\d+$/i, `pool-vlan${vid}`);
            setIfDefault('dhcp_name', /^dhcp-vlan\d+$/i, `dhcp-vlan${vid}`);
            setIfDefault('interface_ip', /^10\.10\.\d+\.1\/24$/, `10.10.${vid}.1/24`);
            setIfDefault('network_cidr', /^10\.10\.\d+\.0\/24$/, `10.10.${vid}.0/24`);
            setIfDefault('gateway_ip', /^10\.10\.\d+\.1$/, `10.10.${vid}.1`);
            setIfDefault('pool_range', /^10\.10\.\d+\.100-10\.10\.\d+\.250$/, `10.10.${vid}.100-10.10.${vid}.250`);
        }
        this.updateRoutineRunnerPreview();
    }

    _collectRunnerInputValues() {
        const values = {};
        document.querySelectorAll('.runner-var-input').forEach(inp => {
            const k = inp.getAttribute('data-runner-var');
            values[k] = inp.value.trim();
        });
        return values;
    }

    updateRoutineRunnerPreview() {
        if (!this.activeRunnerRoutine) return;
        const values = this._collectRunnerInputValues();
        const previewEl = document.getElementById('routine-runner-preview');
        if (!previewEl) return;

        const interpolate = (str) => (str || '').replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (m, k) => {
            return (values[k] !== undefined && values[k] !== '') ? values[k] : m;
        });

        previewEl.innerHTML = (this.activeRunnerRoutine.steps || []).map((st, idx) => {
            const resolvedCmd = interpolate(st.commandTemplate);
            const resolvedPos = interpolate(st.firewallPosition || values.fw_position || '');
            const posBadge = st.isFirewall && resolvedPos
                ? `<span class="ml-2 px-1.5 py-0.5 rounded bg-purple-900/60 text-purple-200 border border-purple-500/40 text-[10px]">Posição Firewall: ${resolvedPos}</span>`
                : '';
            return `
                <div class="p-2 rounded bg-gray-900/90 border border-gray-800">
                    <div class="text-[11px] text-gray-400 font-sans font-semibold mb-0.5">Passo #${idx + 1}: ${st.name} ${posBadge}</div>
                    <div class="text-cyan-300 break-all">${resolvedCmd}</div>
                </div>
            `;
        }).join('');
    }

    async executeActiveRoutineOnRb() {
        if (!this.activeRunnerRoutine) return;
        const rbId = document.getElementById('routine-runner-rb-select').value;
        const equipment = this.db.getEquipmentById(rbId);
        if (!equipment) {
            alert('Selecione uma RouterBoard válida para executar a rotina.');
            return;
        }

        const inputValues = this._collectRunnerInputValues();
        const btn = document.getElementById('routine-runner-exec-btn');
        const resultsBox = document.getElementById('routine-runner-results-box');
        const resultsLog = document.getElementById('routine-runner-results-log');

        btn.disabled = true;
        btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Executando e Validando na RB...';
        resultsBox.classList.remove('hidden');
        resultsLog.innerHTML = `
            <div class="text-amber-300">
                <i class="fa-solid fa-satellite-dish fa-spin mr-1"></i> Conectando à RB ${equipment.companyAlias} (IP: ${equipment.ip} | MAC: ${equipment.mac}) e aplicando ${this.activeRunnerRoutine.steps.length} etapa(s) com verificação Read-After-Write...
            </div>
        `;

        try {
            const res = await this.conn.executeAutomationRoutineOnRb({
                equipment,
                routine: this.activeRunnerRoutine,
                inputValues
            });

            const headerHtml = `
                <div class="bg-emerald-950/60 border border-emerald-500/50 p-2.5 rounded-lg text-emerald-200 font-bold mb-2">
                    <i class="fa-solid fa-shield-check mr-1"></i> GARANTIA 100% CONFIRMADA NA ROUTERBOARD (${res.connectedHost}${res.bootstrappedViaMac ? ' • Inicializada via MAC ' + res.activeMac : ''}): Todos os ${res.totalSteps} passo(s) foram gravados e lidos de volta da RB com sucesso!
                </div>
            `;

            const stepsHtml = (res.stepResults || []).map(sr => `
                <div class="p-2.5 rounded-lg bg-gray-900 border border-emerald-500/30 space-y-1">
                    <div class="flex justify-between items-center">
                        <span class="font-bold text-white">Passo #${sr.stepNumber}: ${sr.name}</span>
                        <span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10px] font-bold">
                            <i class="fa-solid fa-check-double mr-1"></i> VERIFICADO NA RB
                        </span>
                    </div>
                    <div class="text-gray-400 text-[11px]">Comando: <code class="text-cyan-300">${sr.resolvedCommand}</code></div>
                    <div class="text-emerald-300 text-[11px] font-semibold">${sr.summary}</div>
                </div>
            `).join('');

            resultsLog.innerHTML = headerHtml + stepsHtml;
            this.renderInventoryTable();
            this.updateDashboardStats();
            this.showToast(`Rotina "${this.activeRunnerRoutine.name}" executada e 100% confirmada na RB!`);
        } catch (err) {
            const partialHtml = (err.partialStepResults || []).map(sr => `
                <div class="p-2 rounded bg-gray-900 border border-emerald-500/30 text-emerald-300 text-[11px]">
                    ✓ Passo #${sr.stepNumber} (${sr.name}): ${sr.summary}
                </div>
            `).join('');

            resultsLog.innerHTML = `
                ${partialHtml}
                <div class="bg-red-950/70 border border-red-500/60 p-3 rounded-lg text-red-200 space-y-1">
                    <div class="font-bold text-red-300"><i class="fa-solid fa-triangle-exclamation mr-1"></i> Execução Interrompida — Falha de Execução ou Garantia na RB:</div>
                    <div>${err.message}</div>
                </div>
            `;
        } finally {
            btn.disabled = false;
            btn.innerHTML = '<i class="fa-solid fa-play"></i> Executar e Validar na RB Real';
        }
    }

    // =========================================================================
    // MONETIZAÇÃO WIFI (HOTSPOT / VOUCHERS)
    // =========================================================================
    _formatCurrency(value) {
        return `R$ ${(Number(value) || 0).toFixed(2).replace('.', ',')}`;
    }

    renderWifiMonetization() {
        const plans = this.db.getWifiPlans();
        const batches = this.db.getVoucherBatches();
        const equipments = this.db.getEquipments();
        const esc = (v) => this._escapeHtml(v);

        let totalSold = 0;
        let totalRevenue = 0;
        let totalVouchers = 0;
        batches.forEach(b => {
            const st = window.WifiMonetization.getVoucherStats(b);
            totalSold += st.sold;
            totalRevenue += st.revenue;
            totalVouchers += st.total;
        });
        const setText = (id, val) => { const el = document.getElementById(id); if (el) el.innerText = val; };
        setText('wifi-stat-plans', String(plans.length));
        setText('wifi-stat-batches', String(batches.length));
        setText('wifi-stat-sold', `${totalSold}/${totalVouchers}`);
        setText('wifi-stat-revenue', this._formatCurrency(totalRevenue));

        const rbSelect = document.getElementById('wifi-batch-rb');
        if (rbSelect) {
            const prev = rbSelect.value;
            rbSelect.innerHTML = equipments.length > 0
                ? equipments.map(eq => `<option value="${eq.id}">${esc(eq.companyAlias)} — ${esc(eq.ip)}</option>`).join('')
                : '<option value="">Nenhuma RB cadastrada</option>';
            if (prev && equipments.some(e => String(e.id) === String(prev))) rbSelect.value = prev;
        }
        const planSelect = document.getElementById('wifi-batch-plan');
        if (planSelect) {
            const prev = planSelect.value;
            planSelect.innerHTML = plans.length > 0
                ? plans.map(p => `<option value="${esc(p.id)}">${esc(p.name)} — ${this._formatCurrency(p.price)}</option>`).join('')
                : '<option value="">Cadastre um plano primeiro</option>';
            if (prev && plans.some(p => String(p.id) === String(prev))) planSelect.value = prev;
        }

        const plansList = document.getElementById('wifi-plans-list');
        if (plansList) {
            if (plans.length === 0) {
                plansList.innerHTML = '<div class="text-[11px] text-gray-500 border border-dashed border-gray-700 rounded-lg p-3 text-center">Nenhum plano cadastrado. Crie o primeiro plano acima (ex.: 1 hora / 2M / R$ 5,00).</div>';
            } else {
                plansList.innerHTML = plans.map(p => `
                    <div class="bg-gray-900/60 border border-gray-700 rounded-xl p-3 text-xs space-y-1.5">
                        <div class="flex justify-between items-start gap-2">
                            <strong class="text-white">${esc(p.name)}</strong>
                            <span class="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300 border border-emerald-500/30 text-[10px] font-bold shrink-0">${this._formatCurrency(p.price)}</span>
                        </div>
                        <div class="text-[11px] text-gray-400 font-mono">${esc(p.durationMinutes)} min • ${esc(p.rateLimitKbps)} • ${p.dataLimitMB > 0 ? `${esc(p.dataLimitMB)} MB` : 'dados ilimitados'} • ${esc(p.sharedUsers)} disp.</div>
                        ${p.description ? `<div class="text-[11px] text-gray-500">${esc(p.description)}</div>` : ''}
                        <div class="flex gap-1.5 pt-1">
                            <button onclick="appUI.editWifiPlan('${esc(p.id)}')" class="bg-blue-600/20 hover:bg-blue-600/40 text-blue-300 px-2.5 py-1 rounded border border-blue-500/30 text-[11px] cursor-pointer"><i class="fa-solid fa-pen mr-1"></i>Editar</button>
                            <button onclick="appUI.deleteWifiPlan('${esc(p.id)}')" class="bg-red-600/20 hover:bg-red-600/40 text-red-300 px-2.5 py-1 rounded border border-red-500/30 text-[11px] cursor-pointer"><i class="fa-solid fa-trash mr-1"></i>Excluir</button>
                        </div>
                    </div>
                `).join('');
            }
        }

        const batchesList = document.getElementById('wifi-batches-list');
        if (batchesList) {
            if (batches.length === 0) {
                batchesList.innerHTML = '<div class="mk-card p-5 text-center text-xs text-gray-500 border border-dashed border-gray-700">Nenhum lote de vouchers gerado ainda. Escolha uma RB, um plano e a quantidade acima para começar.</div>';
            } else {
                batchesList.innerHTML = batches.map(b => {
                    const st = window.WifiMonetization.getVoucherStats(b);
                    const equipment = equipments.find(e => Number(e.id) === Number(b.equipmentId));
                    const plan = this.db.getWifiPlanById(b.planId) || b.planSnapshot || { name: b.planName || 'Plano' };
                    const vouchersRows = (b.vouchers || []).map(v => `
                        <div class="flex items-center justify-between gap-2 bg-gray-900/60 border border-gray-700 rounded-lg px-2.5 py-1.5 text-[11px]">
                            <span class="font-mono font-bold text-white">${esc(v.code)}</span>
                            <span class="font-mono text-gray-400">Senha: ${esc(v.password || v.code)}</span>
                            <button onclick="appUI.toggleVoucherSold('${esc(b.id)}','${esc(v.code)}', ${v.sold ? 'false' : 'true'})" class="px-2 py-0.5 rounded text-[10px] font-bold border cursor-pointer ${v.sold ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-gray-700/60 text-gray-300 border-gray-600'}">
                                ${v.sold ? 'Vendido' : 'Disponível'}
                            </button>
                        </div>
                    `).join('');
                    return `
                        <div class="mk-card p-4 space-y-3">
                            <div class="flex flex-col lg:flex-row lg:items-start justify-between gap-3">
                                <div class="min-w-0">
                                    <div class="flex flex-wrap items-center gap-2">
                                        <h3 class="text-sm font-bold text-white">${esc(b.id)}</h3>
                                        <span class="px-2 py-0.5 rounded-full bg-blue-500/15 text-blue-300 border border-blue-500/30 text-[10px] font-bold">${esc(plan.name || b.planName || 'Plano')}</span>
                                        <span class="text-[11px] text-gray-400 font-mono">${esc(b.equipmentAlias || (equipment && equipment.companyAlias) || 'RB')}</span>
                                    </div>
                                    <div class="text-[11px] text-gray-400 mt-1">${b.vouchers.length} voucher(s) • ${st.sold} vendido(s) • ${st.available} disponível(is) • Receita ${this._formatCurrency(st.revenue)} • Criado em ${b.createdAt ? new Date(b.createdAt).toLocaleString('pt-BR') : 'N/D'}</div>
                                </div>
                                <div class="flex flex-wrap gap-1.5">
                                    <button onclick="appUI.printWifiBatch('${esc(b.id)}')" class="bg-blue-600 hover:bg-blue-500 text-white px-2.5 py-1.5 rounded-lg text-[11px] font-bold cursor-pointer"><i class="fa-solid fa-print mr-1"></i>Imprimir</button>
                                    <button onclick="appUI.downloadWifiBatchScript('${esc(b.id)}')" class="bg-sky-600/20 hover:bg-sky-600/40 text-sky-300 border border-sky-500/40 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold cursor-pointer"><i class="fa-solid fa-file-code mr-1"></i>Baixar .RSC</button>
                                    <button onclick="appUI.applyWifiBatchOnline('${esc(b.id)}')" class="bg-emerald-600 hover:bg-emerald-500 text-white px-2.5 py-1.5 rounded-lg text-[11px] font-bold cursor-pointer"><i class="fa-solid fa-cloud-arrow-up mr-1"></i>Aplicar na RB</button>
                                    <button onclick="appUI.copyWifiBatchCodes('${esc(b.id)}')" class="bg-gray-700/60 hover:bg-gray-600/60 text-gray-200 border border-gray-600 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold cursor-pointer"><i class="fa-solid fa-copy mr-1"></i>Copiar</button>
                                    <button onclick="appUI.deleteWifiBatch('${esc(b.id)}')" class="bg-red-600/20 hover:bg-red-600/40 text-red-300 border border-red-500/30 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold cursor-pointer"><i class="fa-solid fa-trash"></i></button>
                                </div>
                            </div>
                            <details class="text-xs">
                                <summary class="cursor-pointer text-blue-400 font-semibold text-[11px] select-none">Ver vouchers do lote (${b.vouchers.length})</summary>
                                <div class="grid grid-cols-1 md:grid-cols-2 gap-1.5 mt-2 max-h-64 overflow-y-auto pr-1">${vouchersRows}</div>
                            </details>
                        </div>
                    `;
                }).join('');
            }
        }
    }

    resetWifiPlanForm() {
        const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
        setVal('wifi-plan-id', '');
        setVal('wifi-plan-name', '');
        setVal('wifi-plan-duration', '60');
        setVal('wifi-plan-price', '5.00');
        setVal('wifi-plan-rate', '2M/2M');
        setVal('wifi-plan-data', '0');
        setVal('wifi-plan-shared', '1');
        setVal('wifi-plan-desc', '');
    }

    editWifiPlan(planId) {
        const plan = this.db.getWifiPlanById(planId);
        if (!plan) return;
        const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
        setVal('wifi-plan-id', plan.id);
        setVal('wifi-plan-name', plan.name);
        setVal('wifi-plan-duration', plan.durationMinutes);
        setVal('wifi-plan-price', Number(plan.price).toFixed(2));
        setVal('wifi-plan-rate', plan.rateLimitKbps);
        setVal('wifi-plan-data', plan.dataLimitMB);
        setVal('wifi-plan-shared', plan.sharedUsers || 1);
        setVal('wifi-plan-desc', plan.description || '');
        document.getElementById('wifi-plan-name')?.focus();
    }

    async saveWifiPlanForm(event) {
        event.preventDefault();
        const name = (document.getElementById('wifi-plan-name')?.value || '').trim();
        if (!name) { this.showToast('Informe o nome do plano WiFi.', 'warning'); return; }
        const payload = {
            id: document.getElementById('wifi-plan-id')?.value || null,
            name,
            durationMinutes: document.getElementById('wifi-plan-duration')?.value || 60,
            price: document.getElementById('wifi-plan-price')?.value || 0,
            rateLimitKbps: (document.getElementById('wifi-plan-rate')?.value || '2M/2M').trim(),
            dataLimitMB: document.getElementById('wifi-plan-data')?.value || 0,
            sharedUsers: document.getElementById('wifi-plan-shared')?.value || 1,
            description: (document.getElementById('wifi-plan-desc')?.value || '').trim()
        };
        await this.db.saveWifiPlan(payload);
        this.resetWifiPlanForm();
        this.renderWifiMonetization();
        this.updateDatabasePanel();
        this.showToast(payload.id ? 'Plano WiFi atualizado!' : 'Plano WiFi criado com sucesso!');
    }

    async deleteWifiPlan(planId) {
        const plan = this.db.getWifiPlanById(planId);
        if (!plan) return;
        if (!confirm(`Excluir o plano WiFi "${plan.name}"? Os lotes já gerados mantêm o snapshot do plano.`)) return;
        await this.db.deleteWifiPlan(planId);
        this.renderWifiMonetization();
        this.updateDatabasePanel();
        this.showToast('Plano WiFi excluído.');
    }

    async generateWifiBatch() {
        const equipments = this.db.getEquipments();
        const rbId = document.getElementById('wifi-batch-rb')?.value;
        const planId = document.getElementById('wifi-batch-plan')?.value;
        const qty = Math.max(1, Math.min(500, parseInt(document.getElementById('wifi-batch-qty')?.value, 10) || 0));
        const prefix = (document.getElementById('wifi-batch-prefix')?.value || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').substring(0, 6);
        const setupHotspot = Boolean(document.getElementById('wifi-batch-setup-hotspot')?.checked);
        const equipment = equipments.find(e => String(e.id) === String(rbId));
        const plan = this.db.getWifiPlanById(planId);
        if (!equipment) { this.showToast('Selecione a RouterBoard alvo do lote.', 'warning'); return; }
        if (!plan) { this.showToast('Cadastre e selecione um plano WiFi antes de gerar vouchers.', 'warning'); return; }
        if (!qty || qty < 1) { this.showToast('Informe uma quantidade válida de vouchers (1 a 500).', 'warning'); return; }

        const existingCodes = new Set();
        this.db.getVoucherBatches().forEach(b => (b.vouchers || []).forEach(v => existingCodes.add(v.code)));
        const vouchers = [];
        for (let i = 0; i < qty; i++) {
            const code = window.WifiMonetization.generateVoucherCode(prefix, existingCodes);
            existingCodes.add(code);
            vouchers.push({ code, password: window.WifiMonetization.generateVoucherPassword(), sold: false, soldAt: null });
        }
        const batch = {
            id: `LOTE-${Date.now().toString(36).toUpperCase()}`,
            planId: plan.id,
            planName: plan.name,
            planSnapshot: JSON.parse(JSON.stringify(plan)),
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            priceSnapshot: Number(plan.price) || 0,
            prefix,
            setupHotspot,
            createdAt: new Date().toISOString(),
            vouchers
        };
        await this.db.saveVoucherBatch(batch);
        await this.db.addStructuredLog({
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            type: 'SUCCESS',
            step: 'WIFI_VOUCHER_BATCH',
            message: `[MONETIZACAO WIFI] Lote ${batch.id} gerado com ${qty} voucher(s) do plano "${plan.name}" (${this._formatCurrency(batch.priceSnapshot)} cada) para ${equipment.companyAlias}.`
        });
        this.renderWifiMonetization();
        this.updateDatabasePanel();
        this.showToast(`Lote ${batch.id} gerado com ${qty} voucher(s)!`);
    }

    async toggleVoucherSold(batchId, code, sold) {
        await this.db.setVoucherSold(batchId, code, sold);
        this.renderWifiMonetization();
        this.updateDatabasePanel();
        this.showToast(`Voucher ${code} marcado como ${sold ? 'VENDIDO' : 'DISPONÍVEL'}.`, sold ? 'success' : 'info');
    }

    printWifiBatch(batchId) {
        const batch = this.db.getVoucherBatchById(batchId);
        if (!batch) return;
        const equipment = this.db.getEquipmentById(batch.equipmentId) || { companyAlias: batch.equipmentAlias, companyName: '' };
        const plan = this.db.getWifiPlanById(batch.planId) || batch.planSnapshot || { name: batch.planName };
        const html = window.WifiMonetization.buildPrintableVouchersHtml({ equipment, plan, batch });
        const win = window.open('', '_blank', 'width=980,height=720');
        if (!win) { this.showToast('Bloqueador de pop-up impediu abrir a impressão. Permita pop-ups para localhost.', 'warning'); return; }
        win.document.open();
        win.document.write(html);
        win.document.close();
    }

    downloadWifiBatchScript(batchId) {
        const batch = this.db.getVoucherBatchById(batchId);
        if (!batch) return;
        const equipment = this.db.getEquipmentById(batch.equipmentId) || { companyAlias: batch.equipmentAlias, networkInterfaces: [] };
        const plan = this.db.getWifiPlanById(batch.planId) || batch.planSnapshot || { name: batch.planName };
        const script = window.WifiMonetization.buildHotspotScript({ equipment, plan, batch, includeSetup: Boolean(batch.setupHotspot) });
        this._downloadTextFile(`${batch.id.toLowerCase()}_vouchers.rsc`, script, 'text/plain;charset=utf-8');
        this.showToast(`Script ${batch.id.toLowerCase()}_vouchers.rsc baixado!`);
    }

    copyWifiBatchCodes(batchId) {
        const batch = this.db.getVoucherBatchById(batchId);
        if (!batch) return;
        const plan = this.db.getWifiPlanById(batch.planId) || batch.planSnapshot || { name: batch.planName };
        const text = (batch.vouchers || []).map(v => `${v.code} | senha: ${v.password || v.code} | ${plan.name}`).join('\n');
        navigator.clipboard.writeText(text);
        this.showToast(`${(batch.vouchers || []).length} voucher(s) copiados para a área de transferência!`);
    }

    async applyWifiBatchOnline(batchId) {
        const batch = this.db.getVoucherBatchById(batchId);
        if (!batch) return;
        const equipment = this.db.getEquipmentById(batch.equipmentId);
        if (!equipment) { this.showToast('A RouterBoard deste lote não está mais cadastrada.', 'error'); return; }
        const plan = this.db.getWifiPlanById(batch.planId) || batch.planSnapshot || { name: batch.planName };
        if (!confirm(`Aplicar ${batch.vouchers.length} voucher(s) do lote ${batch.id} no Hotspot da RB ${equipment.companyAlias} (${equipment.ip})?`)) return;
        const script = window.WifiMonetization.buildHotspotScript({ equipment, plan, batch, includeSetup: Boolean(batch.setupHotspot) });
        this.showToast(`Aplicando vouchers do lote ${batch.id} em ${equipment.companyAlias}...`, 'info');
        try {
            await this.conn.executeInteractiveCommand(equipment, script);
            await this.db.addStructuredLog({
                equipmentId: equipment.id, equipmentAlias: equipment.companyAlias, type: 'SUCCESS',
                step: 'WIFI_VOUCHERS_APPLIED',
                message: `[MONETIZACAO WIFI] Lote ${batch.id} (${batch.vouchers.length} vouchers) aplicado no Hotspot da RB ${equipment.companyAlias}.`
            });
            this.showToast(`Lote ${batch.id} aplicado com sucesso na RB ${equipment.companyAlias}!`);
            this.updateDashboardStats();
            this.renderLogs();
        } catch (err) {
            await this.db.addStructuredLog({
                equipmentId: equipment.id, equipmentAlias: equipment.companyAlias, type: 'ERROR',
                step: 'WIFI_VOUCHERS_APPLY_ERROR',
                message: `[MONETIZACAO WIFI] Falha ao aplicar lote ${batch.id} em ${equipment.companyAlias}: ${err.message}`
            });
            this.showToast(`Falha ao aplicar vouchers na RB: ${err.message}`, 'error');
        }
    }

    async deleteWifiBatch(batchId) {
        if (!confirm(`Excluir o lote de vouchers ${batchId}? Esta ação remove os códigos do banco local (não remove usuários já aplicados na RB).`)) return;
        await this.db.deleteVoucherBatch(batchId);
        this.renderWifiMonetization();
        this.updateDatabasePanel();
        this.showToast('Lote de vouchers excluído.');
    }

    // =========================================================================
    // FILTRO DE CONTEÚDO (DNS FIREWALL OPEN SOURCE)
    // =========================================================================
    async loadContentFilterSources() {
        const container = document.getElementById('cf-sources-list');
        if (container && !this.cfSourcesLoaded) {
            container.innerHTML = '<div class="md:col-span-2 text-xs text-gray-400 py-4 text-center"><i class="fa-solid fa-spinner fa-spin mr-1"></i> Carregando fontes open-source...</div>';
        }
        try {
            const res = await fetch('/api/content-filter/sources');
            const data = await res.json();
            if (!data.ok) throw new Error(data.error || 'Falha ao carregar fontes.');
            this.cfSources = data.sources || [];
            if (!Array.isArray(this.cfSelectedSourceIds)) {
                this.cfSelectedSourceIds = this.cfSources.map(s => s.id);
            } else {
                this.cfSelectedSourceIds = this.cfSelectedSourceIds.filter(id => this.cfSources.some(s => s.id === id));
                if (this.cfSelectedSourceIds.length === 0) this.cfSelectedSourceIds = this.cfSources.map(s => s.id);
            }
            this.cfSourcesLoaded = true;
            this.renderContentFilter();
        } catch (err) {
            this.cfSourcesLoaded = false;
            if (container) {
                container.innerHTML = `<div class="md:col-span-2 bg-red-950/40 border border-red-500/40 rounded-lg p-3 text-xs text-red-200"><strong>Erro ao carregar fontes:</strong> ${this._escapeHtml(err.message)}. Verifique se o servidor foi reiniciado (node server.js). <button onclick="appUI.loadContentFilterSources()" class="underline font-semibold ml-1 cursor-pointer">Tentar novamente</button></div>`;
            }
        }
    }

    onCfSourceChanged() {
        this.cfSelectedSourceIds = Array.from(document.querySelectorAll('.cf-source-cb:checked')).map(cb => cb.value);
    }

    getSelectedCfSourceIds() {
        const domChecked = Array.from(document.querySelectorAll('.cf-source-cb:checked')).map(cb => cb.value);
        if (document.querySelector('.cf-source-cb')) return domChecked;
        if (Array.isArray(this.cfSelectedSourceIds) && this.cfSelectedSourceIds.length > 0) return this.cfSelectedSourceIds;
        return (this.cfSources || []).map(s => s.id);
    }

    renderContentFilter() {
        const esc = (v) => this._escapeHtml(v);
        const sourcesEl = document.getElementById('cf-sources-list');
        const devicesEl = document.getElementById('cf-devices-list');
        const selectedIds = this.getSelectedCfSourceIds();

        if (sourcesEl) {
            if (!this.cfSourcesLoaded) {
                if (!sourcesEl.innerHTML.trim()) sourcesEl.innerHTML = '<div class="md:col-span-2 text-xs text-gray-400 py-4 text-center">Carregando fontes...</div>';
            } else if (!this.cfSources || this.cfSources.length === 0) {
                sourcesEl.innerHTML = '<div class="md:col-span-2 text-xs text-gray-500">Nenhuma fonte disponível.</div>';
            } else {
                sourcesEl.innerHTML = this.cfSources.map(src => {
                    const checked = selectedIds.includes(src.id);
                    const countLabel = src.cached ? `${Number(src.cachedCount || 0).toLocaleString('pt-BR')} domínio(s) em cache` : 'Ainda não sincronizada';
                    const syncLabel = src.lastSync ? `Última sync: ${new Date(src.lastSync).toLocaleString('pt-BR')}` : 'Nunca sincronizada';
                    return `
                        <div class="bg-gray-900/60 border ${checked ? 'border-blue-500/50' : 'border-gray-700'} rounded-xl p-3.5 space-y-2 text-xs">
                            <div class="flex items-start justify-between gap-2">
                                <label class="flex items-start gap-2 cursor-pointer min-w-0">
                                    <input type="checkbox" class="cf-source-cb mt-0.5 rounded bg-gray-900 border-gray-700 text-blue-600" value="${esc(src.id)}" ${checked ? 'checked' : ''} onchange="appUI.onCfSourceChanged()">
                                    <span class="min-w-0">
                                        <strong class="text-white block">${esc(src.name)}</strong>
                                        <span class="text-[10px] text-gray-400 block">${esc(src.description || '')}</span>
                                    </span>
                                </label>
                                <a href="${esc(src.homepage || src.url)}" target="_blank" rel="noopener" class="text-[10px] text-blue-400 hover:underline shrink-0">Fonte</a>
                            </div>
                            <div class="flex flex-wrap gap-1.5 text-[10px]">
                                <span class="px-2 py-0.5 rounded-full ${src.cached ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30' : 'bg-gray-700/60 text-gray-400 border border-gray-600'}">${esc(countLabel)}</span>
                                <span class="px-2 py-0.5 rounded-full bg-gray-700/60 text-gray-300 border border-gray-600">Licença: ${esc(src.license || 'Ver projeto')}</span>
                            </div>
                            <div class="text-[10px] text-gray-500">${esc(syncLabel)}</div>
                            ${src.lastError ? `<div class="text-[10px] text-red-400 break-words">Último erro: ${esc(src.lastError)}</div>` : ''}
                        </div>
                    `;
                }).join('');
            }
        }

        if (devicesEl) {
            const equipments = this.db.getEquipments();
            if (equipments.length === 0) {
                devicesEl.innerHTML = '<div class="text-xs text-gray-500 py-4 text-center">Nenhuma RouterBoard cadastrada.</div>';
            } else {
                const maxSel = document.getElementById('cf-max-domains');
                devicesEl.innerHTML = equipments.map(eq => {
                    const cfg = (eq.contentFilter && typeof eq.contentFilter === 'object') ? eq.contentFilter : {};
                    const enabled = Boolean(cfg.enabled);
                    const appliedInfo = cfg.appliedAt
                        ? `${cfg.status === 'removed' ? 'Removido' : 'Aplicado'} em ${new Date(cfg.appliedAt).toLocaleString('pt-BR')}${cfg.appliedCount ? ` • ${cfg.appliedCount} domínio(s)` : ''}`
                        : (enabled ? 'Marcado para filtro — ainda não aplicado' : 'Sem filtro de conteúdo');
                    return `
                        <div class="bg-gray-900/60 border ${enabled ? 'border-emerald-500/40' : 'border-gray-700'} rounded-xl p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                            <div class="min-w-0 space-y-1">
                                <div class="flex flex-wrap items-center gap-2">
                                    <strong class="text-white text-sm">${esc(eq.companyAlias)}</strong>
                                    <span class="text-[11px] text-gray-400 font-mono">${esc(eq.ip)}</span>
                                    <span class="px-2 py-0.5 rounded-full text-[10px] font-bold ${enabled ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30' : 'bg-gray-700/60 text-gray-400 border border-gray-600'}">${enabled ? 'Filtro habilitado' : 'Filtro desativado'}</span>
                                </div>
                                <div class="text-[11px] text-gray-400">${esc(appliedInfo)}</div>
                            </div>
                            <div class="flex flex-wrap items-center gap-2 shrink-0">
                                <label class="flex items-center gap-1.5 text-[11px] text-gray-300 bg-gray-800 border border-gray-700 rounded-lg px-2.5 py-2 cursor-pointer">
                                    <input type="checkbox" class="cf-device-cb rounded bg-gray-900 border-gray-700 text-emerald-600" data-eq-id="${eq.id}" ${enabled ? 'checked' : ''} onchange="appUI.toggleContentFilterForEquipment(${eq.id}, this.checked)">
                                    <span>Usar filtro nesta RB</span>
                                </label>
                                <button onclick="appUI.applyContentFilterOnRb(${eq.id}, true)" class="bg-emerald-600 hover:bg-emerald-500 text-white px-3 py-2 rounded-lg text-[11px] font-bold cursor-pointer"><i class="fa-solid fa-cloud-arrow-up mr-1"></i>Aplicar Online</button>
                                <button onclick="appUI.applyContentFilterOnRb(${eq.id}, false)" class="bg-red-600/20 hover:bg-red-600/40 text-red-300 border border-red-500/30 px-3 py-2 rounded-lg text-[11px] font-semibold cursor-pointer"><i class="fa-solid fa-eraser mr-1"></i>Remover</button>
                                <button onclick="appUI.exportContentFilterScript(${eq.id})" class="bg-sky-600/20 hover:bg-sky-600/40 text-sky-300 border border-sky-500/40 px-3 py-2 rounded-lg text-[11px] font-semibold cursor-pointer"><i class="fa-solid fa-file-code mr-1"></i>Baixar .RSC</button>
                            </div>
                        </div>
                    `;
                }).join('');
            }
        }
    }

    async syncContentFilterSources() {
        const btn = document.getElementById('cf-sync-btn');
        const sourceIds = this.getSelectedCfSourceIds();
        if (sourceIds.length === 0) { this.showToast('Selecione pelo menos uma fonte open-source para sincronizar.', 'warning'); return; }
        const originalHtml = btn ? btn.innerHTML : '';
        if (btn) { btn.disabled = true; btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin mr-1"></i> Sincronizando listas...'; }
        this.showToast('Baixando e processando listas open-source...', 'info');
        try {
            const res = await this._postJsonSafe('/api/content-filter/sync', { sourceIds });
            if (!res.ok && !res.results) throw new Error(res.error || 'Falha ao sincronizar listas.');
            const okResults = (res.results || []).filter(r => r.ok);
            const failResults = (res.results || []).filter(r => !r.ok);
            this.cfSources = res.sources || this.cfSources;
            await this.db.addStructuredLog({
                equipmentId: 'CONTENT_FILTER', equipmentAlias: 'FILTRO_CONTEUDO', type: failResults.length ? 'WARNING' : 'SUCCESS',
                step: 'CF_SYNC_LISTS',
                message: `[FILTRO CONTEUDO] Sincronização concluída: ${okResults.map(r => `${r.name} (${r.count})`).join(', ') || 'nenhuma'}${failResults.length ? ` | Falhas: ${failResults.map(r => `${r.name}: ${r.error}`).join('; ')}` : ''}`
            });
            this.renderContentFilter();
            this.showToast(okResults.length > 0 ? `Listas sincronizadas: ${okResults.map(r => `${r.name.split(' ')[0]} (${r.count})`).join(', ')}${failResults.length ? ` • ${failResults.length} falha(s)` : ''}` : 'Nenhuma lista sincronizada. Verifique a conexão com a internet.', okResults.length > 0 ? 'success' : 'error');
            this.renderLogs();
        } catch (err) {
            this.showToast(`Erro ao sincronizar listas: ${err.message}`, 'error');
        } finally {
            if (btn) { btn.disabled = false; btn.innerHTML = originalHtml; }
        }
    }

    async toggleContentFilterForEquipment(equipmentId, enabled) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;
        const cfg = (eq.contentFilter && typeof eq.contentFilter === 'object') ? eq.contentFilter : {};
        const maxDomains = Number(document.getElementById('cf-max-domains')?.value || 500);
        const updatedCfg = {
            ...cfg,
            enabled: Boolean(enabled),
            sourceIds: this.getSelectedCfSourceIds(),
            maxDomains,
            updatedAt: new Date().toISOString()
        };
        await this.db.saveEquipment({ ...eq, contentFilter: updatedCfg });
        this.renderContentFilter();
        this.updateDatabasePanel();
        this.showToast(enabled ? `Filtro de conteúdo habilitado no cadastro de ${eq.companyAlias}. Clique em "Aplicar Online" ou baixe o .RSC.` : `Filtro de conteúdo desabilitado no cadastro de ${eq.companyAlias}.`);
    }

    async applyContentFilterOnRb(equipmentId, enabled = true) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;
        const sourceIds = this.getSelectedCfSourceIds();
        const maxDomains = Number(document.getElementById('cf-max-domains')?.value || 500);
        if (enabled && sourceIds.length === 0) {
            this.showToast('Selecione pelo menos uma fonte open-source antes de aplicar o filtro.', 'warning');
            return;
        }
        if (enabled && !confirm(`Aplicar filtro de conteúdo DNS na RB ${eq.companyAlias} (${eq.ip})? As entradas RBM_CF existentes serão substituídas (até ${maxDomains} domínios).`)) return;
        if (!enabled && !confirm(`Remover todas as entradas de filtro RBM_CF da RB ${eq.companyAlias} (${eq.ip})?`)) return;
        this.showToast(enabled ? `Aplicando filtro de conteúdo em ${eq.companyAlias}... (pode levar alguns segundos)` : `Removendo filtro de conteúdo de ${eq.companyAlias}...`, 'info');
        try {
            const res = await this._postJsonSafe('/api/content-filter/apply', {
                ip: eq.ip,
                mac: eq.mac,
                port: Number(eq.apiPort) || 8728,
                username: eq.username || 'admin',
                password: eq.password || '',
                alias: eq.companyAlias,
                equipment: eq,
                enabled,
                sourceIds,
                maxDomains
            });
            if (!res.ok) throw new Error(res.error || 'Falha ao aplicar filtro na RB.');
            const updatedCfg = {
                ...(eq.contentFilter || {}),
                enabled: Boolean(enabled),
                sourceIds,
                maxDomains,
                status: enabled ? 'applied' : 'removed',
                appliedAt: new Date().toISOString(),
                appliedCount: enabled ? (res.verifiedCount !== undefined ? res.verifiedCount : res.appliedCount) : 0,
                lastMessage: res.message || ''
            };
            await this.db.saveEquipment({ ...eq, contentFilter: updatedCfg });
            await this.db.addStructuredLog({
                equipmentId: eq.id, equipmentAlias: eq.companyAlias, type: 'SUCCESS', step: 'CF_APPLY_RB',
                message: `[FILTRO CONTEUDO] ${res.message || 'Operação concluída.'}`
            });
            this.renderContentFilter();
            this.updateDatabasePanel();
            this.showToast(res.message || (enabled ? 'Filtro de conteúdo aplicado!' : 'Filtro de conteúdo removido!'));
            this.renderLogs();
        } catch (err) {
            await this.db.addStructuredLog({
                equipmentId: eq.id, equipmentAlias: eq.companyAlias, type: 'ERROR', step: 'CF_APPLY_ERROR',
                message: `[FILTRO CONTEUDO] Falha em ${eq.companyAlias}: ${err.message}`
            });
            this.showToast(`Falha no filtro de conteúdo: ${err.message}`, 'error');
            this.renderLogs();
        }
    }

    async exportContentFilterScript(equipmentId) {
        const eq = this.db.getEquipmentById(equipmentId);
        if (!eq) return;
        const checkbox = document.querySelector(`.cf-device-cb[data-eq-id="${equipmentId}"]`);
        const enabled = checkbox ? Boolean(checkbox.checked) : Boolean(eq.contentFilter && eq.contentFilter.enabled);
        const sourceIds = this.getSelectedCfSourceIds();
        const maxDomains = Number(document.getElementById('cf-max-domains')?.value || 500);
        if (enabled && sourceIds.length === 0) { this.showToast('Selecione pelo menos uma fonte open-source para exportar o filtro.', 'warning'); return; }
        try {
            const res = await this._postJsonSafe('/api/content-filter/export', {
                alias: eq.companyAlias,
                equipment: eq,
                enabled,
                sourceIds,
                maxDomains
            });
            if (!res.ok) throw new Error(res.error || 'Falha ao gerar script.');
            this._downloadTextFile(res.scriptFileName, res.scriptContent, 'text/plain;charset=utf-8');
            const cfg = { ...(eq.contentFilter || {}), enabled, sourceIds, maxDomains, exportedAt: new Date().toISOString(), exportedFile: res.scriptFileName };
            await this.db.saveEquipment({ ...eq, contentFilter: cfg });
            await this.db.addStructuredLog({
                equipmentId: eq.id, equipmentAlias: eq.companyAlias, type: 'SUCCESS', step: 'CF_EXPORT_RSC',
                message: `[FILTRO CONTEUDO] Script ${res.scriptFileName} gerado (${enabled ? `${res.domainCount} domínio(s)` : 'modo remoção'}) e salvo em data/scripts.`
            });
            this.renderContentFilter();
            this.updateDatabasePanel();
            this.showToast(`Script ${res.scriptFileName} baixado (${enabled ? `${res.domainCount} domínios` : 'remoção de filtro'})!`);
            this.renderLogs();
        } catch (err) {
            this.showToast(`Erro ao exportar filtro: ${err.message}`, 'error');
        }
    }

    showToast(message, type = 'success') {
        const toast = document.getElementById('toast');
        const msgEl = document.getElementById('toast-message');
        if (!toast || !msgEl) return;
        const palette = {
            success: { bg: 'bg-emerald-600', icon: 'fa-solid fa-circle-check' },
            error: { bg: 'bg-red-600', icon: 'fa-solid fa-circle-xmark' },
            warning: { bg: 'bg-amber-600', icon: 'fa-solid fa-triangle-exclamation' },
            info: { bg: 'bg-blue-600', icon: 'fa-solid fa-circle-info' }
        };
        const style = palette[type] || palette.success;
        toast.classList.remove('bg-emerald-600', 'bg-red-600', 'bg-amber-600', 'bg-blue-600');
        toast.classList.add(style.bg);
        const iconEl = toast.querySelector('i');
        if (iconEl) iconEl.className = style.icon;
        msgEl.innerText = message;
        toast.classList.remove('translate-y-20', 'opacity-0');
        clearTimeout(this._toastTimer);
        this._toastTimer = setTimeout(() => {
            toast.classList.add('translate-y-20', 'opacity-0');
        }, 3200);
    }
}

window.UIComponents = UIComponents;
