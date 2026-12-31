/**
 * @fileoverview Módulo 3: Motor de Conectividade Direta RouterOS (100% Produção Real em Hardware MikroTik).
 * Toda comunicação ocorre exclusivamente via API Binária (8728/8729) e REST (v7) contra a RB física.
 * Nenhuma simulação ou resposta fictícia é permitida.
 */

class ConnectionEngine {
    constructor(dbManager) {
        this.db = dbManager;
        this.activeSession = null;
    }

    _requireBackend() {
        if (!this.db.backendAvailable) {
            throw new Error('Servidor de comunicação RouterOS (node server.js) não está ativo. Execute "node server.js" e acesse http://localhost:3000.');
        }
    }

    /**
     * Descobre RouterBoards MikroTik conectadas fisicamente na rede local (ARP + OUI MikroTik + Portas 8728/8291).
     */
    async discoverLocalNetworkRbs() {
        this._requireBackend();
        const res = await fetch('/api/routeros/discover', { method: 'POST' });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Falha na varredura da rede local.');
        return data.devices || [];
    }

    /**
     * Realiza diagnóstico real de rede e autenticação na RB física (Portas 8728, 8729, 8291, 80, 22 + Login API).
     */
    async diagnoseRealRb(equipment, customCreds = null) {
        this._requireBackend();
        const ip = (customCreds && customCreds.ip) ? customCreds.ip : equipment.ip;
        const mac = (customCreds && customCreds.mac) ? customCreds.mac : (equipment.mac || '');
        const username = (customCreds && customCreds.username) ? customCreds.username : (equipment.username || 'admin');
        const password = (customCreds && customCreds.password !== undefined) ? customCreds.password : (equipment.password || '');
        const apiPort = Number(equipment.apiPort) || 8728;

        const res = await fetch('/api/routeros/diagnose', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                ip,
                mac,
                username,
                password,
                apiPort,
                targetIpCidr: equipment.bridgeLanIp || '192.168.88.1/24'
            })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Erro ao diagnosticar RB.');

        if (data.report.apiAuthSuccess && data.report.ip && data.report.ip !== '0.0.0.0' && equipment.ip === '0.0.0.0') {
            await this.db.saveEquipment({
                ...equipment,
                ip: data.report.ip,
                mac: data.report.mac || equipment.mac,
                model: data.report.deviceInfo?.boardName || equipment.model,
                routerOsVersion: data.report.deviceInfo?.version || equipment.routerOsVersion
            });
        }

        await this.db.addStructuredLog({
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            type: data.report.apiAuthSuccess ? 'SUCCESS' : (data.report.reachable ? 'WARNING' : 'ERROR'),
            step: 'DIAGNOSTICO_HARDWARE',
            message: data.report.apiAuthSuccess
                ? `[RB FÍSICA AUTENTICADA] ${data.report.ip} (MAC: ${data.report.mac || mac}) via ${data.report.authMethod} — Identity: ${data.report.deviceInfo.identity} | RouterOS: ${data.report.deviceInfo.version} | Board: ${data.report.deviceInfo.boardName}`
                : (data.report.reachable
                    ? `[FALHA AUTH API] Host ${data.report.ip || ip} (${data.report.mac || mac}) responde nas portas [${data.report.openPorts.join(', ')}], mas falhou ao autenticar: ${data.report.authError || 'Credencial inválida ou API 8728 desativada'}`
                    : `[RB INACESSÍVEL] O endereço IP ${ip} / MAC ${mac} não respondeu na rede. Verifique o cabo Ethernet.`)
        });

        return data.report;
    }

    /**
     * Inicia o executável WinBox diretamente pelo processo nativo do sistema (sem arquivo .bat).
     */
    async launchNativeWinboxDirect(equipment, useMacAddress = false) {
        this._requireBackend();
        const target = useMacAddress ? equipment.mac : equipment.ip;

        const res = await fetch('/api/routeros/winbox', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                target,
                username: equipment.username || 'admin',
                password: equipment.password || ''
            })
        });
        const data = await res.json();

        await this.db.addStructuredLog({
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            type: data.launched ? 'SUCCESS' : 'WARNING',
            step: 'WINBOX_DIRETO',
            message: data.launched
                ? `WinBox nativo iniciado diretamente para ${target} (${data.binaryPath}).`
                : data.reason
        });

        return data;
    }

    /**
     * Conecta-se diretamente à RB física via API RouterOS (8728/8729).
     * Se a conexão ou autenticação falhar, lança erro real imediatamente.
     */
    async connectDirect(equipment, customCredentials = null) {
        this._requireBackend();
        const targetIp = (customCredentials && customCredentials.ip) ? customCredentials.ip : equipment.ip;
        const targetUser = (customCredentials && customCredentials.username) ? customCredentials.username : (equipment.username || 'admin');
        const targetPass = (customCredentials && customCredentials.password !== undefined) ? customCredentials.password : (equipment.password || '');
        const targetPort = Number(equipment.apiPort) || 8728;

        await this.db.addStructuredLog({
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            type: 'INFO',
            step: 'CONEXAO_DIRETA_API',
            message: `Conectando à RB física ${targetIp}:${targetPort} (usuário: ${targetUser})...`
        });

        const res = await fetch('/api/routeros/connect', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                ip: targetIp,
                mac: equipment.mac,
                port: targetPort,
                username: targetUser,
                password: targetPass,
                targetIpCidr: equipment.bridgeLanIp || '192.168.88.1/24',
                launchWinboxIfInstalled: false
            })
        });

        const data = await res.json();

        if (!data.ok || !data.apiAuthSuccess) {
            const errMsg = data.error || `Falha ao conectar/autenticar na RB ${targetIp} (MAC: ${equipment.mac}):${targetPort}.`;
            await this.db.addStructuredLog({
                equipmentId: equipment.id,
                equipmentAlias: equipment.companyAlias,
                type: 'ERROR',
                step: 'CONEXAO_DIRETA_API',
                message: `[ERRO DE CONEXÃO REAL] ${errMsg}`
            });
            throw new Error(errMsg);
        }

        const resolvedHost = (data.resolvedIp && data.resolvedIp !== '0.0.0.0') ? data.resolvedIp : targetIp;

        this.activeSession = {
            sessionId: 'ROS-' + Date.now(),
            equipmentId: equipment.id,
            companyAlias: equipment.companyAlias,
            ip: resolvedHost,
            port: targetPort,
            mac: data.activeMac || equipment.mac,
            bootstrappedViaMac: Boolean(data.bootstrappedViaMac),
            username: targetUser,
            transportMode: data.mode,
            deviceInfo: data.deviceInfo,
            openPorts: data.openPorts || [],
            connectedAt: new Date().toLocaleString('pt-BR')
        };

        await this.db.addStructuredLog({
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            type: 'SUCCESS',
            step: 'CONEXAO_DIRETA_API',
            message: `[CONECTADO À RB FÍSICA] Identity: ${data.deviceInfo?.identity} (${resolvedHost} • MAC: ${this.activeSession.mac}) via ${data.mode} — RouterOS ${data.deviceInfo?.version} (${data.deviceInfo?.boardName}).`
        });

        return this.activeSession;
    }

    /**
     * Executa comando CLI interativo diretamente na RB física via API 8728 (com fallback Camada 2 por MAC).
     */
    async executeInteractiveCommand(equipment, rawCommand) {
        this._requireBackend();
        const cmd = (rawCommand || '').trim();
        if (!cmd) return '';

        const res = await fetch('/api/routeros/exec', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                ip: equipment.ip,
                mac: equipment.mac || '',
                port: Number(equipment.apiPort) || 8728,
                username: equipment.username || 'admin',
                password: equipment.password || '',
                command: cmd
            })
        });

        const data = await res.json();
        if (!data.ok) {
            throw new Error(data.error || `Erro ao executar comando na RB ${equipment.ip}`);
        }
        return data.liveOutput;
    }

    /**
     * Executa o provisionamento real das 8 Etapas diretamente na RouterBoard física (por IP ou por MAC).
     */
    async executeProvisioningByStages(equipment, connectionParams, onStageProgress) {
        this._requireBackend();

        let accessIp = (connectionParams.accessIp || equipment.ip).trim();
        const currentPassword = connectionParams.currentPassword !== undefined ? connectionParams.currentPassword : (equipment.password || '');
        const resetMode = connectionParams.resetMode || 'LIVE_SAFE';
        const bridgeLanIp = (connectionParams.bridgeLanIp || equipment.bridgeLanIp || '192.168.1.1/24').trim();
        const vlan20ClienteIp = (connectionParams.vlan20ClienteIp || equipment.vlan20ClienteIp || '172.16.0.1/22').trim();

        // 1. Testa a conexão e autenticação com a RB física (ou realiza Bootstrap por MAC se estiver resetada sem IP)
        const session = await this.connectDirect(equipment, {
            ip: accessIp,
            username: equipment.username || 'admin',
            password: currentPassword
        });

        if (session.ip && session.ip !== '0.0.0.0') {
            accessIp = session.ip;
        }

        // 2. REGRA CRÍTICA (passo_a_passo_config_rb.md Linha 1):
        // Gerar senhas seguras para 'admin' e 'Lansoft', salvar no arquivo TXT/Banco e exibir no log ANTES de enviar para a RB.
        const newAdminPassword = this.db.generateStandardPassword(equipment.companyAlias, 'Adm');
        const newLansoftPassword = this.db.generateStandardPassword(equipment.companyAlias, 'Ls');

        const credRecord = await this.db.registerGeneratedCredentialsBeforeApply(
            equipment.id,
            equipment.companyAlias,
            accessIp,
            newAdminPassword,
            newLansoftPassword
        );

        if (onStageProgress) {
            onStageProgress({
                phase: 'PRE_CREDENTIALS_SAVED',
                credRecord,
                deviceInfo: session.deviceInfo,
                message: `[SEGURANÇA] Senhas geradas e gravadas em data/senhas_provisionadas.txt e SQLite ANTES do envio à RB -> admin: ${newAdminPassword} | Lansoft: ${newLansoftPassword}`
            });
        }

        // Prepara os dados do equipamento atualizados para o gerador e provisionador
        const baseInterfaces = Array.isArray(equipment.networkInterfaces)
            ? JSON.parse(JSON.stringify(equipment.networkInterfaces))
            : window.DatabaseManager.normalizeNetworkInterfaces(equipment);

        const firstBridgeItem = baseInterfaces.find(i => i.type === 'bridge');
        if (firstBridgeItem && connectionParams.bridgeLanIp) {
            firstBridgeItem.ip = bridgeLanIp;
        }
        const vlan30Item = baseInterfaces.find(i => i.type === 'vlan' && (String(i.vlanId) === '30' || (i.name || '').toLowerCase().includes('cliente')));
        if (vlan30Item && connectionParams.vlan20ClienteIp) {
            vlan30Item.ip = vlan20ClienteIp;
        }

        const workingEquipment = {
            ...equipment,
            networkInterfaces: baseInterfaces,
            bridgeLanIp,
            vlan20ClienteIp
        };

        const plan = window.RouterOSGenerator.generateProvisioningPlan(workingEquipment, {
            adminPassword: newAdminPassword,
            lansoftPassword: newLansoftPassword
        }, {
            allRoutines: this.db.getAutomationRoutines()
        });

        let activeRbPassword = currentPassword;
        const maxStageAttempts = 3;

        // 3. Executa cada uma das 8 etapas diretamente na RB física via API Binária 8728
        // com Retries Automáticos e suporte a Pausa Interativa (Botão "Validar Etapa na RB e Prosseguir")
        for (let i = 0; i < plan.stages.length; i++) {
            const stage = plan.stages[i];

            if (onStageProgress) {
                onStageProgress({
                    phase: 'STAGE_START',
                    stageIndex: i,
                    totalStages: plan.stages.length,
                    stage
                });
            }

            let stageResult = null;
            let stageCompleted = false;

            while (!stageCompleted) {
                let lastErrorStr = '';

                // Realiza até 3 tentativas automáticas com intervalo de convergência de 2.2s
                for (let attempt = 1; attempt <= maxStageAttempts; attempt++) {
                    if (attempt > 1 && onStageProgress) {
                        onStageProgress({
                            phase: 'STAGE_RETRY',
                            stageIndex: i,
                            totalStages: plan.stages.length,
                            stage,
                            attempt,
                            maxAttempts: maxStageAttempts,
                            lastError: lastErrorStr
                        });
                        await new Promise(r => setTimeout(r, 2200));
                    }

                    try {
                        const res = await fetch('/api/routeros/provision-stage', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                ip: accessIp,
                                mac: session.mac || equipment.mac || '',
                                port: session.port || 8728,
                                username: equipment.username || 'admin',
                                password: activeRbPassword,
                                fallbackPasswords: [currentPassword, newAdminPassword, equipment.password || '', ''],
                                alias: equipment.companyAlias,
                                stepNumber: stage.stepNumber,
                                commands: stage.commands,
                                equipment: workingEquipment,
                                allRoutines: this.db.getAutomationRoutines(),
                                adminPassword: newAdminPassword,
                                lansoftPassword: newLansoftPassword,
                                resetMode,
                                fullRscScript: plan.fullScript
                            })
                        });
                        stageResult = await res.json();
                    } catch (netErr) {
                        stageResult = { ok: false, error: netErr.message };
                    }

                    if (stageResult && stageResult.ok) {
                        stageCompleted = true;
                        break;
                    }
                    lastErrorStr = (stageResult && stageResult.error) ? stageResult.error : 'Sem resposta da RB';
                }

                // Se após as 3 tentativas automáticas ainda houve falha, pausa e oferece ao usuário os botões:
                // 1) "Validar Etapa na RB e Prosseguir" (verifica se a etapa foi concluída na RB e continua)
                // 2) "Tentar Etapa Novamente" (executa mais uma rodada de tentativas)
                if (!stageCompleted) {
                    if (typeof connectionParams.onStagePausedForDecision === 'function') {
                        const userAction = await connectionParams.onStagePausedForDecision({
                            stageIndex: i,
                            totalStages: plan.stages.length,
                            stage,
                            accessIp,
                            mac: session.mac || equipment.mac || '',
                            activeRbPassword,
                            fallbackPasswords: [currentPassword, newAdminPassword, equipment.password || '', ''],
                            workingEquipment,
                            lastError: lastErrorStr
                        });

                        if (userAction && userAction.action === 'PROCEED_VERIFIED') {
                            stageResult = {
                                ok: true,
                                message: userAction.verifiedMessage || `[VALIDADO NA RB PELO BOTÃO PROSSEGUIR] Etapa ${stage.stepNumber} verificada e confirmada.`
                            };
                            stageCompleted = true;
                        } else if (userAction && userAction.action === 'RETRY_STAGE') {
                            // Volta ao início do while(!stageCompleted) para tentar novamente
                            continue;
                        } else {
                            const failMsg = `Falha na RB (${accessIp}) durante a Etapa ${stage.stepNumber} (${stage.code}): ${lastErrorStr}`;
                            await this.db.addStructuredLog({
                                equipmentId: equipment.id,
                                equipmentAlias: equipment.companyAlias,
                                type: 'ERROR',
                                step: stage.code,
                                message: failMsg
                            });
                            throw new Error(failMsg);
                        }
                    } else {
                        const failMsg = `Falha na RB (${accessIp}) durante a Etapa ${stage.stepNumber} (${stage.code}): ${lastErrorStr}`;
                        await this.db.addStructuredLog({
                            equipmentId: equipment.id,
                            equipmentAlias: equipment.companyAlias,
                            type: 'ERROR',
                            step: stage.code,
                            message: failMsg
                        });
                        throw new Error(failMsg);
                    }
                }
            }

            // Assim que a Etapa 1 altera a senha na RB real, atualiza a senha no banco local e na sessão para as Etapas 2..8
            if (stage.stepNumber === 1 && !stageResult.rebootTriggered) {
                activeRbPassword = newAdminPassword;
                await this.db.saveEquipment({
                    ...workingEquipment,
                    ip: accessIp,
                    password: newAdminPassword,
                    lansoftPassword: newLansoftPassword,
                    routerOsVersion: session.deviceInfo?.version || workingEquipment.routerOsVersion,
                    model: session.deviceInfo?.boardName || workingEquipment.model
                });
            }

            await this.db.addStructuredLog({
                equipmentId: equipment.id,
                equipmentAlias: equipment.companyAlias,
                type: 'SUCCESS',
                step: stage.code,
                message: `[ETAPA ${stage.stepNumber}/8 APLICADA NA RB ${accessIp}] ${stageResult.message}`
            });

            if (onStageProgress) {
                onStageProgress({
                    phase: 'STAGE_DONE',
                    stageIndex: i,
                    totalStages: plan.stages.length,
                    stage,
                    hardwareMessage: stageResult.message
                });
            }

            if (stageResult.rebootTriggered) {
                break;
            }
        }

        // Verifica se o novo IP da Bridge_LAN já está acessível a partir da placa de rede do técnico;
        // caso o técnico ainda esteja na sub-rede antiga (ex: 192.168.88.x), mantém o IP acessível para não quebrar a auditoria imediata.
        const newGatewayIp = plan.bridgeLanDetails.gatewayIp;
        let finalReachableIp = accessIp;
        if (newGatewayIp !== accessIp) {
            try {
                const probeNew = await this.diagnoseRealRb(workingEquipment, {
                    ip: newGatewayIp,
                    username: equipment.username || 'admin',
                    password: newAdminPassword
                });
                if (probeNew && probeNew.apiAuthSuccess) {
                    finalReachableIp = newGatewayIp;
                }
            } catch (_) {
                finalReachableIp = accessIp;
            }
        }

        const updatedEquipment = await this.db.saveEquipment({
            ...workingEquipment,
            ip: finalReachableIp,
            isNew: false,
            password: newAdminPassword,
            lansoftPassword: newLansoftPassword,
            routerOsVersion: session.deviceInfo?.version || workingEquipment.routerOsVersion,
            model: session.deviceInfo?.boardName || workingEquipment.model,
            lastAuditAt: new Date().toISOString()
        });

        await this.db.addStructuredLog({
            equipmentId: updatedEquipment.id,
            equipmentAlias: updatedEquipment.companyAlias,
            type: 'SUCCESS',
            step: 'PROVISIONAMENTO_FINALIZADO',
            message: `Provisionamento concluído na RB física ${updatedEquipment.companyAlias} (${ updatedEquipment.model || 'MikroTik' }). IP de Gerência Ativo: ${finalReachableIp} | IP Bridge_LAN configurado: ${plan.bridgeLanDetails.cidr}.`
        });

        return {
            equipment: updatedEquipment,
            plan,
            credentials: credRecord
        };
    }

    /**
     * CENÁRIO 3: Executa APENAS as configurações específicas/incrementais selecionadas (ex: troca de provedor WAN,
     * nova regra de Firewall/NAT, nova VLAN/Bridge, nova rota ou VPN) na RB física sem refazer o que já existe
     * e sem alterar as senhas atuais do equipamento em produção.
     */
    async executeSelectiveProvisioning(equipment, connectionParams, onProgress) {
        this._requireBackend();

        let accessIp = (connectionParams.accessIp || equipment.ip).trim();
        const currentPassword = connectionParams.currentPassword !== undefined
            ? connectionParams.currentPassword
            : (equipment.password || '');
        const selectedItemIds = Array.isArray(connectionParams.selectedItemIds)
            ? connectionParams.selectedItemIds
            : [];

        const session = await this.connectDirect(equipment, {
            ip: accessIp,
            username: equipment.username || 'admin',
            password: currentPassword
        });

        if (session.ip && session.ip !== '0.0.0.0') {
            accessIp = session.ip;
        }

        if (onProgress) {
            onProgress({
                phase: 'SELECTIVE_START',
                deviceInfo: session.deviceInfo,
                selectedCount: selectedItemIds.length,
                message: `Sessão autenticada em ${accessIp}. Aplicando apenas os ${selectedItemIds.length} item(ns) selecionados sem alterar as demais configurações da RB...`
            });
        }

        const res = await fetch('/api/routeros/provision-stage', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                subAction: 'SELECTIVE_APPLY',
                ip: accessIp,
                mac: session.mac || equipment.mac || '',
                port: session.port || 8728,
                username: equipment.username || 'admin',
                password: currentPassword,
                fallbackPasswords: [currentPassword, equipment.password || '', ''],
                equipment,
                selectedItemIds,
                allRoutines: this.db.getAutomationRoutines()
            })
        });

        const data = await res.json();
        if (!data.ok) {
            const failMsg = `Falha na aplicação seletiva na RB (${accessIp}): ${data.error}`;
            await this.db.addStructuredLog({
                equipmentId: equipment.id,
                equipmentAlias: equipment.companyAlias,
                type: 'ERROR',
                step: 'PROVISIONAMENTO_SELETIVO_ERRO',
                message: failMsg
            });
            throw new Error(failMsg);
        }

        for (const logLine of (data.executionLogs || [])) {
            await this.db.addStructuredLog({
                equipmentId: equipment.id,
                equipmentAlias: equipment.companyAlias,
                type: 'SUCCESS',
                step: 'APLICACAO_INCREMENTAL_RB',
                message: logLine
            });
        }

        const updatedEquipment = await this.db.saveEquipment({
            ...equipment,
            ip: accessIp,
            isNew: false,
            routerOsVersion: session.deviceInfo?.version || equipment.routerOsVersion,
            model: session.deviceInfo?.boardName || equipment.model,
            lastAuditAt: new Date().toISOString()
        });

        if (onProgress) {
            onProgress({
                phase: 'SELECTIVE_DONE',
                appliedCount: data.appliedCount,
                executionLogs: data.executionLogs || []
            });
        }

        return {
            equipment: updatedEquipment,
            appliedCount: data.appliedCount,
            executionLogs: data.executionLogs || []
        };
    }

    /**
     * Executa uma Rotina de Automação (ou Comando Único) na RouterBoard real (por IP ou por MAC Address),
     * validando cada comando após a escrita (Read-After-Write Verification) e posicionando regras de Firewall.
     */
    async executeAutomationRoutineOnRb({ equipment, routine, inputValues = {} }) {
        this._requireBackend();

        await this.db.addStructuredLog({
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            type: 'INFO',
            step: 'AUTOMACAO_ROTINA_START',
            message: `Iniciando rotina "${routine.name}" (${routine.steps.length} passo(s)) na RB ${equipment.companyAlias} (IP: ${equipment.ip} | MAC: ${equipment.mac})...`
        });

        const res = await fetch('/api/routeros/automation/run-routine', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                ip: equipment.ip,
                mac: equipment.mac || '',
                port: Number(equipment.apiPort) || 8728,
                username: equipment.username || 'admin',
                password: equipment.password || '',
                fallbackPasswords: [equipment.password || '', ''],
                targetIpCidr: equipment.bridgeLanIp || '192.168.88.1/24',
                routineName: routine.name,
                steps: routine.steps,
                inputValues
            })
        });

        const data = await res.json();

        if (!data.ok) {
            await this.db.addStructuredLog({
                equipmentId: equipment.id,
                equipmentAlias: equipment.companyAlias,
                type: 'ERROR',
                step: 'AUTOMACAO_ROTINA_FALHA',
                message: `[FALHA NA ROTINA "${routine.name}"] ${data.error}`
            });
            const err = new Error(data.error || 'Erro ao executar rotina de automação na RB.');
            err.partialStepResults = data.partialStepResults || [];
            throw err;
        }

        // Se a RB estava sem IP (0.0.0.0) e foi inicializada via MAC-Telnet Bootstrap, atualiza o IP real no cadastro
        if (data.connectedHost && data.connectedHost !== '0.0.0.0' && equipment.ip === '0.0.0.0') {
            await this.db.saveEquipment({
                ...equipment,
                ip: data.connectedHost,
                mac: data.activeMac || equipment.mac
            });
        }

        for (const sRes of (data.stepResults || [])) {
            await this.db.addStructuredLog({
                equipmentId: equipment.id,
                equipmentAlias: equipment.companyAlias,
                type: 'SUCCESS',
                step: `ROTINA_PASSO_${sRes.stepNumber}`,
                message: `${sRes.name} -> ${sRes.summary}`
            });
        }

        await this.db.addStructuredLog({
            equipmentId: equipment.id,
            equipmentAlias: equipment.companyAlias,
            type: 'SUCCESS',
            step: 'AUTOMACAO_ROTINA_GARANTIDA',
            message: `[100% VERIFICADO NA RB] Rotina "${routine.name}" concluída e confirmada no hardware ${equipment.companyAlias} (${data.connectedHost}${data.bootstrappedViaMac ? ' • Bootstrap via MAC ' + data.activeMac : ''}).`
        });

        return data;
    }
}

window.ConnectionEngine = ConnectionEngine;
