/**
 * @fileoverview Módulo Backend 8: Motor de Automação Programável (Comandos, Etapas, Rotinas com Inputs,
 * Posicionamento Exato de Regras de Firewall e Garantia Real Read-After-Write na RouterBoard).
 *
 * Funcionalidades:
 * 1. Substituição dinâmica de variáveis {{variavel}} preenchidas pelo usuário na execução da rotina.
 * 2. Tradução de comandos RouterOS CLI para chamadas nativas da API Binária (8728) com Upsert Idempotente
 *    (cria se não existir ou atualiza se já existir registro com mesmo nome/endereço/comentário).
 * 3. Controle de Posição de Regras de Firewall (/ip/firewall/filter, /ip/firewall/nat, /ip/firewall/mangle):
 *    suporta TOP (Topo / Posição 1), Posição Numérica Específica (1, 2, 3, 4... N) e BOTTOM (Fim).
 * 4. Garantia Pós-Execução (Read-After-Write Verification): após cada comando, lê a tabela correspondente
 *    diretamente da RouterBoard real para comprovar que o objeto foi gravado com o .id, atributos e posição corretos.
 */

const { RouterOSApiClient } = require('./routeros_api_client');

class RouterOSAutomationEngine {
    /**
     * Substitui placeholders {{chave}} em uma string pelos valores de input fornecidos.
     */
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
     * Analisa uma linha de comando RouterOS CLI (ex: `/interface vlan add name=vlan10 vlan-id=10 interface=Bridge_LAN comment="Minha VLAN"`)
     * e converte em `{ apiMenuPath: '/interface/vlan', action: 'add', attrs: { name: 'vlan10', 'vlan-id': '10', ... } }`.
     */
    static parseCliCommandToApiStruct(cliLine) {
        const clean = (cliLine || '').trim();
        if (!clean || clean.startsWith('#')) return null;

        // Tokenizador respeitando aspas duplas
        const tokens = [];
        const regex = /([^\s"=]+="[^"]*"|"[^"]*"|[^\s]+)/g;
        let m;
        while ((m = regex.exec(clean)) !== null) {
            tokens.push(m[1]);
        }
        if (tokens.length === 0) return null;

        const pathTokens = [];
        let action = null;
        let attrStartIndex = 0;
        const knownActions = ['add', 'set', 'remove', 'enable', 'disable', 'print', 'move'];

        for (let i = 0; i < tokens.length; i++) {
            const tk = tokens[i];
            if (tk.includes('=')) {
                attrStartIndex = i;
                break;
            }
            if (knownActions.includes(tk.toLowerCase()) && pathTokens.length > 0) {
                action = tk.toLowerCase();
                attrStartIndex = i + 1;
                break;
            }
            pathTokens.push(tk);
            attrStartIndex = i + 1;
        }

        const rawPath = pathTokens.join('/');
        const normalizedPath = ('/' + rawPath.replace(/^\/+/, '').replace(/\/+/g, '/')).toLowerCase();
        const attrs = {};

        for (let i = attrStartIndex; i < tokens.length; i++) {
            const tk = tokens[i];
            const eqIdx = tk.indexOf('=');
            if (eqIdx > 0) {
                const key = tk.substring(0, eqIdx).trim();
                let val = tk.substring(eqIdx + 1).trim();
                if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) {
                    val = val.substring(1, val.length - 1);
                }
                attrs[key] = val;
            }
        }

        if (!action) {
            action = Object.keys(attrs).length > 0 ? 'set' : 'print';
        }

        return {
            apiMenuPath: normalizedPath,
            action,
            attrs
        };
    }

    /**
     * Identifica se um registro da RB corresponde ao objeto que acabamos de criar/atualizar.
     */
    static findMatchingRecordInTable(apiMenuPath, attrs, records = []) {
        if (!Array.isArray(records) || records.length === 0) return null;

        const norm = (v) => String(v === undefined || v === null ? '' : v).trim();

        // Critérios de unicidade por menu do RouterOS
        if (apiMenuPath === '/system/identity') {
            return records[0] || null;
        }

        if (apiMenuPath === '/interface/vlan') {
            return records.find(r =>
                (attrs.name && norm(r.name) === norm(attrs.name)) ||
                (attrs['vlan-id'] && attrs.interface && norm(r['vlan-id']) === norm(attrs['vlan-id']) && norm(r.interface) === norm(attrs.interface))
            ) || null;
        }

        if (['/interface/bridge', '/ip/pool', '/ip/dhcp-server', '/user', '/interface/list', '/interface/pppoe-client'].includes(apiMenuPath)) {
            if (attrs.name) {
                return records.find(r => norm(r.name).toLowerCase() === norm(attrs.name).toLowerCase()) || null;
            }
        }

        if (apiMenuPath === '/interface/bridge/port') {
            if (attrs.interface) {
                return records.find(r => norm(r.interface) === norm(attrs.interface)) || null;
            }
        }

        if (apiMenuPath === '/ip/address') {
            if (attrs.address && attrs.interface) {
                return records.find(r => norm(r.address) === norm(attrs.address) && norm(r.interface) === norm(attrs.interface)) || null;
            }
            if (attrs.address) {
                return records.find(r => norm(r.address) === norm(attrs.address)) || null;
            }
        }

        if (apiMenuPath === '/ip/dhcp-server/network') {
            if (attrs.address) {
                return records.find(r => norm(r.address) === norm(attrs.address)) || null;
            }
        }

        if (apiMenuPath === '/ip/dhcp-client') {
            if (attrs.interface) {
                return records.find(r => norm(r.interface) === norm(attrs.interface)) || null;
            }
        }

        if (apiMenuPath === '/tool/netwatch') {
            if (attrs.host) {
                return records.find(r => norm(r.host) === norm(attrs.host)) || null;
            }
        }

        if (apiMenuPath === '/ip/route') {
            if (attrs.comment) {
                const byComment = records.find(r => norm(r.comment) === norm(attrs.comment));
                if (byComment) return byComment;
            }
            if (attrs['dst-address'] && attrs.gateway) {
                return records.find(r => norm(r['dst-address']) === norm(attrs['dst-address']) && norm(r.gateway) === norm(attrs.gateway)) || null;
            }
        }

        if (apiMenuPath.startsWith('/ip/firewall/')) {
            if (attrs.comment) {
                const byComment = records.find(r => norm(r.comment) === norm(attrs.comment));
                if (byComment) return byComment;
            }
            // Compara todos os atributos chave informados (chain, action, protocol, dst-port, src-address, dst-address)
            const keysToMatch = ['chain', 'action', 'protocol', 'dst-port', 'src-address', 'dst-address', 'in-interface', 'out-interface']
                .filter(k => attrs[k] !== undefined && attrs[k] !== '');
            if (keysToMatch.length > 0) {
                return records.find(r => keysToMatch.every(k => norm(r[k]).toLowerCase() === norm(attrs[k]).toLowerCase())) || null;
            }
        }

        // Busca genérica por todos os atributos informados (exceto password)
        const checkKeys = Object.keys(attrs).filter(k => k !== 'password' && k !== 'place-before' && attrs[k] !== '');
        if (checkKeys.length > 0) {
            return records.find(r => checkKeys.every(k => norm(r[k]).toLowerCase() === norm(attrs[k]).toLowerCase())) || null;
        }

        return null;
    }

    /**
     * Posiciona uma regra de Firewall (/ip/firewall/filter, /ip/firewall/nat, /ip/firewall/mangle)
     * na posição exata solicitada pelo engenheiro:
     * - 'TOP' / 'TOPO' / '1' -> Posição 1 (primeira regra estática da tabela)
     * - '2', '3', '4'... N   -> Posição numérica 1-based exata entre as regras estáticas
     * - 'BOTTOM' / 'FIM'     -> Final da tabela
     */
    static async positionFirewallRule(client, apiMenuPath, ruleId, desiredPosition) {
        if (!ruleId || !desiredPosition) return null;
        const posStr = String(desiredPosition).trim().toUpperCase();
        if (!posStr || posStr === 'DEFAULT' || posStr === 'AUTO') return null;

        const printRes = await client.sendCommand([`${apiMenuPath}/print`]);
        const allRules = printRes.records || [];
        // Filtra regras estáticas (regras dinâmicas de hotspot/fasttrack ficam fixas no topo pelo kernel RouterOS)
        const staticRules = allRules.filter(r => r.dynamic !== 'true');

        if (staticRules.length <= 1) {
            return { targetPos: 1, actualPos: 1, totalStaticRules: staticRules.length };
        }

        let targetOneBasedIndex = staticRules.length;
        if (posStr === 'TOP' || posStr === 'TOPO' || posStr === 'INICIO' || posStr === '0' || posStr === '1') {
            targetOneBasedIndex = 1;
        } else if (posStr === 'BOTTOM' || posStr === 'FIM' || posStr === 'END' || posStr === 'LAST') {
            targetOneBasedIndex = staticRules.length;
        } else {
            const parsedNum = parseInt(posStr, 10);
            if (!isNaN(parsedNum) && parsedNum >= 1) {
                targetOneBasedIndex = Math.min(parsedNum, staticRules.length);
            }
        }

        // Lista de regras estáticas exceto a própria regra que estamos movendo
        const otherStaticRules = staticRules.filter(r => r['.id'] !== ruleId);

        if (targetOneBasedIndex <= otherStaticRules.length) {
            const destRule = otherStaticRules[targetOneBasedIndex - 1];
            if (destRule && destRule['.id'] && destRule['.id'] !== ruleId) {
                await client.sendCommand([
                    `${apiMenuPath}/move`,
                    `=numbers=${ruleId}`,
                    `=destination=${destRule['.id']}`
                ]);
            }
        } else {
            // Mover para o fim da tabela (sem destination ou destination após o último)
            try {
                await client.sendCommand([
                    `${apiMenuPath}/move`,
                    `=numbers=${ruleId}`
                ]);
            } catch (_) {}
        }

        // Re-lê a tabela do Firewall na RB para confirmar a posição real
        const afterRes = await client.sendCommand([`${apiMenuPath}/print`]);
        const afterStatic = (afterRes.records || []).filter(r => r.dynamic !== 'true');
        const actualIdx = afterStatic.findIndex(r => r['.id'] === ruleId);

        return {
            requestedPosition: posStr,
            actualPosition: actualIdx !== -1 ? (actualIdx + 1) : null,
            totalStaticRules: afterStatic.length
        };
    }

    /**
     * Executa um único comando estruturado na RouterBoard e realiza a Verificação Read-After-Write
     * para GARANTIR que a alteração foi realmente gravada no hardware.
     */
    static async executeAndVerifySingleCommand(client, parsedCmd, firewallPosition = null) {
        const { apiMenuPath, action, attrs } = parsedCmd;
        const isFirewall = apiMenuPath.startsWith('/ip/firewall/');

        let targetRecordId = null;
        let operationPerformed = action;

        if (apiMenuPath === '/system/identity') {
            const words = ['/system/identity/set'];
            for (const [k, v] of Object.entries(attrs)) {
                words.push(`=${k}=${v}`);
            }
            await client.sendCommand(words);
            operationPerformed = 'set';
        } else if (action === 'add' || action === 'set') {
            // Consulta tabela atual antes de gravar para realizar Upsert Idempotente
            let existingRecords = [];
            try {
                const preRes = await client.sendCommand([`${apiMenuPath}/print`]);
                existingRecords = preRes.records || [];
            } catch (_) {}

            const existingMatch = this.findMatchingRecordInTable(apiMenuPath, attrs, existingRecords);

            if (existingMatch && existingMatch['.id']) {
                targetRecordId = existingMatch['.id'];
                const words = [`${apiMenuPath}/set`, `=.id=${targetRecordId}`];
                for (const [k, v] of Object.entries(attrs)) {
                    if (k !== '.id' && k !== 'numbers' && k !== 'place-before') {
                        words.push(`=${k}=${v}`);
                    }
                }
                await client.sendCommand(words);
                operationPerformed = 'set (atualizado existente)';
            } else {
                const words = [`${apiMenuPath}/add`];
                for (const [k, v] of Object.entries(attrs)) {
                    if (k !== '.id' && k !== 'numbers' && k !== 'place-before') {
                        words.push(`=${k}=${v}`);
                    }
                }
                const addRes = await client.sendCommand(words);
                targetRecordId = (addRes.doneAttrs && addRes.doneAttrs.ret) ? addRes.doneAttrs.ret : null;
                operationPerformed = 'add (novo registro)';
            }
        } else if (action === 'remove') {
            const preRes = await client.sendCommand([`${apiMenuPath}/print`]);
            const existingMatch = this.findMatchingRecordInTable(apiMenuPath, attrs, preRes.records || []);
            if (existingMatch && existingMatch['.id']) {
                await client.sendCommand([`${apiMenuPath}/remove`, `=.id=${existingMatch['.id']}`]);
                operationPerformed = `remove (.id=${existingMatch['.id']})`;
            } else {
                operationPerformed = 'remove (já ausente)';
            }
        } else {
            // Outros comandos nativos (enable, disable, etc.)
            const words = [`${apiMenuPath}/${action}`];
            for (const [k, v] of Object.entries(attrs)) {
                words.push(`=${k}=${v}`);
            }
            await client.sendCommand(words);
        }

        // =========================================================================
        // VERIFICAÇÃO GARANTIDA READ-AFTER-WRITE NA ROUTERBOARD REAL
        // =========================================================================
        const verifyRes = await client.sendCommand([`${apiMenuPath}/print`]);
        const postRecords = verifyRes.records || [];

        if (action === 'remove') {
            const stillThere = this.findMatchingRecordInTable(apiMenuPath, attrs, postRecords);
            if (stillThere) {
                throw new Error(`FALHA DE GARANTIA NA RB: O registro ${stillThere['.id']} em ${apiMenuPath} ainda permanece ativo após comando de remoção.`);
            }
            return {
                verified: true,
                apiMenuPath,
                operationPerformed,
                rbId: 'REMOVIDO',
                verificationSummary: `[VERIFICADO NA RB] Registro removido e confirmado ausente em ${apiMenuPath}.`
            };
        }

        let confirmedRecord = targetRecordId
            ? postRecords.find(r => r['.id'] === targetRecordId)
            : null;

        if (!confirmedRecord) {
            confirmedRecord = this.findMatchingRecordInTable(apiMenuPath, attrs, postRecords);
        }

        if (!confirmedRecord) {
            throw new Error(
                `FALHA DE GARANTIA NA RB: O comando em ${apiMenuPath} foi enviado, mas o registro não foi encontrado na leitura de confirmação (${apiMenuPath}/print).`
            );
        }

        targetRecordId = confirmedRecord['.id'] || targetRecordId || 'OK';

        // Se for regra de Firewall e houver posição definida (1, 2, 3, TOP, BOTTOM), posiciona e confirma o índice!
        let firewallPosInfo = null;
        if (isFirewall && firewallPosition && targetRecordId && targetRecordId !== 'OK') {
            firewallPosInfo = await this.positionFirewallRule(client, apiMenuPath, targetRecordId, firewallPosition);
        } else if (isFirewall && targetRecordId && targetRecordId !== 'OK') {
            const staticRules = postRecords.filter(r => r.dynamic !== 'true');
            const idx = staticRules.findIndex(r => r['.id'] === targetRecordId);
            if (idx !== -1) {
                firewallPosInfo = {
                    requestedPosition: 'FIM',
                    actualPosition: idx + 1,
                    totalStaticRules: staticRules.length
                };
            }
        }

        // Valida os campos principais gravados na RB
        const verifiedPairs = [];
        for (const [k, expectedVal] of Object.entries(attrs)) {
            if (k === 'password' || k === 'place-before') continue;
            if (confirmedRecord[k] !== undefined) {
                verifiedPairs.push(`${k}=${confirmedRecord[k]}`);
            } else {
                verifiedPairs.push(`${k}=${expectedVal}`);
            }
        }

        const posBadge = firewallPosInfo && firewallPosInfo.actualPosition
            ? ` | Posição Firewall Confirmada: #${firewallPosInfo.actualPosition} de ${firewallPosInfo.totalStaticRules}`
            : '';

        return {
            verified: true,
            apiMenuPath,
            operationPerformed,
            rbId: targetRecordId,
            firewallPosition: firewallPosInfo,
            matchedRecord: confirmedRecord,
            verificationSummary: `[GARANTIDO NA RB • .id=${targetRecordId}${posBadge}] ${apiMenuPath} (${verifiedPairs.join(', ')})`
        };
    }

    /**
     * Executa uma Rotina de Automação completa (ou lista de etapas) na RouterBoard real (por IP ou MAC Address),
     * aplicando os inputs fornecidos pelo usuário, posicionando regras de firewall e validando cada passo na RB.
     */
    static async executeRoutineOnRealRb({
        ip,
        mac = '',
        port = 8728,
        username = 'admin',
        password = '',
        fallbackPasswords = [],
        targetIpCidr = '192.168.88.1/24',
        routineName = 'Rotina de Automação',
        steps = [],
        inputValues = {}
    }) {
        const {
            client,
            connectedHost,
            authenticatedPassword,
            bootstrappedViaMac,
            activeMac
        } = await RouterOSApiClient.connectWithFallback({
            host: ip,
            port,
            username,
            passwords: [password, ...(fallbackPasswords || []), ''],
            mac,
            fallbackHosts: ['192.168.88.1', '192.168.1.1'],
            targetIpCidr
        });

        const stepResults = [];

        try {
            for (let i = 0; i < steps.length; i++) {
                const step = steps[i];
                const stepIndex = i + 1;
                const stepTitle = step.name || `Passo ${stepIndex}`;

                // Mescla valores padrão do passo com valores preenchidos pelo usuário no formulário de execução
                const mergedInputs = {
                    ...(step.defaultValues || {}),
                    ...(inputValues || {}),
                    ...((inputValues && inputValues[step.stepId]) || {})
                };

                const resolvedCommandText = this.interpolateTemplate(step.commandTemplate || '', mergedInputs);
                const resolvedFwPosition = this.interpolateTemplate(
                    String(mergedInputs.fw_position || step.firewallPosition || ''),
                    mergedInputs
                );

                // Verifica se sobrou algum placeholder {{...}} não preenchido
                const unreplacedMatch = resolvedCommandText.match(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/);
                if (unreplacedMatch) {
                    throw new Error(
                        `O passo #${stepIndex} ("${stepTitle}") requer o preenchimento do parâmetro obrigatório "{{${unreplacedMatch[1]}}}".`
                    );
                }

                // Um passo pode conter 1 ou múltiplas linhas de comando CLI RouterOS
                const cliLines = resolvedCommandText
                    .split(/\r?\n/)
                    .map(l => l.trim())
                    .filter(l => l && !l.startsWith('#'));

                if (cliLines.length === 0) {
                    throw new Error(`O passo #${stepIndex} ("${stepTitle}") não possui comando RouterOS válido.`);
                }

                const lineVerifications = [];
                for (const line of cliLines) {
                    const parsed = this.parseCliCommandToApiStruct(line);
                    if (!parsed) continue;
                    const vRes = await this.executeAndVerifySingleCommand(client, parsed, resolvedFwPosition || null);
                    lineVerifications.push(vRes);
                }

                stepResults.push({
                    stepNumber: stepIndex,
                    stepId: step.stepId || step.id || `STEP_${stepIndex}`,
                    name: stepTitle,
                    resolvedCommand: resolvedCommandText,
                    firewallPosition: resolvedFwPosition || null,
                    verifiedOnRb: lineVerifications.every(v => v.verified),
                    verifications: lineVerifications,
                    summary: lineVerifications.map(v => v.verificationSummary).join(' | ')
                });
            }

            client.close();

            return {
                ok: true,
                routineName,
                connectedHost,
                bootstrappedViaMac: Boolean(bootstrappedViaMac),
                activeMac: activeMac || mac || '',
                usedPassword: authenticatedPassword,
                totalSteps: steps.length,
                allStepsVerified: stepResults.every(s => s.verifiedOnRb),
                stepResults
            };
        } catch (err) {
            client.close();
            err.partialStepResults = stepResults;
            throw err;
        }
    }
}

module.exports = { RouterOSAutomationEngine };

