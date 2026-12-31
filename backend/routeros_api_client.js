/**
 * @fileoverview Módulo Backend 2: Cliente Nativo do Protocolo Binário MikroTik RouterOS API (Portas 8728 TCP e 8729 TLS).
 * Comunicação 100% real com equipamentos MikroTik RouterBoard (RouterOS v6 e v7), sem simulações.
 */

const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');

class RouterOSApiClient {
    /**
     * @param {Object} options
     * @param {string} options.host Endereço IP da RB
     * @param {number} [options.port=8728] Porta da API (8728 padrão ou 8729 API-SSL)
     * @param {string} [options.username='admin'] Usuário RouterOS
     * @param {string} [options.password=''] Senha RouterOS
     * @param {boolean} [options.useTls=false] Usar TLS (porta 8729)
     * @param {number} [options.timeout=7000] Timeout em ms
     */
    constructor(options = {}) {
        this.host = options.host;
        this.port = Number(options.port) || (options.useTls ? 8729 : 8728);
        this.username = options.username || 'admin';
        this.password = options.password !== undefined ? String(options.password) : '';
        this.useTls = Boolean(options.useTls || this.port === 8729);
        this.timeout = options.timeout || 7000;

        this.socket = null;
        this.rxBuffer = Buffer.alloc(0);
        this.currentWords = [];
        this.pendingQueue = [];
        this.connected = false;
    }

    static encodeLength(len) {
        if (len < 0x80) {
            return Buffer.from([len]);
        }
        if (len < 0x4000) {
            const val = len | 0x8000;
            return Buffer.from([(val >> 8) & 0xFF, val & 0xFF]);
        }
        if (len < 0x200000) {
            const val = len | 0xC00000;
            return Buffer.from([(val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF]);
        }
        if (len < 0x10000000) {
            const val = len | 0xE0000000;
            return Buffer.from([(val >>> 24) & 0xFF, (val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF]);
        }
        return Buffer.from([
            0xF0,
            (len >>> 24) & 0xFF,
            (len >> 16) & 0xFF,
            (len >> 8) & 0xFF,
            len & 0xFF
        ]);
    }

    static encodeSentence(words) {
        const chunks = [];
        for (const w of words) {
            const wordBuf = Buffer.from(String(w), 'utf8');
            chunks.push(this.encodeLength(wordBuf.length));
            chunks.push(wordBuf);
        }
        chunks.push(Buffer.from([0x00]));
        return Buffer.concat(chunks);
    }

    _processRxBuffer() {
        while (this.rxBuffer.length > 0) {
            const b0 = this.rxBuffer[0];
            let wordLen = 0;
            let headerLen = 0;

            if ((b0 & 0x80) === 0x00) {
                wordLen = b0;
                headerLen = 1;
            } else if ((b0 & 0xC0) === 0x80) {
                if (this.rxBuffer.length < 2) return;
                wordLen = ((b0 & 0x3F) << 8) | this.rxBuffer[1];
                headerLen = 2;
            } else if ((b0 & 0xE0) === 0xC0) {
                if (this.rxBuffer.length < 3) return;
                wordLen = ((b0 & 0x1F) << 16) | (this.rxBuffer[1] << 8) | this.rxBuffer[2];
                headerLen = 3;
            } else if ((b0 & 0xF0) === 0xE0) {
                if (this.rxBuffer.length < 4) return;
                wordLen = ((b0 & 0x0F) << 24) | (this.rxBuffer[1] << 16) | (this.rxBuffer[2] << 8) | this.rxBuffer[3];
                headerLen = 4;
            } else if (b0 === 0xF0) {
                if (this.rxBuffer.length < 5) return;
                wordLen = (this.rxBuffer[1] << 24) | (this.rxBuffer[2] << 16) | (this.rxBuffer[3] << 8) | this.rxBuffer[4];
                headerLen = 5;
            } else {
                this.rxBuffer = this.rxBuffer.subarray(1);
                continue;
            }

            if (this.rxBuffer.length < headerLen + wordLen) {
                return;
            }

            const wordStr = this.rxBuffer.subarray(headerLen, headerLen + wordLen).toString('utf8');
            this.rxBuffer = this.rxBuffer.subarray(headerLen + wordLen);

            if (wordLen === 0) {
                if (this.currentWords.length > 0) {
                    const sentence = this.currentWords;
                    this.currentWords = [];
                    this._handleSentence(sentence);
                }
            } else {
                this.currentWords.push(wordStr);
            }
        }
    }

    static parseSentence(sentence) {
        const type = sentence[0];
        const attrs = {};
        for (let i = 1; i < sentence.length; i++) {
            const w = sentence[i];
            if (w.startsWith('=')) {
                const eqIdx = w.indexOf('=', 1);
                if (eqIdx !== -1) {
                    const key = w.substring(1, eqIdx);
                    const val = w.substring(eqIdx + 1);
                    attrs[key] = val;
                } else {
                    attrs[w.substring(1)] = '';
                }
            }
        }
        return { type, attrs, raw: sentence };
    }

    _handleSentence(sentence) {
        const parsed = RouterOSApiClient.parseSentence(sentence);
        const currentCmd = this.pendingQueue[0];
        if (!currentCmd) return;

        if (parsed.type === '!re') {
            currentCmd.records.push(parsed.attrs);
        } else if (parsed.type === '!trap' || parsed.type === '!fatal') {
            currentCmd.errors.push(parsed.attrs.message || parsed.raw.join(' '));
            if (parsed.type === '!fatal') {
                this.pendingQueue.shift();
                clearTimeout(currentCmd.timer);
                currentCmd.reject(new Error(`RouterOS Fatal: ${currentCmd.errors.join('; ')}`));
            }
        } else if (parsed.type === '!done') {
            this.pendingQueue.shift();
            clearTimeout(currentCmd.timer);
            if (currentCmd.errors.length > 0) {
                const err = new Error(currentCmd.errors.join('; '));
                err.trapErrors = currentCmd.errors;
                currentCmd.reject(err);
            } else {
                currentCmd.resolve({
                    records: currentCmd.records,
                    doneAttrs: parsed.attrs
                });
            }
        }
    }

    async connect() {
        await new Promise((resolve, reject) => {
            const onError = (err) => {
                this.connected = false;
                reject(err);
            };

            const onConnect = () => {
                this.socket.removeListener('error', onError);
                this.connected = true;
                resolve();
            };

            if (this.useTls) {
                this.socket = tls.connect({
                    host: this.host,
                    port: this.port,
                    rejectUnauthorized: false,
                    timeout: this.timeout
                }, onConnect);
            } else {
                this.socket = net.createConnection({
                    host: this.host,
                    port: this.port,
                    timeout: this.timeout
                }, onConnect);
            }

            this.socket.setTimeout(this.timeout);
            this.socket.once('timeout', () => {
                this.socket.destroy();
                reject(new Error(`Timeout TCP (${this.timeout}ms) ao conectar na RB ${this.host}:${this.port}`));
            });
            this.socket.once('error', onError);

            this.socket.on('data', (chunk) => {
                this.rxBuffer = Buffer.concat([this.rxBuffer, chunk]);
                this._processRxBuffer();
            });

            this.socket.on('close', () => {
                this.connected = false;
                while (this.pendingQueue.length > 0) {
                    const pending = this.pendingQueue.shift();
                    clearTimeout(pending.timer);
                    pending.reject(new Error('Conexão encerrada pela RouterBoard.'));
                }
            });
        });

        const loginRes = await this.sendCommand([
            '/login',
            `=name=${this.username}`,
            `=password=${this.password}`
        ]);

        // Suporte a desafio MD5 caso RouterOS < 6.43
        if (loginRes.doneAttrs && loginRes.doneAttrs.ret) {
            const challenge = Buffer.from(loginRes.doneAttrs.ret, 'hex');
            const md5 = crypto.createHash('md5');
            md5.update(Buffer.from([0x00]));
            md5.update(Buffer.from(this.password, 'utf8'));
            md5.update(challenge);
            const responseHex = '00' + md5.digest('hex');

            await this.sendCommand([
                '/login',
                `=name=${this.username}`,
                `=response=${responseHex}`
            ]);
        }

        return true;
    }

    /**
     * Tenta autenticar via TCP API 8728 (com a senha principal e senhas alternativas) e,
     * caso a RouterBoard esteja resetada sem IP (0.0.0.0) ou inacessível em Camada 3,
     * utiliza automaticamente MNDP (UDP 5678) + MAC-Telnet (UDP 20561) pelo Endereço MAC
     * para injetar o IP de bootstrap e abrir a sessão API 8728.
     */
    static async connectWithFallback({
        host,
        port = 8728,
        username = 'admin',
        passwords = [''],
        mac = '',
        fallbackHosts = [],
        targetIpCidr = '192.168.88.1/24'
    }) {
        const {
            normalizeMac,
            isSameRouterBoardMac,
            discoverMndpNeighbors,
            bootstrapOrExecViaMac
        } = require('./routeros_mactelnet_mndp');

        let lastError = null;
        const uniquePasswords = [...new Set(passwords.map(p => p !== undefined && p !== null ? String(p) : ''))];
        if (!uniquePasswords.includes('')) uniquePasswords.push('');

        // Filtra IPs válidos (ignora 0.0.0.0 ou vazio na tentativa TCP inicial)
        const candidateHosts = [...new Set([host, ...(fallbackHosts || [])])]
            .map(h => (h || '').trim())
            .filter(h => h && h !== '0.0.0.0' && !h.toUpperCase().startsWith('SEM'));

        const tryTcpConnectOnHost = async (targetHost) => {
            for (const pass of uniquePasswords) {
                const client = new RouterOSApiClient({
                    host: targetHost,
                    port,
                    username,
                    password: pass,
                    useTls: Number(port) === 8729,
                    timeout: 3800
                });
                try {
                    await client.connect();
                    return {
                        client,
                        authenticatedPassword: pass,
                        connectedHost: targetHost,
                        bootstrappedViaMac: false
                    };
                } catch (err) {
                    lastError = err;
                    client.close();
                    if (err.message.includes('Timeout') || err.code === 'ECONNREFUSED' || err.code === 'EHOSTUNREACH' || err.code === 'ENETUNREACH') {
                        break;
                    }
                }
            }
            return null;
        };

        // 1. Tenta conectar nos IPs conhecidos via TCP 8728
        for (const h of candidateHosts) {
            const res = await tryTcpConnectOnHost(h);
            if (res) return res;
        }

        // 2. Se não conectou por IP (ou IP é 0.0.0.0 / RB resetada), consulta Camada 2 via MNDP (UDP 5678) e MAC-Telnet (UDP 20561)
        const cleanMac = normalizeMac(mac);
        const mndpList = await discoverMndpNeighbors(1400);
        let matchedMndp = null;

        if (cleanMac) {
            matchedMndp = mndpList.find(d => d.mac === cleanMac)
                || mndpList.find(d => isSameRouterBoardMac(d.mac, cleanMac));
        } else if (mndpList.length === 1) {
            // Se há apenas 1 MikroTik conectada diretamente ao cabo local
            matchedMndp = mndpList[0];
        }

        // 2a. Se o MNDP revelou que a RB já possui um IP diferente do cadastrado, tenta TCP 8728 nele
        if (matchedMndp && !matchedMndp.zeroIp && matchedMndp.ipv4 && !candidateHosts.includes(matchedMndp.ipv4)) {
            const res = await tryTcpConnectOnHost(matchedMndp.ipv4);
            if (res) {
                res.discoveredViaMndp = true;
                res.activeMac = matchedMndp.mac;
                return res;
            }
        }

        // 2b. RB está resetada sem IP (0.0.0.0) ou em sub-rede inacessível -> Bootstrap Camada 2 via MAC-Telnet (UDP 20561)
        const targetMacForL2 = (matchedMndp && matchedMndp.mac) ? matchedMndp.mac : cleanMac;
        if (targetMacForL2) {
            try {
                const desiredCidr = (host && host !== '0.0.0.0') ? `${host}/24` : (targetIpCidr || '192.168.88.1/24');
                const bootRes = await bootstrapOrExecViaMac({
                    mac: targetMacForL2,
                    username,
                    password: uniquePasswords[0] || '',
                    fallbackPasswords: uniquePasswords,
                    targetIpCidr: desiredCidr
                });

                // Aguarda 650ms para a interface levantar o IP recém-atribuído via MAC-Telnet
                await new Promise(r => setTimeout(r, 650));

                const postBootHosts = [...new Set([
                    bootRes.bootstrappedReachableIp,
                    bootRes.bootstrappedPrimaryIp,
                    '192.168.88.1'
                ].filter(Boolean))];

                for (const bh of postBootHosts) {
                    const res = await tryTcpConnectOnHost(bh);
                    if (res) {
                        res.bootstrappedViaMac = true;
                        res.activeMac = bootRes.activeMac;
                        res.bootstrappedIp = bh;
                        return res;
                    }
                }
            } catch (macErr) {
                lastError = new Error(
                    `Falha na conexão por IP (${host || '0.0.0.0'}) e no Bootstrap Camada 2 por MAC (${targetMacForL2}): ${macErr.message}`
                );
            }
        }

        throw lastError || new Error(`Não foi possível conectar na RouterBoard via IP (${host || '0.0.0.0'}) nem via MAC (${cleanMac || 'N/D'}).`);
    }

    sendCommand(words, cmdTimeout = 10000) {
        return new Promise((resolve, reject) => {
            if (!this.socket || !this.connected) {
                return reject(new Error('Cliente RouterOS API não está conectado.'));
            }

            const timer = setTimeout(() => {
                const idx = this.pendingQueue.findIndex(item => item.timer === timer);
                if (idx !== -1) this.pendingQueue.splice(idx, 1);
                reject(new Error(`Timeout executando comando RouterOS: ${words[0]}`));
            }, cmdTimeout);

            this.pendingQueue.push({
                words,
                records: [],
                errors: [],
                timer,
                resolve,
                reject
            });

            const encoded = RouterOSApiClient.encodeSentence(words);
            this.socket.write(encoded);
        });
    }

    /**
     * Executa um script CLI no RouterOS garantindo quebras de linha CRLF (\r\n) exigidas pelo RouterOS v6.
     */
    async executeCliScript(cliScript) {
        const tmpName = `rbm_exec_${Date.now()}`;
        let scriptId = null;

        // Normaliza quebras de linha para \r\n (obrigatório para o parser de scripts do RouterOS v6)
        const crlfScript = String(cliScript).replace(/\r?\n/g, '\r\n');

        try {
            const addRes = await this.sendCommand([
                '/system/script/add',
                `=name=${tmpName}`,
                `=source=${crlfScript}`
            ]);
            scriptId = (addRes.doneAttrs && addRes.doneAttrs.ret) ? addRes.doneAttrs.ret : tmpName;

            await this.sendCommand(['/system/script/run', `=.id=${scriptId}`], 15000);
            await this.sendCommand(['/system/script/remove', `=.id=${scriptId}`]);
            return { ok: true };
        } catch (err) {
            if (scriptId) {
                try {
                    await this.sendCommand(['/system/script/remove', `=.id=${scriptId}`]);
                } catch (_) { /* ignore */ }
            }
            throw err;
        }
    }

    async detectFlashPrefix() {
        try {
            const res = await this.sendCommand(['/file/print']);
            const hasFlash = res.records.some(f => f.name === 'flash' && f.type === 'disk');
            return hasFlash ? 'flash/' : '';
        } catch (_) {
            return '';
        }
    }

    /**
     * Executa comandos interativos no Console Direto (100% na RB real).
     */
    async executeInteractiveConsoleCommand(rawCmd) {
        const trimmed = (rawCmd || '').trim();
        if (!trimmed) return '';

        const normalized = trimmed.replace(/\s+/g, ' ').toLowerCase();
        const printMappings = {
            '/system identity print': '/system/identity/print',
            '/system resource print': '/system/resource/print',
            '/system routerboard print': '/system/routerboard/print',
            '/interface print': '/interface/print',
            '/interface ethernet print': '/interface/ethernet/print',
            '/interface bridge print': '/interface/bridge/print',
            '/interface bridge port print': '/interface/bridge/port/print',
            '/interface vlan print': '/interface/vlan/print',
            '/interface list print': '/interface/list/print',
            '/interface list member print': '/interface/list/member/print',
            '/ip address print': '/ip/address/print',
            '/ip route print': '/ip/route/print',
            '/ip pool print': '/ip/pool/print',
            '/ip dhcp-server print': '/ip/dhcp-server/print',
            '/ip dhcp-server network print': '/ip/dhcp-server/network/print',
            '/ip dhcp-client print': '/ip/dhcp-client/print',
            '/interface pppoe-client print': '/interface/pppoe-client/print',
            '/ip firewall nat print': '/ip/firewall/nat/print',
            '/ip firewall filter print': '/ip/firewall/filter/print',
            '/tool netwatch print': '/tool/netwatch/print',
            '/user print': '/user/print',
            '/file print': '/file/print'
        };

        if (printMappings[normalized]) {
            const apiPath = printMappings[normalized];
            const res = await this.sendCommand([apiPath]);
            if (!res.records || res.records.length === 0) {
                return '(nenhum registro retornado pela RB)';
            }
            return res.records.map((rec, idx) => {
                const pairs = Object.entries(rec)
                    .filter(([k]) => k !== '.id')
                    .map(([k, v]) => `${k}=${v}`)
                    .join('  ');
                return `${String(idx).padStart(2, ' ')}  ${pairs}`;
            }).join('\n');
        }

        await this.executeCliScript(trimmed);
        return `[RB ${this.host}] Comando executado com sucesso no RouterOS.`;
    }

    close() {
        if (this.socket) {
            try {
                this.socket.destroy();
            } catch (_) { /* ignore */ }
            this.socket = null;
        }
        this.connected = false;
    }
}

module.exports = { RouterOSApiClient };
