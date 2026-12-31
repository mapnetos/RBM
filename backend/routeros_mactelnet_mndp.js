/**
 * @fileoverview Módulo Backend 7: Descoberta Camada 2 MNDP (UDP 5678), Cliente Nativo MAC-Telnet (UDP 20561)
 * e Bootstrap Automático de IP por MAC Address para RouterBoards Resetadas (Sem IP / 0.0.0.0).
 *
 * Resolve o cenário crítico de campo em que a MikroTik RouterBoard foi resetada (no-defaults=yes ou 0.0.0.0)
 * e não possui endereço IP configurado:
 * 1. Descobre a RB via protocolo MNDP (UDP 5678) em todas as placas de rede locais, mesmo com IP 0.0.0.0.
 * 2. Reconhece a família de MACs da mesma RouterBoard (MAC da etiqueta ether1 vs. MAC da porta ether2..ether10 conectada).
 * 3. Conecta via protocolo Camada 2 MikroTik MAC-Telnet (UDP Broadcast 20561) usando o endereço MAC da RB.
 * 4. Injeta automaticamente um IP de gerência/bootstrap na interface conectada e habilita a API 8728,
 *    ou executa os comandos CLI diretamente via sessão MAC-Telnet com verificação real do prompt RouterOS.
 */

const dgram = require('node:dgram');
const crypto = require('node:crypto');
const os = require('node:os');

// Magic bytes dos subpacotes de controle do protocolo MikroTik MAC-Telnet (UDP 20561)
const MACTELNET_CONTROL_MAGIC = Buffer.from([0x56, 0x34, 0x12, 0xff]);

// Tipos de pacote MAC-Telnet (Byte 1 do cabeçalho de 22 bytes)
const PTYPE_START = 0;
const PTYPE_DATA = 1;
const PTYPE_ACK = 2;
const PTYPE_PING = 4;
const PTYPE_PONG = 5;
const PTYPE_END = 255;

// Tipos de subpacote de controle MAC-Telnet
const CPTYPE_BEGIN_AUTH = 0;
const CPTYPE_ENCRYPTION_KEY = 1; // Também denominado MT_CPTYPE_PASSSALT no EC-SRP5 (RouterOS 6.43+/v7)
const CPTYPE_PASSWORD = 2;
const CPTYPE_USERNAME = 3;
const CPTYPE_TERM_TYPE = 4;
const CPTYPE_TERM_WIDTH = 5;
const CPTYPE_TERM_HEIGHT = 6;
const CPTYPE_PACKET_ERROR = 7;
const CPTYPE_END_AUTH = 9;

// ============================================================================
// MOTOR CRIPTOGRÁFICO EC-SRP5 (MTWEI / WEIERSTRASS CURVE25519) PARA ROUTEROS 6.43+ & v7
// ============================================================================
const MTWEI_MOD = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedn;
const MTWEI_A = 0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144n;
const MTWEI_B = 0x7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864n;
const MTWEI_GX = 0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad245an;
const MTWEI_GY = 0x5f51e65e475f794b1fe122d388b72eb36dc2b28192839e4dd6163a5d81312c14n;
const MTWEI_ORDER = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
const MTWEI_W2M = 0x555555555555555555555555555555555555555555555555555555555552db9cn;
const MTWEI_M2W = 0x2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad2451n;
const MTWEI_G = { x: MTWEI_GX, y: MTWEI_GY };

function modPos(n, m = MTWEI_MOD) {
    const r = n % m;
    return r < 0n ? r + m : r;
}

function modPow(base, exp, mod = MTWEI_MOD) {
    let res = 1n;
    let b = modPos(base, mod);
    let e = exp;
    while (e > 0n) {
        if (e & 1n) res = (res * b) % mod;
        b = (b * b) % mod;
        e >>= 1n;
    }
    return res;
}

function modInv(a, m = MTWEI_MOD) {
    let t = 0n, newT = 1n;
    let r = m, newR = modPos(a, m);
    while (newR !== 0n) {
        const q = r / newR;
        [t, newT] = [newT, t - q * newT];
        [r, newR] = [newR, r - q * newR];
    }
    return t < 0n ? t + m : t;
}

const SQRT_M1 = modPow(2n, (MTWEI_MOD - 1n) / 4n, MTWEI_MOD);

function ecAdd(P, Q) {
    if (!P) return Q;
    if (!Q) return P;
    if (P.x === Q.x) {
        if (modPos(P.y + Q.y) === 0n || P.y === 0n) return null;
        const num = modPos(3n * P.x * P.x + MTWEI_A);
        const den = modInv(modPos(2n * P.y));
        const lam = modPos(num * den);
        const x3 = modPos(lam * lam - P.x - Q.x);
        const y3 = modPos(lam * (P.x - x3) - P.y);
        return { x: x3, y: y3 };
    }
    const num = modPos(Q.y - P.y);
    const den = modInv(modPos(Q.x - P.x));
    const lam = modPos(num * den);
    const x3 = modPos(lam * lam - P.x - Q.x);
    const y3 = modPos(lam * (P.x - x3) - P.y);
    return { x: x3, y: y3 };
}

function ecMul(P, k) {
    let res = null;
    let addend = P;
    let scalar = k;
    while (scalar > 0n) {
        if (scalar & 1n) res = ecAdd(res, addend);
        addend = ecAdd(addend, addend);
        scalar >>= 1n;
    }
    return res;
}

function ecSetCompressedCoordinates(x, yBit) {
    const xMod = modPos(x);
    const rhs = modPos(modPos(xMod * xMod * xMod) + modPos(MTWEI_A * xMod) + MTWEI_B);
    let y = modPow(rhs, (MTWEI_MOD + 3n) / 8n, MTWEI_MOD);
    if (modPos(y * y) !== rhs) {
        y = modPos(y * SQRT_M1);
        if (modPos(y * y) !== rhs) {
            return null; // Ponto inválido na curva
        }
    }
    const isOdd = (y & 1n) === 1n ? 1 : 0;
    if (isOdd !== (yBit ? 1 : 0)) {
        y = modPos(MTWEI_MOD - y);
    }
    return { x: xMod, y };
}

function bin2bn(buf) {
    return BigInt('0x' + (buf.length > 0 ? buf.toString('hex') : '0'));
}

function bn2binpad(bn, len = 32) {
    const cleanBn = bn < 0n ? 0n : bn;
    const hex = cleanBn.toString(16).padStart(len * 2, '0');
    return Buffer.from(hex.slice(-len * 2), 'hex');
}

function sha256Buf(...buffers) {
    const h = crypto.createHash('sha256');
    for (const b of buffers) h.update(b);
    return h.digest();
}

function mtweiKeygen() {
    const privBytes = crypto.randomBytes(32);
    privBytes[0] &= 248;
    privBytes[31] &= 127;
    privBytes[31] |= 64;
    const privkey = bin2bn(privBytes);
    const pubPt = ecMul(MTWEI_G, privkey);
    const xMont = modPos(pubPt.x + MTWEI_W2M);
    const pubkeyOut = Buffer.alloc(33);
    bn2binpad(xMont, 32).copy(pubkeyOut, 0);
    pubkeyOut[32] = (pubPt.y & 1n) === 1n ? 1 : 0;
    return { privkey, publicKey: pubkeyOut };
}

function mtweiId(username, password, salt16) {
    const inner = sha256Buf(Buffer.from(`${username}:${password}`, 'utf8'));
    return sha256Buf(salt16.subarray(0, 16), inner);
}

function mtweiTangle(targetPt, validator32, negate) {
    const v = bin2bn(validator32);
    let validatorPt = ecMul(MTWEI_G, v);
    const vpubX = modPos(validatorPt.x + MTWEI_W2M);
    let bufOut = sha256Buf(bn2binpad(vpubX, 32));
    let edpx = bin2bn(bufOut);

    while (true) {
        bufOut = sha256Buf(bn2binpad(edpx, 32));
        const edpxm = modPos(bin2bn(bufOut) + MTWEI_M2W);
        const pt = ecSetCompressedCoordinates(edpxm, negate);
        if (pt) {
            validatorPt = pt;
            break;
        }
        edpx += 1n;
    }

    return {
        v,
        tangledPt: ecAdd(targetPt, validatorPt)
    };
}

function mtweiDoCrypto(privkey, serverKey33, clientKey33, validator32) {
    const serverPubX = modPos(bin2bn(serverKey33.subarray(0, 32)) + MTWEI_M2W);
    const serverPubPt = ecSetCompressedCoordinates(serverPubX, serverKey33[32]);
    if (!serverPubPt) {
        throw new Error('Chave pública EC-SRP5 da RouterBoard inválida.');
    }
    const { v, tangledPt } = mtweiTangle(serverPubPt, validator32, 1);
    const hBuf = sha256Buf(clientKey33.subarray(0, 32), serverKey33.subarray(0, 32));
    let vh = bin2bn(hBuf);
    vh = (v * vh) % MTWEI_ORDER;
    vh = (vh + privkey) % MTWEI_ORDER;

    const pt = ecMul(tangledPt, vh);
    const zInput = modPos(pt.x + MTWEI_W2M);
    return sha256Buf(hBuf, bn2binpad(zInput, 32));
}

/**
 * Normaliza qualquer string MAC para o formato "AA:BB:CC:DD:EE:FF".
 */
function normalizeMac(mac) {
    if (!mac || typeof mac !== 'string') return '';
    const hex = mac.replace(/[^0-9A-Fa-f]/g, '').toUpperCase();
    if (hex.length !== 12) return '';
    return hex.match(/.{1,2}/g).join(':');
}

/**
 * Converte string MAC "AA:BB:CC:DD:EE:FF" para Buffer de 6 bytes.
 */
function macToBuffer(mac) {
    const clean = normalizeMac(mac);
    if (!clean) throw new Error(`Endereço MAC inválido: "${mac}"`);
    return Buffer.from(clean.split(':').map(b => parseInt(b, 16)));
}

/**
 * Verifica se dois endereços MAC pertencem à mesma RouterBoard física.
 * Em uma RB resetada sem bridge, a etiqueta mostra o MAC da ether1 (ex: 48:A9:8A:31:CA:25),
 * mas o cabo conectado na ether3 responde com 48:A9:8A:31:CA:27 (diferença de +2 no último octeto).
 */
function isSameRouterBoardMac(macA, macB, maxPortOffset = 14) {
    const normA = normalizeMac(macA);
    const normB = normalizeMac(macB);
    if (!normA || !normB) return false;
    if (normA === normB) return true;

    const partsA = normA.split(':').map(x => parseInt(x, 16));
    const partsB = normB.split(':').map(x => parseInt(x, 16));

    // Primeiros 5 bytes idênticos e último byte dentro da janela de portas da RB
    for (let i = 0; i < 5; i++) {
        if (partsA[i] !== partsB[i]) return false;
    }
    return Math.abs(partsA[5] - partsB[5]) <= maxPortOffset;
}

/**
 * Gera lista de MACs candidatos das portas Ethernet de uma mesma RouterBoard
 * a partir do MAC base (etiqueta/ether1), cobrindo ether1..ether10 e bridge.
 */
function generateCandidatePortMacs(baseMac) {
    const norm = normalizeMac(baseMac);
    if (!norm) return [];
    const parts = norm.split(':').map(x => parseInt(x, 16));
    const lastByte = parts[5];
    const prefix = parts.slice(0, 5).map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');

    const offsets = [0, 1, 2, 3, 4, 5, -1, -2, 6, 7, 8, 9];
    const result = [];
    for (const off of offsets) {
        const candidateLast = lastByte + off;
        if (candidateLast >= 0 && candidateLast <= 255) {
            const mac = `${prefix}:${candidateLast.toString(16).padStart(2, '0').toUpperCase()}`;
            if (!result.includes(mac)) result.push(mac);
        }
    }
    return result;
}

/**
 * Lista todas as interfaces IPv4 locais ativas (incluindo interfaces com IP APIPA 169.254.x.x
 * que ocorrem quando o cabo está ligado direto em uma RB resetada sem DHCP).
 */
function getLocalIpv4Interfaces() {
    const ifaces = os.networkInterfaces();
    const list = [];

    for (const [ifaceName, addrs] of Object.entries(ifaces)) {
        for (const addr of addrs || []) {
            if (addr.family === 'IPv4' && !addr.internal && addr.mac && addr.mac !== '00:00:00:00:00:00') {
                const ipParts = addr.address.split('.').map(Number);
                const maskParts = (addr.netmask || '255.255.255.0').split('.').map(Number);
                const bcastParts = ipParts.map((octet, idx) => (octet | (~maskParts[idx] & 0xff)));
                list.push({
                    ifaceName,
                    address: addr.address,
                    netmask: addr.netmask || '255.255.255.0',
                    cidr: addr.cidr || `${addr.address}/24`,
                    mac: normalizeMac(addr.mac),
                    directedBroadcast: bcastParts.join('.')
                });
            }
        }
    }
    // Prioriza placas de rede cabeadas (Ethernet) sobre Wi-Fi para conexões Camada 2 com RB física no cabo
    list.sort((a, b) => {
        const aIsEth = /ethernet|eth|lan|local/i.test(a.ifaceName) ? 0 : 1;
        const bIsEth = /ethernet|eth|lan|local/i.test(b.ifaceName) ? 0 : 1;
        return aIsEth - bIsEth;
    });
    return list;
}

/**
 * Calcula um IP de bootstrap na mesma sub-rede da placa de rede do técnico
 * para permitir comunicação TCP 8728 imediata mesmo sem alterar o IP do Windows.
 */
function computeCompatibleBootstrapIp(localInterface, preferredIpCidr = '192.168.88.1/24') {
    const cleanPreferred = (preferredIpCidr || '192.168.88.1/24').split('/')[0].trim();
    const preferredMask = (preferredIpCidr || '').includes('/') ? preferredIpCidr.split('/')[1].trim() : '24';

    if (!localInterface || !localInterface.address) {
        return { primaryIpCidr: `${cleanPreferred}/${preferredMask}`, secondaryLinkIpCidr: null };
    }

    const localParts = localInterface.address.split('.').map(Number);
    const prefParts = cleanPreferred.split('.').map(Number);

    // Se a placa de rede do técnico já está na mesma sub-rede /24 do IP desejado
    if (localParts[0] === prefParts[0] && localParts[1] === prefParts[1] && localParts[2] === prefParts[2]) {
        return {
            primaryIpCidr: `${cleanPreferred}/${preferredMask}`,
            secondaryLinkIpCidr: null,
            reachableIp: cleanPreferred
        };
    }

    // Caso contrário, gera também um IP temporário de gerência na mesma sub-rede da placa do técnico
    const hostByte = localParts[3] === 1 ? 253 : (localParts[3] === 253 ? 252 : 1);
    const maskPrefix = localInterface.address.startsWith('169.254.') ? '16' : '24';
    const tempIp = `${localParts[0]}.${localParts[1]}.${localParts[2]}.${hostByte}`;

    return {
        primaryIpCidr: `${cleanPreferred}/${preferredMask}`,
        secondaryLinkIpCidr: `${tempIp}/${maskPrefix}`,
        reachableIp: tempIp
    };
}

/**
 * Decodifica um pacote binário MNDP (MikroTik Neighbor Discovery Protocol - UDP 5678).
 */
function parseMndpPacket(buffer, rinfo, localIface) {
    if (!buffer || buffer.length < 10) return null;

    const device = {
        mac: '',
        identity: 'MikroTik',
        version: '',
        platform: 'MikroTik',
        uptimeSeconds: 0,
        softwareId: '',
        boardName: 'RouterBoard',
        interfaceName: '',
        ipv4: (rinfo && rinfo.address && rinfo.address !== '0.0.0.0') ? rinfo.address : '0.0.0.0',
        zeroIp: false,
        localInterface: localIface || null
    };

    let offset = 4; // Pula os 4 bytes de cabeçalho MNDP (version/ttl + seq)
    while (offset + 4 <= buffer.length) {
        const type = buffer.readUInt16BE(offset);
        const len = buffer.readUInt16BE(offset + 2);
        offset += 4;
        if (offset + len > buffer.length) break;

        const val = buffer.subarray(offset, offset + len);
        offset += len;

        switch (type) {
            case 1: // MAC-Address (6 bytes)
                if (len === 6) {
                    device.mac = Array.from(val).map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
                }
                break;
            case 5: // Identity
                device.identity = val.toString('utf8').replace(/\0/g, '').trim() || 'MikroTik';
                break;
            case 7: // Version
                device.version = val.toString('utf8').replace(/\0/g, '').trim();
                break;
            case 8: // Platform
                device.platform = val.toString('utf8').replace(/\0/g, '').trim();
                break;
            case 10: // Uptime (uint32 LE)
                if (len === 4) device.uptimeSeconds = val.readUInt32LE(0);
                break;
            case 11: // Software-ID
                device.softwareId = val.toString('utf8').replace(/\0/g, '').trim();
                break;
            case 12: // Board-Name
                device.boardName = val.toString('utf8').replace(/\0/g, '').trim();
                break;
            case 16: // Interface-Name (porta da RB onde o cabo está conectado!)
                device.interfaceName = val.toString('utf8').replace(/\0/g, '').trim();
                break;
            case 17: // IPv4-Address (4 bytes)
                if (len === 4) {
                    const ipStr = `${val[0]}.${val[1]}.${val[2]}.${val[3]}`;
                    if (ipStr !== '0.0.0.0') {
                        device.ipv4 = ipStr;
                    }
                }
                break;
            default:
                break;
        }
    }

    if (!device.mac) return null;
    device.zeroIp = (!device.ipv4 || device.ipv4 === '0.0.0.0');
    return device;
}

/**
 * Descobre RouterBoards na Camada 2 via protocolo MNDP (UDP 5678),
 * inclusive equipamentos resetados sem endereço IP (0.0.0.0).
 */
async function discoverMndpNeighbors(timeoutMs = 1500) {
    const localIfaces = getLocalIpv4Interfaces();
    const discoveredByMac = new Map();
    const sockets = [];

    return new Promise((resolve) => {
        const handleMessage = (msg, rinfo, iface) => {
            const parsed = parseMndpPacket(msg, rinfo, iface);
            if (parsed && parsed.mac) {
                const existing = discoveredByMac.get(parsed.mac);
                if (!existing || (existing.zeroIp && !parsed.zeroIp)) {
                    discoveredByMac.set(parsed.mac, parsed);
                }
            }
        };

        // Socket global na porta 5678 para receber broadcasts MNDP da RB
        try {
            const listener = dgram.createSocket({ type: 'udp4', reuseAddr: true });
            listener.on('message', (msg, rinfo) => handleMessage(msg, rinfo, localIfaces[0] || null));
            listener.on('error', () => {});
            listener.bind(5678, '0.0.0.0', () => {
                try {
                    listener.setBroadcast(true);
                    const probe = Buffer.from([0x00, 0x00, 0x00, 0x00]);
                    listener.send(probe, 0, 4, 5678, '255.255.255.255');
                } catch (_) {}
            });
            sockets.push(listener);
        } catch (_) {}

        // Um socket vinculado a cada placa de rede local para forçar o Windows a emitir o broadcast na porta Ethernet física
        for (const iface of localIfaces) {
            try {
                const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
                sock.on('message', (msg, rinfo) => handleMessage(msg, rinfo, iface));
                sock.on('error', () => {});
                sock.bind(0, iface.address, () => {
                    try {
                        sock.setBroadcast(true);
                        const probe = Buffer.from([0x00, 0x00, 0x00, 0x00]);
                        sock.send(probe, 0, 4, 5678, '255.255.255.255');
                        if (iface.directedBroadcast) {
                            sock.send(probe, 0, 4, 5678, iface.directedBroadcast);
                        }
                        // Segundo disparo após 350ms para garantir resposta após ARP/link
                        setTimeout(() => {
                            try {
                                sock.send(probe, 0, 4, 5678, '255.255.255.255');
                                if (iface.directedBroadcast) {
                                    sock.send(probe, 0, 4, 5678, iface.directedBroadcast);
                                }
                            } catch (_) {}
                        }, 350);
                    } catch (_) {}
                });
                sockets.push(sock);
            } catch (_) {}
        }

        setTimeout(() => {
            for (const s of sockets) {
                try { s.close(); } catch (_) {}
            }
            resolve(Array.from(discoveredByMac.values()));
        }, timeoutMs);
    });
}

/**
 * Cliente Nativo do Protocolo MikroTik MAC-Telnet (UDP 20561).
 * Conecta-se diretamente pelo Endereço MAC em RouterBoards resetadas (sem IP / 0.0.0.0).
 */
class RouterOSMacTelnetClient {
    /**
     * @param {Object} options
     * @param {string} options.dstMac - Endereço MAC da RouterBoard alvo
     * @param {string} [options.username='admin'] - Usuário RouterOS
     * @param {string} [options.password=''] - Senha RouterOS
     * @param {Object} [options.localInterface] - Interface local específica { address, mac, directedBroadcast }
     * @param {number} [options.timeout=7000] - Timeout em ms
     */
    constructor({ dstMac, username = 'admin', password = '', localInterface = null, timeout = 7000 }) {
        this.dstMac = normalizeMac(dstMac);
        this.dstMacBuf = macToBuffer(this.dstMac);
        this.username = username || 'admin';
        this.password = password || '';
        this.timeout = timeout;

        const allIfaces = getLocalIpv4Interfaces();
        this.localInterface = localInterface || allIfaces[0] || {
            address: '0.0.0.0',
            mac: '02:00:5E:10:20:30',
            directedBroadcast: '255.255.255.255'
        };
        this.srcMac = normalizeMac(this.localInterface.mac);
        this.srcMacBuf = macToBuffer(this.srcMac);

        this.sessionId = crypto.randomInt(1000, 65000);
        this.clientPort = crypto.randomInt(35000, 60000);
        this.clientType = 0x0015; // 21 = MAC-Telnet
        this.txByteCounter = 0;
        this.rxByteCounter = 0;

        this.socket = null;
        this.rxSocket = null;
        this.authenticated = false;
        this.authSent = false;
        this.terminalOutput = '';
        this._outputListeners = [];
    }

    /**
     * Constrói o cabeçalho de 22 bytes do protocolo MikroTik MAC-Telnet.
     */
    _buildPacket(ptype, byteCounter, payload = Buffer.alloc(0)) {
        const header = Buffer.alloc(22);
        header.writeUInt8(1, 0); // Versão 1
        header.writeUInt8(ptype, 1); // Tipo do pacote
        this.srcMacBuf.copy(header, 2); // Bytes 2..7: Source MAC
        this.dstMacBuf.copy(header, 8); // Bytes 8..13: Destination MAC (RB)
        header.writeUInt16BE(this.sessionId, 14); // Bytes 14..15: Session ID
        header.writeUInt16BE(this.clientType, 16); // Bytes 16..17: Client Type (0x0015)
        header.writeUInt32BE(byteCounter >>> 0, 18); // Bytes 18..21: Byte Counter
        return payload.length > 0 ? Buffer.concat([header, payload]) : header;
    }

    /**
     * Constrói um subpacote de controle interno (Magic 0x563412FF + CPTYPE + Length + Data).
     */
    _buildControlSubPacket(cptype, dataBuf = Buffer.alloc(0)) {
        const header = Buffer.alloc(9);
        MACTELNET_CONTROL_MAGIC.copy(header, 0);
        header.writeUInt8(cptype, 4);
        header.writeUInt32BE(dataBuf.length, 5);
        return dataBuf.length > 0 ? Buffer.concat([header, dataBuf]) : header;
    }

    /**
     * Envia um pacote UDP broadcast para a porta 20561 da RouterBoard.
     */
    _sendRawPacket(pkt) {
        if (!this.socket) return;
        try {
            this.socket.send(pkt, 0, pkt.length, 20561, '255.255.255.255');
            if (this.localInterface.directedBroadcast && this.localInterface.directedBroadcast !== '255.255.255.255') {
                this.socket.send(pkt, 0, pkt.length, 20561, this.localInterface.directedBroadcast);
            }
        } catch (_) {}
    }

    /**
     * Envia um pacote DATA atualizando o contador de bytes transmitidos.
     */
    _sendData(payloadBuf) {
        const pkt = this._buildPacket(PTYPE_DATA, this.txByteCounter, payloadBuf);
        this.txByteCounter += payloadBuf.length;
        this._sendRawPacket(pkt);
    }

    /**
     * Remove códigos de escape ANSI/VT100 do texto do terminal RouterOS.
     */
    static stripAnsi(str) {
        return (str || '')
            .replace(/\x1B\[[0-9;?]*[a-zA-Z]/g, '')
            .replace(/\x1B\][^\x07]*\x07/g, '')
            .replace(/\r/g, '');
    }

    /**
     * Abre a sessão Camada 2 MAC-Telnet (UDP 20561) e autentica na RouterBoard pelo MAC Address.
     */
    connect() {
        return new Promise((resolve, reject) => {
            let settled = false;
            let startSubmitted = false;

            const finishError = (err) => {
                if (!settled) {
                    settled = true;
                    clearTimeout(timer);
                    this.close();
                    reject(err);
                }
            };

            const finishSuccess = () => {
                if (!settled) {
                    settled = true;
                    clearTimeout(timer);
                    this.authenticated = true;
                    resolve(true);
                }
            };

            const timer = setTimeout(() => {
                finishError(new Error(`Timeout ao conectar via MAC-Telnet (UDP 20561) no MAC ${this.dstMac}. Verifique se o cabo está conectado na RB e o mac-server está ativo.`));
            }, this.timeout);

            this.rxSocket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
            this.socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });

            this.rxSocket.on('error', () => {});
            this.socket.on('error', (err) => {
                finishError(new Error(`Erro no socket MAC-Telnet: ${err.message}`));
            });

            const onPacket = (msg) => {
                if (!msg || msg.length < 22) return;
                const version = msg.readUInt8(0);
                const ptype = msg.readUInt8(1);
                if (version !== 1) return;

                // No pacote Servidor -> Cliente do MikroTik MAC-Telnet:
                // Bytes 2..7 = MAC da RB, Bytes 8..13 = MAC do Cliente, Bytes 14..15 = 0x0015 (ClientType), Bytes 16..17 = SessionId
                const pktSrcMac = Array.from(msg.subarray(2, 8)).map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(':');
                const sidAt16 = msg.readUInt16BE(16);
                const sidAt14 = msg.readUInt16BE(14);
                if (pktSrcMac !== this.dstMac || (sidAt16 !== this.sessionId && sidAt14 !== this.sessionId)) return;

                const pktByteCounter = msg.readUInt32BE(18);
                const payload = msg.subarray(22);

                if (ptype === PTYPE_PING) {
                    this._sendRawPacket(this._buildPacket(PTYPE_PONG, pktByteCounter));
                    return;
                }

                if (ptype === PTYPE_END) {
                    if (!this.authenticated) {
                        finishError(new Error(`A RouterBoard (${this.dstMac}) encerrou a sessão MAC-Telnet (usuário/senha incorretos ou MAC-Telnet desabilitado).`));
                    }
                    return;
                }

                if (ptype === PTYPE_ACK && !startSubmitted) {
                    startSubmitted = true;
                    // Gera par de chaves EC-SRP5 (Weierstrass Curve25519) para RouterOS 6.43+ / 6.48.6 / v7
                    const kp = mtweiKeygen();
                    this._ecPrivKey = kp.privkey;
                    this._ecClientPubKey = kp.publicKey; // 33 bytes

                    const cleanUser = this.username.split('+')[0];
                    const loginKeyBuf = Buffer.concat([
                        Buffer.from(cleanUser, 'utf8'),
                        Buffer.from([0x00]),
                        this._ecClientPubKey
                    ]);

                    const beginBundle = Buffer.concat([
                        this._buildControlSubPacket(CPTYPE_BEGIN_AUTH),
                        this._buildControlSubPacket(CPTYPE_ENCRYPTION_KEY, loginKeyBuf)
                    ]);
                    this._sendData(beginBundle);
                    return;
                }

                if (ptype === PTYPE_DATA) {
                    // Confirma recebimento dos bytes imediatamente com ACK e descarta duplicatas de reenvio UDP
                    const newAckCounter = pktByteCounter + payload.length;
                    const isDuplicateData = (payload.length > 0 && newAckCounter <= this.rxByteCounter);
                    if (newAckCounter > this.rxByteCounter) {
                        this.rxByteCounter = newAckCounter;
                    }
                    this._sendRawPacket(this._buildPacket(PTYPE_ACK, this.rxByteCounter));
                    if (isDuplicateData) return;

                    // Verifica se o payload contém subpacotes de controle (Magic 0x563412FF) no início
                    let textOffset = 0;
                    if (payload.length >= 9 && payload.subarray(0, 4).equals(MACTELNET_CONTROL_MAGIC)) {
                        while (textOffset + 9 <= payload.length && payload.subarray(textOffset, textOffset + 4).equals(MACTELNET_CONTROL_MAGIC)) {
                            const cptype = payload.readUInt8(textOffset + 4);
                            const clen = payload.readUInt32BE(textOffset + 5);
                            textOffset += 9;
                            const cdata = payload.subarray(textOffset, textOffset + clen);
                            textOffset += clen;

                            if (cptype === CPTYPE_ENCRYPTION_KEY && !this.authSent) {
                                this.authSent = true;
                                let passHash;
                                const cleanUser = this.username.split('+')[0];

                                if (clen === 49 && this._ecPrivKey && this._ecClientPubKey) {
                                    // Modo Moderno EC-SRP5 (RouterOS 6.43+ / 6.48.6 / v7): 33 bytes server_key + 16 bytes pass_salt
                                    const serverKey33 = cdata.subarray(0, 33);
                                    const passSalt16 = cdata.subarray(33, 49);
                                    const validator32 = mtweiId(cleanUser, this.password, passSalt16);
                                    passHash = mtweiDoCrypto(this._ecPrivKey, serverKey33, this._ecClientPubKey, validator32);
                                } else {
                                    // Modo Legado MD5 (RouterOS < 6.43): 16 bytes pass_salt -> 17 bytes (\x00 + MD5)
                                    const salt = cdata.subarray(0, 16);
                                    const md5 = crypto.createHash('md5');
                                    md5.update(Buffer.from([0x00]));
                                    md5.update(Buffer.from(this.password, 'utf8'));
                                    md5.update(salt);
                                    passHash = Buffer.concat([Buffer.from([0x00]), md5.digest()]);
                                }

                                const widthBuf = Buffer.alloc(2);
                                widthBuf.writeUInt16LE(200, 0);
                                const heightBuf = Buffer.alloc(2);
                                heightBuf.writeUInt16LE(80, 0);

                                // IMPORTANTE (mactelnet.c): o cálculo criptográfico EC-SRP5 (mtweiId) usa cleanUser ("admin"),
                                // mas o pacote CPTYPE_USERNAME envia "admin+ct200w" (+c = sem cores, +t = desativa sondagem VT100 \x1BZ que trava o prompt!)
                                const termLoginUser = `${cleanUser}+ct200w`;

                                const authBundle = Buffer.concat([
                                    this._buildControlSubPacket(CPTYPE_PASSWORD, passHash),
                                    this._buildControlSubPacket(CPTYPE_USERNAME, Buffer.from(termLoginUser, 'utf8')),
                                    this._buildControlSubPacket(CPTYPE_TERM_TYPE, Buffer.from('dumb', 'utf8')),
                                    this._buildControlSubPacket(CPTYPE_TERM_WIDTH, widthBuf),
                                    this._buildControlSubPacket(CPTYPE_TERM_HEIGHT, heightBuf)
                                ]);
                                this._sendData(authBundle);
                            } else if (cptype === CPTYPE_END_AUTH) {
                                // A RouterBoard confirmou autenticação EC-SRP5 e entrou em modo terminal!
                                this.endAuthReceived = true;
                                setTimeout(() => {
                                    if (!settled) {
                                        this._sendData(Buffer.from('\r', 'utf8'));
                                    }
                                }, 200);
                                setTimeout(() => {
                                    if (!settled && this.endAuthReceived && !/Login failed|invalid user/i.test(this.terminalOutput)) {
                                        finishSuccess();
                                    }
                                }, 650);
                            }
                        }
                    }

                    // Qualquer byte restante após os subpacotes de controle é texto do terminal RouterOS (MT_CPTYPE_PLAINDATA)
                    const plainPayload = payload.subarray(textOffset);
                    if (plainPayload.length === 0) return;

                    const rawStr = plainPayload.toString('utf8');
                    // Responde imediatamente à consulta ANSI Cursor Position Report (\x1B[6n) do RouterOS para liberar o prompt instantaneamente!
                    if (rawStr.includes('\x1B[6n')) {
                        this._sendData(Buffer.from('\x1B[24;80R', 'utf8'));
                    }

                    const textChunk = RouterOSMacTelnetClient.stripAnsi(rawStr);
                    this.terminalOutput += textChunk;

                    for (const fn of this._outputListeners) {
                        try { fn(textChunk, this.terminalOutput); } catch (_) {}
                    }

                    if (/Login failed|invalid user name or password/i.test(this.terminalOutput)) {
                        finishError(new Error(`Falha de autenticação MAC-Telnet em ${this.dstMac}: usuário ou senha incorretos.`));
                        return;
                    }

                    // Se houver pergunta de licença "[Y/n]:" em RB recém-resetada, responde "n"
                    if (/\[Y\/n\]/i.test(textChunk)) {
                        this._sendData(Buffer.from('n\r', 'utf8'));
                    }

                    // Conclui connect() assim que o prompt real [usuario@Identity] > aparecer
                    if (/\[[^\]]+@[^\]]+\]\s*>/i.test(this.terminalOutput)) {
                        finishSuccess();
                    }
                }
            };

            this.rxSocket.on('message', onPacket);
            this.socket.on('message', onPacket);

            const bindAddr = (this.localInterface.address && this.localInterface.address !== '0.0.0.0')
                ? this.localInterface.address
                : '0.0.0.0';

            this.rxSocket.bind(this.clientPort, '0.0.0.0', () => {
                this.socket.bind(this.clientPort, bindAddr, () => {
                    try {
                        this.socket.setBroadcast(true);
                        const startPkt = this._buildPacket(PTYPE_START, 0);
                        this._sendRawPacket(startPkt);
                    } catch (e) {
                        finishError(e);
                    }
                });
            });
        });
    }

    /**
     * Executa um comando CLI no terminal MAC-Telnet da RB e aguarda o retorno do prompt.
     */
    execCli(command, waitMs = 2500) {
        return new Promise((resolve, reject) => {
            if (!this.socket || !this.authenticated) {
                return reject(new Error('Sessão MAC-Telnet não está autenticada.'));
            }

            let bufferSinceCmd = '';
            const listener = (chunk) => {
                bufferSinceCmd += chunk;
            };
            this._outputListeners.push(listener);

            const cleanCmd = command.trim();
            this._sendData(Buffer.from(cleanCmd + '\r', 'utf8'));

            const start = Date.now();
            const interval = setInterval(() => {
                const elapsed = Date.now() - start;
                // Verifica se o prompt retornou após o envio do comando
                const lines = bufferSinceCmd.split('\n').map(l => l.trim()).filter(Boolean);
                const lastLine = lines[lines.length - 1] || '';
                const hasPrompt = /\[[^\]]+@[^\]]+\]\s*>\s*$/.test(lastLine) && elapsed >= 250;

                if (hasPrompt || elapsed >= waitMs) {
                    clearInterval(interval);
                    this._outputListeners = this._outputListeners.filter(l => l !== listener);
                    resolve(bufferSinceCmd.trim());
                }
            }, 100);
        });
    }

    /**
     * Fecha a sessão MAC-Telnet de forma limpa.
     */
    close() {
        if (this.socket) {
            try {
                const endPkt = this._buildPacket(PTYPE_END, this.txByteCounter);
                this._sendRawPacket(endPkt);
            } catch (_) {}
            try {
                this.socket.close();
            } catch (_) {}
            this.socket = null;
        }
        if (this.rxSocket) {
            try {
                this.rxSocket.close();
            } catch (_) {}
            this.rxSocket = null;
        }
        this.authenticated = false;
    }
}

/**
 * Conecta em uma RouterBoard resetada (sem IP / 0.0.0.0) usando seu endereço MAC (via MNDP + MAC-Telnet UDP 20561),
 * configura o IP na interface ativa, habilita a API 8728 e retorna o IP pronto para conexão ou executa comandos CLI.
 */
async function bootstrapOrExecViaMac({
    mac,
    username = 'admin',
    password = '',
    fallbackPasswords = [''],
    targetIpCidr = '192.168.88.1/24',
    cliCommandsToRun = []
}) {
    const cleanInputMac = normalizeMac(mac);
    if (!cleanInputMac) {
        throw new Error('Endereço MAC não informado ou inválido para conexão Camada 2.');
    }

    // 1. Descobre vizinhos MNDP na Camada 2 para identificar a porta exata conectada e a placa de rede local
    const mndpDevices = await discoverMndpNeighbors(1400);
    let matchedMndp = mndpDevices.find(d => d.mac === cleanInputMac)
        || mndpDevices.find(d => isSameRouterBoardMac(d.mac, cleanInputMac));

    // Se o MNDP já confirmou o MAC exato da porta conectada no cabo, usa diretamente esse MAC;
    // caso contrário, testa os MACs vizinhos da mesma RouterBoard.
    const candidateMacs = (matchedMndp && matchedMndp.mac)
        ? [matchedMndp.mac]
        : generateCandidatePortMacs(cleanInputMac).slice(0, 5);

    const localIfaces = getLocalIpv4Interfaces();
    const preferredIfaces = (matchedMndp && matchedMndp.localInterface)
        ? [matchedMndp.localInterface, ...localIfaces.filter(i => i.address !== matchedMndp.localInterface.address)]
        : localIfaces;

    const passwordsToTry = [...new Set([password || '', ...(fallbackPasswords || []), ''])];
    let connectedClient = null;
    let activeMac = null;
    let activeLocalIface = null;
    let usedPassword = password || '';
    let lastError = null;

    // 2. Tenta autenticar via MAC-Telnet (UDP 20561)
    outerLoop:
    for (const candidateMac of candidateMacs) {
        for (const iface of (preferredIfaces.length > 0 ? preferredIfaces : [null])) {
            for (const pwd of passwordsToTry) {
                const client = new RouterOSMacTelnetClient({
                    dstMac: candidateMac,
                    username,
                    password: pwd,
                    localInterface: iface,
                    timeout: 4500
                });
                try {
                    await client.connect();
                    connectedClient = client;
                    activeMac = candidateMac;
                    activeLocalIface = iface;
                    usedPassword = pwd;
                    break outerLoop;
                } catch (err) {
                    lastError = err;
                    client.close();
                    // Se o erro foi de Timeout neste adaptador de rede (ex: Wi-Fi não conectado à RB), pula para o próximo adaptador
                    if (err.message.includes('Timeout')) {
                        break;
                    }
                }
            }
        }
    }

    if (!connectedClient) {
        throw new Error(
            lastError
                ? lastError.message
                : `Não foi possível estabelecer sessão Camada 2 (MAC-Telnet UDP 20561) com o MAC ${cleanInputMac}.`
        );
    }

    try {
        // 3. Descobre qual interface da RB está com link ativo (running) ou foi reportada pelo MNDP
        const mndpIface = (matchedMndp && matchedMndp.interfaceName) ? matchedMndp.interfaceName.split(',')[0].trim() : '';
        const targetIfaceExpr = mndpIface
            ? `"${mndpIface}"`
            : '([/interface find where running=yes]->0)';

        const ipPlan = computeCompatibleBootstrapIp(activeLocalIface, targetIpCidr);

        // Aguarda 300ms e envia Enter para limpar qualquer banner inicial antes dos comandos de bootstrap
        await connectedClient.execCli('', 450);

        // 4. Garante que o serviço API 8728 está habilitado e atribui o IP de bootstrap na interface conectada
        await connectedClient.execCli(`/ip service set api disabled=no port=8728`, 900);
        await connectedClient.execCli(
            `/ip address add address=${ipPlan.primaryIpCidr} interface=${targetIfaceExpr} disabled=no comment="NETADMIN_MAC_BOOTSTRAP"`,
            1000
        );

        if (ipPlan.secondaryLinkIpCidr) {
            await connectedClient.execCli(
                `/ip address add address=${ipPlan.secondaryLinkIpCidr} interface=${targetIfaceExpr} disabled=no comment="NETADMIN_L2_LINK_TEMP"`,
                1000
            );
        }

        // 5. Se houver comandos CLI extras solicitados diretamente via MAC-Telnet, executa-os e coleta a saída
        const cliOutputs = [];
        for (const cmd of cliCommandsToRun) {
            const out = await connectedClient.execCli(cmd, 2200);
            cliOutputs.push({ command: cmd, output: out });
        }

        connectedClient.close();

        return {
            success: true,
            activeMac,
            usedPassword,
            mndpDevice: matchedMndp || null,
            bootstrappedPrimaryIp: ipPlan.primaryIpCidr.split('/')[0],
            bootstrappedReachableIp: ipPlan.reachableIp || ipPlan.primaryIpCidr.split('/')[0],
            interfaceUsed: mndpIface || 'running-port',
            cliOutputs
        };
    } finally {
        connectedClient.close();
    }
}

module.exports = {
    normalizeMac,
    isSameRouterBoardMac,
    generateCandidatePortMacs,
    getLocalIpv4Interfaces,
    discoverMndpNeighbors,
    RouterOSMacTelnetClient,
    bootstrapOrExecViaMac
};

