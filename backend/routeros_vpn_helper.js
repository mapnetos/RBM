/**
 * @fileoverview Módulo de Provisionamento VPN Corporativa Lansoft (OpenVPN com certificado / WireGuard).
 * Usado tanto na Etapa 8 online (API Binária 8728) quanto na aplicação seletiva/incremental.
 */

const { readVpnCertificate, sanitizeCertFileName } = require('./vpn_cert_store');

function normalizeVpnConfig(equipment = {}) {
    const raw = (equipment.vpnConfig && typeof equipment.vpnConfig === 'object') ? equipment.vpnConfig : {};
    const alias = String(equipment.companyAlias || 'rb').trim().toLowerCase().replace(/\s+/g, '-');
    const type = String(raw.type || 'openvpn').toLowerCase() === 'wireguard' ? 'wireguard' : 'openvpn';
    const enabled = equipment.vpnLansoft !== undefined ? Boolean(equipment.vpnLansoft) : (raw.enabled !== undefined ? Boolean(raw.enabled) : true);
    const hasExplicitType = Boolean(raw.type);
    let connectTo = String(raw.connectTo || '187.49.176.134').trim() || '187.49.176.134';
    // Migração suave de cadastros antigos que ficaram com o DNS padrão antigo: passa a exibir o IP atual da Lansoft.
    if (!hasExplicitType && connectTo.toLowerCase() === 'vpn.lansoft.com.br') {
        connectTo = '187.49.176.134';
    }
    const certFileName = String(raw.certificateFileName || '').trim();
    const defaultCertName = certFileName ? certFileName.replace(/\.[^.]+$/, '') : '';
    return {
        enabled,
        type,
        name: String(raw.name || (type === 'wireguard' ? 'wg-lansoft' : 'vpn-lansoft')).trim(),
        connectTo,
        port: String(raw.port || (type === 'wireguard' ? '51820' : '1195')).trim(),
        mode: ['ip', 'tap'].includes(String(raw.mode || '').toLowerCase()) ? String(raw.mode).toLowerCase() : 'ip',
        user: String(raw.user || 'ary').trim(),
        password: raw.password !== undefined ? String(raw.password) : '',
        profile: String(raw.profile || 'default').trim(),
        certificateFileName: certFileName,
        certificateFolder: String(raw.certificateFolder || '').trim(),
        certificateName: String(raw.certificateName || defaultCertName).trim(),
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

function quoteRosScript(value) {
    return `"${String(value === undefined || value === null ? '' : value)
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"')
        .replace(/\$/g, '\\$')
        .replace(/\r?\n/g, ' ')}"`;
}

/**
 * Garante que o arquivo de certificado OpenVPN esteja na pasta da empresa/equipamento,
 * seja enviado para a RB (arquivo texto PEM/CRT), importado em /certificate e renomeado
 * para o nome configurado (ex: fbclientes-cert) usado pelo /interface ovpn-client.
 */
async function ensureOpenVpnCertificateOnRb(client, equipment, vpnCfg, rootDir) {
    if (!vpnCfg.certificateFileName) {
        throw new Error('VPN OpenVPN ativa sem arquivo de certificado anexado. Anexe o certificado no cadastro do equipamento.');
    }
    const certFileName = sanitizeCertFileName(vpnCfg.certificateFileName);
    const certName = (vpnCfg.certificateName || certFileName.replace(/\.[^.]+$/, '')).trim();
    const folder = vpnCfg.certificateFolder || equipment.companyAlias || 'equipamento';
    const cert = readVpnCertificate(rootDir, folder, certFileName);

    // Se o certificado já está importado na RB com o nome esperado, não reenvia.
    let certRes = await client.sendCommand(['/certificate/print']);
    if ((certRes.records || []).some(c => String(c.name || '') === certName)) {
        return certName;
    }

    if (cert.buffer.includes(0)) {
        throw new Error(`O certificado ${cert.relativePath} parece ser binário (.p12/.pfx). Para envio automático via API use um arquivo PEM/CRT texto (ex.: fbclientes-cert.crt).`);
    }
    const pemText = cert.buffer.toString('utf8');
    const remoteFileName = cert.fileName;

    // Garante o arquivo na raiz de Files da RB e grava o conteúdo PEM.
    let fileRes = await client.sendCommand(['/file/print']);
    let fileRec = (fileRes.records || []).find(f => f.name === remoteFileName);
    if (!fileRec) {
        await client.executeCliScript(`/file print file=${quoteRosScript(remoteFileName)}\r\n:delay 1s\r\n`);
        fileRes = await client.sendCommand(['/file/print']);
        fileRec = (fileRes.records || []).find(f => f.name === remoteFileName);
    }
    if (!fileRec || !fileRec['.id']) {
        throw new Error(`Não foi possível criar o arquivo ${remoteFileName} em Files na RB para importar o certificado.`);
    }
    await client.sendCommand([
        '/file/set',
        `=.id=${fileRec['.id']}`,
        `=contents=${pemText}`
    ]);

    const pass = String(vpnCfg.certificatePassphrase || '');
    const importLine = `/certificate import file-name=${quoteRosScript(remoteFileName)}${pass ? ` passphrase=${quoteRosScript(pass)}` : ''}`;
    await client.executeCliScript(`${importLine}\r\n:delay 1s\r\n`);

    certRes = await client.sendCommand(['/certificate/print']);
    const records = certRes.records || [];
    let imported = records.find(c => String(c.name || '') === certName);
    if (!imported) {
        const baseName = remoteFileName.replace(/\.[^.]+$/, '').toLowerCase();
        imported = records.find(c => {
            const n = String(c.name || '').toLowerCase();
            return n === baseName || n.includes(baseName) || String(c['common-name'] || '').toLowerCase() === certName.toLowerCase();
        });
    }
    if (!imported) {
        throw new Error(`Certificado importado na RB, porém não localizado em /certificate com o nome '${certName}'. Verifique o arquivo ${remoteFileName}.`);
    }
    if (String(imported.name || '') !== certName && imported['.id']) {
        await client.sendCommand([
            '/certificate/set',
            `=.id=${imported['.id']}`,
            `=name=${certName}`
        ]);
    }
    return certName;
}

async function applyOpenVpnOnRb(client, equipment, vpnCfg, rootDir) {
    const certName = await ensureOpenVpnCertificateOnRb(client, equipment, vpnCfg, rootDir);
    const vpnName = vpnCfg.name || 'vpn-lansoft';
    const ovpnRes = await client.sendCommand(['/interface/ovpn-client/print']);
    const existing = (ovpnRes.records || []).find(l => l.name === vpnName || l.name === 'vpn-lansoft');

    const attrs = {
        name: vpnName,
        'connect-to': vpnCfg.connectTo || '187.49.176.134',
        port: String(vpnCfg.port || '1195'),
        mode: vpnCfg.mode || 'ip',
        user: vpnCfg.user || 'ary',
        password: vpnCfg.password || '',
        profile: vpnCfg.profile || 'default',
        certificate: certName,
        'verify-server-certificate': vpnCfg.verifyServerCertificate ? 'yes' : 'no',
        auth: vpnCfg.auth || 'sha1',
        cipher: vpnCfg.cipher || 'aes256',
        'use-peer-dns': vpnCfg.usePeerDns === false ? 'no' : 'yes',
        'add-default-route': vpnCfg.addDefaultRoute ? 'yes' : 'no',
        disabled: 'no',
        comment: 'VPN Corporativa Lansoft (OpenVPN)'
    };

    if (existing && existing['.id']) {
        const words = ['/interface/ovpn-client/set', `=.id=${existing['.id']}`];
        for (const [k, v] of Object.entries(attrs)) words.push(`=${k}=${v}`);
        await client.sendCommand(words);
    } else {
        const words = ['/interface/ovpn-client/add'];
        for (const [k, v] of Object.entries(attrs)) words.push(`=${k}=${v}`);
        await client.sendCommand(words);
    }

    return {
        type: 'openvpn',
        name: vpnName,
        server: attrs['connect-to'],
        port: attrs.port,
        certificate: certName,
        message: `VPN Corporativa Lansoft (OpenVPN) '${vpnName}' -> ${attrs['connect-to']}:${attrs.port} (certificado '${certName}') aplicada e ativa.`
    };
}

async function applyWireGuardOnRb(client, equipment, vpnCfg, rootDir) {
    const vpnName = vpnCfg.name || 'wg-lansoft';
    if (!vpnCfg.wgPrivateKey || !vpnCfg.wgPeerPublicKey || !vpnCfg.wgAddress) {
        throw new Error('VPN WireGuard incompleta: informe chave privada, IP da interface WireGuard e chave pública do peer.');
    }
    let wgRes;
    try {
        wgRes = await client.sendCommand(['/interface/wireguard/print']);
    } catch (err) {
        throw new Error(`WireGuard não disponível nesta RouterBoard (requer RouterOS v7): ${err.message}`);
    }
    const existing = (wgRes.records || []).find(w => w.name === vpnName || w.name === 'wg-lansoft');

    const ifaceAttrs = {
        name: vpnName,
        'private-key': vpnCfg.wgPrivateKey,
        disabled: 'no',
        comment: 'VPN Corporativa Lansoft (WireGuard)'
    };
    if (vpnCfg.wgListenPort) ifaceAttrs['listen-port'] = String(vpnCfg.wgListenPort);

    if (existing && existing['.id']) {
        const words = ['/interface/wireguard/set', `=.id=${existing['.id']}`];
        for (const [k, v] of Object.entries(ifaceAttrs)) words.push(`=${k}=${v}`);
        await client.sendCommand(words);
    } else {
        const words = ['/interface/wireguard/add'];
        for (const [k, v] of Object.entries(ifaceAttrs)) words.push(`=${k}=${v}`);
        await client.sendCommand(words);
    }

    // Endereço IP da interface WireGuard
    const ipRes = await client.sendCommand(['/ip/address/print']);
    const exactIp = (ipRes.records || []).find(r => r.address === vpnCfg.wgAddress && r.interface === vpnName);
    if (exactIp && exactIp['.id']) {
        await client.sendCommand(['/ip/address/set', `=.id=${exactIp['.id']}`, '=disabled=no', '=comment=Endereco VPN WireGuard Lansoft']).catch(() => {});
    } else {
        const sameIfaceIp = (ipRes.records || []).find(r => r.interface === vpnName);
        if (sameIfaceIp && sameIfaceIp['.id']) {
            await client.sendCommand([
                '/ip/address/set',
                `=.id=${sameIfaceIp['.id']}`,
                `=address=${vpnCfg.wgAddress}`,
                '=disabled=no',
                '=comment=Endereco VPN WireGuard Lansoft'
            ]);
        } else {
            await client.sendCommand([
                '/ip/address/add',
                `=address=${vpnCfg.wgAddress}`,
                `=interface=${vpnName}`,
                '=comment=Endereco VPN WireGuard Lansoft'
            ]);
        }
    }

    // Peer WireGuard
    const peersRes = await client.sendCommand(['/interface/wireguard/peers/print']);
    const existingPeer = (peersRes.records || []).find(p =>
        p.interface === vpnName && (String(p['public-key'] || '') === vpnCfg.wgPeerPublicKey || !p['public-key'])
    ) || (peersRes.records || []).find(p => p.interface === vpnName);

    const peerAttrs = {
        interface: vpnName,
        'public-key': vpnCfg.wgPeerPublicKey,
        'endpoint-address': vpnCfg.connectTo || '187.49.176.134',
        'endpoint-port': String(vpnCfg.port || '51820'),
        'allowed-address': vpnCfg.wgAllowedAddress || '0.0.0.0/0',
        'persistent-keepalive': vpnCfg.wgPersistentKeepalive || '25s',
        disabled: 'no',
        comment: 'Peer Lansoft WireGuard'
    };
    if (vpnCfg.wgPresharedKey) peerAttrs['preshared-key'] = vpnCfg.wgPresharedKey;

    if (existingPeer && existingPeer['.id']) {
        const words = ['/interface/wireguard/peers/set', `=.id=${existingPeer['.id']}`];
        for (const [k, v] of Object.entries(peerAttrs)) words.push(`=${k}=${v}`);
        await client.sendCommand(words);
    } else {
        const words = ['/interface/wireguard/peers/add'];
        for (const [k, v] of Object.entries(peerAttrs)) words.push(`=${k}=${v}`);
        await client.sendCommand(words);
    }

    return {
        type: 'wireguard',
        name: vpnName,
        server: peerAttrs['endpoint-address'],
        port: peerAttrs['endpoint-port'],
        message: `VPN Corporativa Lansoft (WireGuard) '${vpnName}' -> ${peerAttrs['endpoint-address']}:${peerAttrs['endpoint-port']} aplicada e ativa.`
    };
}

async function applyVpnConfigurationOnRb(client, equipment = {}, options = {}) {
    const vpnCfg = normalizeVpnConfig(equipment);
    if (!vpnCfg.enabled) {
        return { enabled: false, message: 'VPN Corporativa Lansoft desativada no cadastro.' };
    }
    const rootDir = options.rootDir || require('node:path').join(__dirname, '..');
    if (vpnCfg.type === 'wireguard') {
        return { enabled: true, ...(await applyWireGuardOnRb(client, equipment, vpnCfg, rootDir)) };
    }
    return { enabled: true, ...(await applyOpenVpnOnRb(client, equipment, vpnCfg, rootDir)) };
}

module.exports = {
    normalizeVpnConfig,
    quoteRosScript,
    ensureOpenVpnCertificateOnRb,
    applyVpnConfigurationOnRb
};
