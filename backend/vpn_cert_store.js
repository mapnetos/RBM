/**
 * @fileoverview Armazenamento local de certificados VPN por empresa/equipamento.
 * Estrutura: data/certificados/<ALIAS_EQUIPAMENTO>/<arquivo>
 */

const fs = require('node:fs');
const path = require('node:path');

const ALLOWED_CERT_EXTENSIONS = ['.crt', '.pem', '.key', '.cer', '.ovpn', '.p12', '.pfx'];
const MAX_CERT_BYTES = 2 * 1024 * 1024;

function sanitizeFolderName(alias) {
    const clean = String(alias || 'equipamento')
        .trim()
        .replace(/[^a-zA-Z0-9._-]+/g, '_')
        .replace(/^_+|_+$/g, '');
    return clean || 'equipamento';
}

function sanitizeCertFileName(fileName) {
    const base = path.basename(String(fileName || 'certificado.crt')).trim();
    const clean = base
        .replace(/[^a-zA-Z0-9._-]+/g, '_')
        .replace(/^_+|_+$/g, '');
    if (!clean) return 'certificado.crt';
    const ext = path.extname(clean).toLowerCase();
    if (!ALLOWED_CERT_EXTENSIONS.includes(ext)) {
        throw new Error(`Extensão de certificado não permitida (.${ext.replace('.', '') || 'sem extensão'}). Use ${ALLOWED_CERT_EXTENSIONS.join(', ')}.`);
    }
    return clean;
}

function getCertificatesRoot(rootDir) {
    return path.join(rootDir, 'data', 'certificados');
}

function resolveCertificatePath(rootDir, folderOrAlias, fileName) {
    const folder = sanitizeFolderName(folderOrAlias);
    const safeName = sanitizeCertFileName(fileName);
    const root = getCertificatesRoot(rootDir);
    return {
        folder,
        fileName: safeName,
        absolutePath: path.join(root, folder, safeName),
        relativePath: `data/certificados/${folder}/${safeName}`
    };
}

function saveVpnCertificate(rootDir, { alias, folder, fileName, contentBase64 }) {
    const resolved = resolveCertificatePath(rootDir, folder || alias, fileName);
    const buffer = Buffer.from(String(contentBase64 || ''), 'base64');
    if (!buffer.length) {
        throw new Error('Arquivo de certificado vazio.');
    }
    if (buffer.length > MAX_CERT_BYTES) {
        throw new Error('Arquivo de certificado excede o limite de 2 MB.');
    }
    fs.mkdirSync(path.dirname(resolved.absolutePath), { recursive: true });
    fs.writeFileSync(resolved.absolutePath, buffer);
    return {
        folderName: resolved.folder,
        fileName: resolved.fileName,
        relativePath: resolved.relativePath,
        sizeBytes: buffer.length
    };
}

function readVpnCertificate(rootDir, folderOrAlias, fileName) {
    const resolved = resolveCertificatePath(rootDir, folderOrAlias, fileName);
    if (!fs.existsSync(resolved.absolutePath)) {
        throw new Error(`Certificado não encontrado em ${resolved.relativePath}. Anexe o arquivo novamente no cadastro do equipamento.`);
    }
    return { ...resolved, buffer: fs.readFileSync(resolved.absolutePath) };
}

module.exports = {
    ALLOWED_CERT_EXTENSIONS,
    MAX_CERT_BYTES,
    sanitizeFolderName,
    sanitizeCertFileName,
    getCertificatesRoot,
    resolveCertificatePath,
    saveVpnCertificate,
    readVpnCertificate
};
