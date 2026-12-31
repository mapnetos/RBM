/**
 * @fileoverview Módulo Backend 3: Cliente REST API para MikroTik RouterOS v7.1+ (HTTP/HTTPS).
 * Utilizado como canal alternativo quando a porta 8728 está filtrada mas HTTP (80) ou HTTPS (443) estão acessíveis.
 */

const http = require('node:http');
const https = require('node:https');

class RouterOSRestClient {
    constructor(options = {}) {
        this.host = options.host;
        this.port = Number(options.port) || (options.useHttps ? 443 : 80);
        this.username = options.username || 'admin';
        this.password = options.password !== undefined ? String(options.password) : '';
        this.useHttps = Boolean(options.useHttps || this.port === 443);
        this.timeout = options.timeout || 5000;
    }

    /**
     * Faz uma requisição HTTP/HTTPS Basic Auth contra o endpoint /rest/... do RouterOS v7.
     * @param {string} method GET, POST, PATCH, DELETE
     * @param {string} endpoint Ex: '/system/identity' ou '/ip/address'
     * @param {Object|null} body Corpo JSON
     */
    request(method, endpoint, body = null) {
        return new Promise((resolve, reject) => {
            const client = this.useHttps ? https : http;
            const auth = Buffer.from(`${this.username}:${this.password}`).toString('base64');
            const cleanEndpoint = endpoint.startsWith('/') ? endpoint : `/${endpoint}`;

            const reqOptions = {
                hostname: this.host,
                port: this.port,
                path: `/rest${cleanEndpoint}`,
                method,
                timeout: this.timeout,
                rejectUnauthorized: false,
                headers: {
                    'Authorization': `Basic ${auth}`,
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                }
            };

            const req = client.request(reqOptions, (res) => {
                let raw = '';
                res.on('data', chunk => { raw += chunk; });
                res.on('end', () => {
                    if (res.statusCode >= 200 && res.statusCode < 300) {
                        try {
                            resolve(raw ? JSON.parse(raw) : {});
                        } catch (_) {
                            resolve(raw);
                        }
                    } else {
                        reject(new Error(`RouterOS REST HTTP ${res.statusCode}: ${raw}`));
                    }
                });
            });

            req.on('timeout', () => {
                req.destroy();
                reject(new Error(`Timeout na requisição REST RouterOS (${this.host}:${this.port})`));
            });

            req.on('error', reject);

            if (body) {
                req.write(JSON.stringify(body));
            }
            req.end();
        });
    }

    async testConnection() {
        const identity = await this.request('GET', '/system/identity');
        const resource = await this.request('GET', '/system/resource');
        return { identity, resource };
    }
}

module.exports = { RouterOSRestClient };

