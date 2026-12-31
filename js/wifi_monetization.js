/**
 * @fileoverview Módulo de Monetização WiFi (Hotspot / Vouchers) inspirado no MKController.
 * Gera planos, códigos de vouchers, script RouterOS para /ip hotspot user + user profile,
 * script opcional de Hotspot básico e layout imprimível dos vouchers.
 */

class WifiMonetization {
    static escapeHtml(value) {
        return String(value === undefined || value === null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    static escapeRosString(value) {
        return String(value === undefined || value === null ? '' : value)
            .replace(/\\/g, '\\\\')
            .replace(/"/g, '\\"')
            .replace(/\$/g, '\\$')
            .replace(/\r?\n/g, ' ');
    }

    static q(value) {
        return `"${this.escapeRosString(value)}"`;
    }

    static slug(value) {
        return String(value || 'plano').trim().toLowerCase()
            .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
            .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').substring(0, 28) || 'plano';
    }

    static randomChars(length, alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789') {
        let out = '';
        const arr = new Uint32Array(length);
        if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
            crypto.getRandomValues(arr);
            for (let i = 0; i < length; i++) out += alphabet[arr[i] % alphabet.length];
        } else {
            for (let i = 0; i < length; i++) out += alphabet[Math.floor(Math.random() * alphabet.length)];
        }
        return out;
    }

    static generateVoucherCode(prefix = '', existingCodes = new Set()) {
        const cleanPrefix = String(prefix || '').toUpperCase().replace(/[^A-Z0-9]/g, '').substring(0, 6);
        for (let attempt = 0; attempt < 50; attempt++) {
            const raw = `${cleanPrefix}${cleanPrefix ? '-' : ''}${this.randomChars(4)}-${this.randomChars(4)}`;
            if (!existingCodes.has(raw)) return raw;
        }
        return `${cleanPrefix}${cleanPrefix ? '-' : ''}${Date.now().toString(36).toUpperCase()}`;
    }

    static generateVoucherPassword() {
        return this.randomChars(6, '23456789ABCDEFGHJKLMNPQRSTUVWXYZ');
    }

    static formatRouterOsTime(minutes) {
        const totalSec = Math.max(60, Math.round((Number(minutes) || 60) * 60));
        const days = Math.floor(totalSec / 86400);
        const rem = totalSec % 86400;
        const hh = String(Math.floor(rem / 3600)).padStart(2, '0');
        const mm = String(Math.floor((rem % 3600) / 60)).padStart(2, '0');
        const ss = String(rem % 60).padStart(2, '0');
        return days > 0 ? `${days}d${hh}:${mm}:${ss}` : `${hh}:${mm}:${ss}`;
    }

    static getProfileName(plan) {
        return `RBM-WIFI-${this.slug(plan.name)}`;
    }

    static getVoucherStats(batch) {
        const vouchers = Array.isArray(batch.vouchers) ? batch.vouchers : [];
        const soldVouchers = vouchers.filter(v => v.sold);
        const price = Number(batch.priceSnapshot !== undefined ? batch.priceSnapshot : 0) || 0;
        const totalValue = vouchers.length * price;
        const revenue = soldVouchers.length * price;
        return {
            total: vouchers.length,
            sold: soldVouchers.length,
            available: vouchers.length - soldVouchers.length,
            price,
            totalValue,
            revenue
        };
    }

    static buildHotspotScript({ equipment = {}, plan = {}, batch = {}, includeSetup = false }) {
        const alias = equipment.companyAlias || 'RB';
        const planName = plan.name || batch.planName || 'Plano WiFi';
        const profileName = this.getProfileName(plan);
        const rateLimit = String(plan.rateLimitKbps || plan.rateLimit || '2M/2M').trim();
        const durationMin = Number(plan.durationMinutes) || 60;
        const uptime = this.formatRouterOsTime(durationMin);
        const dataLimitMb = Number(plan.dataLimitMB) || 0;
        const bytesLimit = dataLimitMb > 0 ? String(Math.round(dataLimitMb * 1024 * 1024)) : '';
        const sharedUsers = Math.max(1, Number(plan.sharedUsers) || 1);
        const vouchers = Array.isArray(batch.vouchers) ? batch.vouchers : [];
        const commentBase = `RBM_VOUCHER ${batch.id || ''}`.trim();

        const lines = [];
        lines.push('# ==============================================================================');
        lines.push('# NETADMIN RB PRO - MONETIZACAO WIFI / HOTSPOT VOUCHERS');
        lines.push(`# Equipamento: ${alias}`);
        lines.push(`# Plano: ${planName} | Duracao: ${durationMin} min | Rate: ${rateLimit} | Dados: ${dataLimitMb > 0 ? `${dataLimitMb} MB` : 'ilimitado'}`);
        lines.push(`# Lote: ${batch.id || 'N/A'} | Quantidade: ${vouchers.length}`);
        lines.push(`# Gerado em: ${new Date().toLocaleString('pt-BR')} (NetAdmin RB Pro v${window.RouterOSGenerator ? window.RouterOSGenerator.VERSION : '5.0.0'})`);
        lines.push('# ==============================================================================');
        lines.push('# Pre-requisito: pacote Hotspot habilitado na RB. Se o Hotspot ainda nao existir,');
        lines.push('# use a opcao de configurar Hotspot basico ou execute /ip hotspot setup via WinBox.');
        lines.push('');

        if (includeSetup) {
            const netIfaces = Array.isArray(equipment.networkInterfaces) ? equipment.networkInterfaces : [];
            const bridge = netIfaces.find(i => i.type === 'bridge') || { name: 'Bridge_LAN', ip: equipment.bridgeLanIp || '192.168.1.1/24' };
            const details = window.RouterOSGenerator ? window.RouterOSGenerator.parseCidrDetails(bridge.ip || '192.168.1.1/24', true, bridge.dhcpPool || '100-250') : {};
            const hotspotAddress = details.gatewayIp || String(bridge.ip || '192.168.1.1/24').split('/')[0];
            const poolName = `pool-${bridge.name || 'Bridge_LAN'}`;
            lines.push('# --- Configuracao basica opcional de Hotspot na Bridge principal ---');
            lines.push(':if ([:len [/ip hotspot find name="rbm-hotspot"]] = 0) do={');
            lines.push(`  :if ([:len [/ip hotspot profile find name="rbm-hotspot-profile"]] = 0) do={ /ip hotspot profile add name="rbm-hotspot-profile" hotspot-address=${hotspotAddress} dns-name="login.wifi" html-directory=hotspot login-by=http-chap,cookie }`);
            lines.push(`  /ip hotspot add name="rbm-hotspot" interface=${this.q(bridge.name || 'Bridge_LAN')} address-pool=${this.q(poolName)} profile="rbm-hotspot-profile" disabled=no`);
            lines.push('}');
            lines.push('');
        }

        lines.push('# --- Perfil do plano (rate-limit / usuarios simultaneos) ---');
        lines.push(`:if ([:len [/ip hotspot user profile find name=${this.q(profileName)}]] > 0) do={`);
        lines.push(`  /ip hotspot user profile set [find name=${this.q(profileName)}] rate-limit=${this.q(rateLimit)} shared-users=${sharedUsers}`);
        lines.push('} else={');
        lines.push(`  /ip hotspot user profile add name=${this.q(profileName)} rate-limit=${this.q(rateLimit)} shared-users=${sharedUsers}`);
        lines.push('}');
        lines.push('');
        lines.push('# --- Vouchers do lote ---');
        for (const v of vouchers) {
            const u = v.code;
            const p = v.password || v.code;
            const comment = `${commentBase} ${v.code}`;
            lines.push(`:if ([:len [/ip hotspot user find name=${this.q(u)}]] > 0) do={`);
            lines.push(`  /ip hotspot user set [find name=${this.q(u)}] password=${this.q(p)} profile=${this.q(profileName)} limit-uptime=${uptime}${bytesLimit ? ` limit-bytes-total=${bytesLimit}` : ''} comment=${this.q(comment)} disabled=no`);
            lines.push('} else={');
            lines.push(`  /ip hotspot user add name=${this.q(u)} password=${this.q(p)} profile=${this.q(profileName)} limit-uptime=${uptime}${bytesLimit ? ` limit-bytes-total=${bytesLimit}` : ''} comment=${this.q(comment)} disabled=no`);
            lines.push('}');
        }
        lines.push('');
        lines.push('# Dica: para revogar um voucher vendido/consumido, remova o usuario em /ip hotspot user.');
        return lines.join('\n');
    }

    static buildPrintableVouchersHtml({ equipment = {}, plan = {}, batch = {} }) {
        const esc = (v) => this.escapeHtml(v);
        const price = Number(batch.priceSnapshot !== undefined ? batch.priceSnapshot : plan.price) || 0;
        const duration = Number(plan.durationMinutes) || 0;
        const durationLabel = duration >= 1440 ? `${Math.round(duration / 1440)} dia(s)` : (duration >= 60 ? `${Math.round(duration / 60)} hora(s)` : `${duration} min`);
        const cards = (batch.vouchers || []).map(v => `
            <div class="voucher-card">
                <div class="brand">${esc(equipment.companyAlias || 'WiFi')}</div>
                <div class="plan">${esc(plan.name || batch.planName || 'WiFi')}</div>
                <div class="code">${esc(v.code)}</div>
                <div class="pass">Senha: <strong>${esc(v.password || v.code)}</strong></div>
                <div class="meta"><span>${esc(durationLabel)}</span><span>${plan.rateLimitKbps || plan.rateLimit || '2M/2M'}</span><span>${plan.dataLimitMB ? `${esc(plan.dataLimitMB)} MB` : 'Ilimitado'}</span></div>
                <div class="price">${price > 0 ? `R$ ${price.toFixed(2).replace('.', ',')}` : 'Cortesia'}</div>
                <div class="foot">Conecte na rede WiFi e informe codigo e senha.</div>
            </div>
        `).join('');
        return `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Vouchers WiFi - ${esc(equipment.companyAlias || '')} - ${esc(batch.id || '')}</title>
<style>
  *{box-sizing:border-box} body{font-family:Arial,Helvetica,sans-serif;margin:12px;color:#111827;background:#fff}
  h1{font-size:16px;margin:0 0 4px} .sub{font-size:11px;color:#475569;margin-bottom:10px}
  .grid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
  .voucher-card{border:1px dashed #334155;border-radius:10px;padding:10px;text-align:center;break-inside:avoid;page-break-inside:avoid}
  .brand{font-size:11px;font-weight:700;text-transform:uppercase;color:#2563eb;letter-spacing:.05em}
  .plan{font-size:12px;font-weight:700;margin:3px 0 6px}
  .code{font-family:Consolas,monospace;font-size:17px;font-weight:800;letter-spacing:.03em;background:#f1f5f9;border-radius:6px;padding:5px 4px;margin-bottom:5px}
  .pass{font-size:11px;font-family:Consolas,monospace;margin-bottom:4px}
  .meta{display:flex;justify-content:center;gap:6px;font-size:9px;color:#475569;flex-wrap:wrap}
  .price{font-size:13px;font-weight:800;margin-top:5px}
  .foot{font-size:9px;color:#64748b;margin-top:4px}
  @media print { body{margin:4mm} .grid{grid-template-columns:repeat(3,1fr);gap:5mm} }
</style></head>
<body>
<h1>Vouchers WiFi — ${esc(equipment.companyAlias || '')} (${esc(equipment.companyName || '')})</h1>
<div class="sub">Lote ${esc(batch.id || '')} • Plano ${esc(plan.name || batch.planName || '')} • ${(batch.vouchers || []).length} voucher(s) • Gerado em ${esc(new Date().toLocaleString('pt-BR'))}</div>
<div class="grid">${cards}</div>
<script>window.onload = () => setTimeout(() => window.print(), 350);<\/script>
</body></html>`;
    }
}

window.WifiMonetization = WifiMonetization;
