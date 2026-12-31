/**
 * @fileoverview Módulo Backend 1: Camada de Persistência Local (SQLite Embarcado, JSON Atômico e Cofre TXT).
 * Garante armazenamento transacional ACID em disco local sem dependências externas.
 */

const fs = require('node:fs');
const path = require('node:path');

class DbStorage {
    constructor(rootDir) {
        this.rootDir = rootDir;
        this.dataDir = path.join(rootDir, 'data');
        this.scriptsDir = path.join(this.dataDir, 'scripts');
        this.jsonDbPath = path.join(this.dataDir, 'rbm_db.json');
        this.sqliteDbPath = path.join(this.dataDir, 'rbm.sqlite');
        this.credentialsTxtPath = path.join(this.dataDir, 'senhas_provisionadas.txt');
        this.sqliteDb = null;

        this._ensureDirectories();
        this._initSqlite();
    }

    _ensureDirectories() {
        if (!fs.existsSync(this.dataDir)) {
            fs.mkdirSync(this.dataDir, { recursive: true });
        }
        if (!fs.existsSync(this.scriptsDir)) {
            fs.mkdirSync(this.scriptsDir, { recursive: true });
        }
    }

    _initSqlite() {
        try {
            const { DatabaseSync } = require('node:sqlite');
            this.sqliteDb = new DatabaseSync(this.sqliteDbPath);
            this.sqliteDb.exec(`
                CREATE TABLE IF NOT EXISTS kv_store (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS credentials_vault (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    equipment_id TEXT NOT NULL,
                    company_alias TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    admin_password TEXT NOT NULL,
                    lansoft_password TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS execution_logs (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    equipment_id TEXT NOT NULL,
                    equipment_alias TEXT NOT NULL,
                    type TEXT NOT NULL,
                    step TEXT NOT NULL,
                    message TEXT NOT NULL
                );
            `);
        } catch (_) {
            this.sqliteDb = null;
        }
    }

    saveState(state) {
        const serialized = JSON.stringify(state, null, 2);
        const tempPath = this.jsonDbPath + '.tmp';
        fs.writeFileSync(tempPath, serialized, 'utf-8');
        fs.renameSync(tempPath, this.jsonDbPath);

        if (this.sqliteDb) {
            const stmt = this.sqliteDb.prepare(`
                INSERT INTO kv_store (key, value, updated_at)
                VALUES ('main_state', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            `);
            stmt.run(serialized, new Date().toISOString());
        }
    }

    loadState() {
        if (this.sqliteDb) {
            try {
                const row = this.sqliteDb.prepare(`SELECT value FROM kv_store WHERE key = 'main_state'`).get();
                if (row && row.value) {
                    return JSON.parse(row.value);
                }
            } catch (_) { /* fallback para JSON */ }
        }
        if (fs.existsSync(this.jsonDbPath)) {
            try {
                return JSON.parse(fs.readFileSync(this.jsonDbPath, 'utf-8'));
            } catch (_) {
                return null;
            }
        }
        return null;
    }

    /**
     * REGRA CRÍTICA: Salva a senha gerada para admin e Lansoft no arquivo TXT e no banco SQLite
     * ANTES de aplicar na RouterBoard física.
     */
    saveCredentialsBeforeApply(record) {
        const timestamp = record.timestamp || new Date().toLocaleString('pt-BR');
        const line = record.txtLine || `[${timestamp}] RB: ${record.companyAlias} (ID: ${record.equipmentId} | IP: ${record.ip}) -> admin: ${record.adminPassword} | Lansoft: ${record.lansoftPassword}`;
        fs.appendFileSync(this.credentialsTxtPath, line + '\r\n', 'utf-8');

        if (this.sqliteDb) {
            try {
                const stmt = this.sqliteDb.prepare(`
                    INSERT OR REPLACE INTO credentials_vault
                    (id, timestamp, equipment_id, company_alias, ip, admin_password, lansoft_password)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                `);
                stmt.run(
                    String(record.id || 'CRED-' + Date.now()),
                    String(timestamp),
                    String(record.equipmentId || ''),
                    String(record.companyAlias || ''),
                    String(record.ip || ''),
                    String(record.adminPassword || ''),
                    String(record.lansoftPassword || '')
                );
            } catch (_) { /* ignore */ }
        }

        return {
            savedToFile: this.credentialsTxtPath,
            line
        };
    }

    /**
     * Salva cópia física do script .rsc gerado em data/scripts/ para auditoria e histórico.
     */
    saveGeneratedRscFile(alias, rscContent) {
        const cleanName = (alias || 'rb').replace(/[^a-zA-Z0-9_-]/g, '_').toLowerCase();
        const fileName = `provisionamento_${cleanName}.rsc`;
        const fullPath = path.join(this.scriptsDir, fileName);
        fs.writeFileSync(fullPath, rscContent, 'utf-8');
        return fullPath;
    }

    /**
     * Salva script .rsc de filtro de conteúdo DNS em data/scripts/.
     */
    saveContentFilterScript(alias, scriptContent) {
        const cleanName = String(alias || 'rb').replace(/[^a-zA-Z0-9_-]/g, '_').replace(/^_+|_+$/g, '').toLowerCase() || 'rb';
        const fileName = `filtro_conteudo_${cleanName}.rsc`;
        const fullPath = path.join(this.scriptsDir, fileName);
        fs.writeFileSync(fullPath, String(scriptContent || ''), 'utf-8');
        return { fileName, fullPath };
    }

    /**
     * Salva o pacote de provisionamento offline (script .rsc + instruções .md) em data/scripts/.
     */
    saveOfflinePackage(payload = {}) {
        const cleanAlias = String(payload.alias || 'rb').replace(/[^a-zA-Z0-9_-]/g, '_').replace(/^_+|_+$/g, '').toLowerCase() || 'rb';
        const sanitizeFileName = (candidate, fallbackName, allowedExt) => {
            let base = path.basename(String(candidate || fallbackName)).replace(/[^a-zA-Z0-9_.-]/g, '_');
            if (!base.toLowerCase().endsWith(allowedExt)) base += allowedExt;
            return base;
        };
        const scriptFileName = sanitizeFileName(payload.scriptFileName, `provisionamento_${cleanAlias}.rsc`, '.rsc');
        const instructionsFileName = sanitizeFileName(payload.instructionsFileName, `instrucoes_provisionamento_${cleanAlias}.md`, '.md');

        const rscPath = path.join(this.scriptsDir, scriptFileName);
        const instructionsPath = path.join(this.scriptsDir, instructionsFileName);
        fs.writeFileSync(rscPath, String(payload.rscContent || ''), 'utf-8');
        fs.writeFileSync(instructionsPath, String(payload.instructionsContent || ''), 'utf-8');

        return {
            savedRscPath: rscPath,
            savedInstructionsPath: instructionsPath,
            scriptFileName,
            instructionsFileName
        };
    }
}

module.exports = { DbStorage };

