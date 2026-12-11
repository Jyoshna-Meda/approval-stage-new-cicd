import net from 'node:net';
import tls from 'node:tls';
import type { Express, NextFunction, RequestHandler, Response } from 'express';

export interface ApprovalRoutesDeps {
  db: any;
  makeId: (prefix: string) => string;
  nowIso: () => string;
  authenticateRequest: RequestHandler;
  requireActiveSubscription: RequestHandler;
  resolveApprovalSubscription: (user: any, pipelineId: string) => any;
  signApprovalActionToken: (params: {
    userId: string;
    subscriptionId: string;
    pipelineId: string;
    branch: string;
    buildNumber: number;
    stageName: string;
    jenkinsInputId?: string | null;
    ttlSeconds?: number;
  }) => { token: string; jti: string; expiresAtIso: string };
  verifyApprovalToken: (token: string, expectedTyp: string) => Record<string, any>;
  revokeApprovalJti: (jti: string, expTimestamp?: number) => void;
  approvalLinkExpireMinutes: number;
  storeSecret: (
    subscriptionId: string,
    secretType: string,
    payload: Record<string, unknown>,
    metadata?: Record<string, unknown>
  ) => string;
  retrieveSecret: (subscriptionId: string, secretId: string) => Record<string, any>;
  validateExternalHttpUrl: (rawUrl: string) => string;
  resolveJenkinsConfig: (subId: string) => { url: string; user: string; token: string } | null;
  addAuditLog: (entry: {
    subscriptionId: string | null;
    userId: string | null;
    actor: string;
    category: string;
    action: string;
    target: string;
    outcome?: string;
    details?: string;
  }) => void;
  HttpError: new (status: number, message: string) => Error & { status: number };
}

function slugify(value: string): string {
  return (
    String(value || '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'connector'
  );
}

function resolveJenkinsUsername(raw: string, detailMap?: Map<string, any>): string {
  const token = String(raw || '').trim();
  if (detailMap && detailMap.has(token)) {
    const entry = detailMap.get(token);
    if (entry?.jenkinsUsername) return String(entry.jenkinsUsername);
  }
  if (detailMap && detailMap.has(token.toLowerCase())) {
    const entry = detailMap.get(token.toLowerCase());
    if (entry?.jenkinsUsername) return String(entry.jenkinsUsername);
  }
  return token.toLowerCase().replace(/[^a-z0-9._-]/g, '.').replace(/^\.+|\.+$/g, '') || 'approver';
}

function normalizeConnectorType(raw: string): 'email_smtp' | 'microsoft_teams' | null {
  const v = String(raw || '').trim();
  if (v === 'email_smtp' || v === 'EmailSMTP') return 'email_smtp';
  if (v === 'microsoft_teams' || v === 'MicrosoftTeams') return 'microsoft_teams';
  return null;
}

function extractWebhookHint(url: string): string {
  try {
    const u = new URL(url.trim());
    return `${u.protocol}//${u.hostname}/...`;
  } catch {
    return '';
  }
}

function formatConnectorRow(row: any) {
  return {
    id: row.id,
    subscription_id: row.subscription_id,
    jenkins_instance_id: row.jenkins_instance_id || null,
    name: row.name,
    identifier: row.identifier,
    connector_type: row.connector_type,
    ui_type: row.connector_type === 'email_smtp' ? 'EmailSMTP' : 'MicrosoftTeams',
    description: row.description || '',
    smtp_host: row.smtp_host || null,
    smtp_port: row.smtp_port ?? null,
    auth_type: row.auth_type || null,
    smtp_username: row.smtp_username || null,
    from_email: row.from_email || null,
    from_name: row.from_name || null,
    security_mode: row.security_mode || null,
    test_recipient: row.test_recipient || null,
    is_active_smtp: Boolean(row.is_active_smtp),
    team_name: row.team_name || null,
    channel_name: row.channel_name || null,
    webhook_host_hint: row.webhook_host_hint || null,
    custom_header_name: row.custom_header_name || null,
    has_secret: Boolean(row.credential_reference),
    masked_secret: row.credential_reference ? '••••••••••••' : '',
    jenkins_credential_id: row.jenkins_credential_id || null,
    status: row.status || 'Unverified',
    jenkins_sync_status: row.jenkins_sync_status || 'Pending',
    jenkins_sync_error: row.jenkins_sync_error || null,
    last_tested_at: row.last_tested_at || null,
    last_synced_at: row.last_synced_at || null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function sanitizeXmlText(val: string): string {
  return String(val || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function escapeGroovySingle(val: string): string {
  return String(val || '').replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

async function verifyAndOptionallySendSmtp(opts: {
  host: string;
  port: number;
  securityMode: string;
  authType: string;
  username?: string;
  password?: string;
  fromEmail: string;
  fromName?: string;
  recipientEmail?: string;
  sendTestMessage: boolean;
}): Promise<{ ok: boolean; message: string }> {
  const { host, port, securityMode, authType, username, password, fromEmail, fromName, recipientEmail, sendTestMessage } = opts;

  return new Promise((resolve, reject) => {
    const useSsl = securityMode.toUpperCase() === 'SSL' || port === 465;
    const useStartTls = !useSsl && securityMode.toUpperCase() === 'STARTTLS';
    let socket: net.Socket | tls.TLSSocket = useSsl
      ? tls.connect({ host, port, servername: host, rejectUnauthorized: true })
      : net.connect({ host, port });

    socket.setTimeout(10000);
    let buffer = '';
    let settled = false;

    const finish = (err?: Error, msg?: string) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      if (err) reject(err);
      else resolve({ ok: true, message: msg || 'SMTP connection verified.' });
    };

    const readResponse = (): Promise<{ code: number; text: string }> =>
      new Promise((res, rej) => {
        const onData = (chunk: Buffer) => {
          buffer += chunk.toString('utf8');
          const lines = buffer.split(/\r?\n/);
          for (let i = 0; i < lines.length - 1; i++) {
            const line = lines[i];
            if (/^\d{3} /.test(line)) {
              const code = Number(line.slice(0, 3));
              const full = lines.slice(0, i + 1).join('\n');
              buffer = lines.slice(i + 1).join('\n');
              cleanup();
              res({ code, text: full });
              return;
            }
          }
        };
        const onErr = (e: Error) => {
          cleanup();
          rej(e);
        };
        const onTimeout = () => {
          cleanup();
          rej(new Error(`SMTP connection timed out talking to ${host}:${port}`));
        };
        const cleanup = () => {
          socket.off('data', onData);
          socket.off('error', onErr);
          socket.off('timeout', onTimeout);
        };
        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('timeout', onTimeout);
      });

    const sendCmd = async (cmd: string, expectedCodes: number[]): Promise<string> => {
      socket.write(`${cmd}\r\n`);
      const resp = await readResponse();
      if (!expectedCodes.includes(resp.code)) {
        throw new Error(`SMTP error (${resp.code}): ${resp.text}`);
      }
      return resp.text;
    };

    (async () => {
      const greeting = await readResponse();
      if (greeting.code !== 220) {
        throw new Error(`Unexpected SMTP greeting (${greeting.code}): ${greeting.text}`);
      }
      await sendCmd('EHLO devforge-cicd.local', [250]);
      if (useStartTls) {
        await sendCmd('STARTTLS', [220]);
        socket = await new Promise<tls.TLSSocket>((resTls, rejTls) => {
          const tlsSock = tls.connect(
            { socket, servername: host, rejectUnauthorized: true },
            () => resTls(tlsSock)
          );
          tlsSock.on('error', rejTls);
        });
        socket.setTimeout(10000);
        buffer = '';
        await sendCmd('EHLO devforge-cicd.local', [250]);
      }

      if (authType !== 'None' && username && password) {
        const plainToken = Buffer.from(`\u0000${username}\u0000${password}`, 'utf8').toString('base64');
        try {
          await sendCmd(`AUTH PLAIN ${plainToken}`, [235]);
        } catch {
          await sendCmd('AUTH LOGIN', [334]);
          await sendCmd(Buffer.from(username, 'utf8').toString('base64'), [334]);
          await sendCmd(Buffer.from(password, 'utf8').toString('base64'), [235]);
        }
      }

      if (sendTestMessage && recipientEmail) {
        await sendCmd(`MAIL FROM:<${fromEmail}>`, [250]);
        await sendCmd(`RCPT TO:<${recipientEmail}>`, [250, 251]);
        await sendCmd('DATA', [354]);
        const safeSubject = 'DevForge CI/CD - SMTP Test Email';
        const body = [
          `From: ${fromName ? `${fromName} <${fromEmail}>` : fromEmail}`,
          `To: ${recipientEmail}`,
          `Subject: ${safeSubject}`,
          'Content-Type: text/plain; charset=utf-8',
          '',
          `SMTP connector test succeeded from host ${host}:${port}.`,
          '.',
        ].join('\r\n');
        await sendCmd(body, [250]);
      }

      try {
        socket.write('QUIT\r\n');
      } catch {
        // ignore
      }
      finish(
        undefined,
        sendTestMessage && recipientEmail
          ? `Test email delivered via ${host}:${port} to ${recipientEmail}.`
          : `SMTP connection & authentication verified against ${host}:${port}.`
      );
    })().catch((err) => finish(err instanceof Error ? err : new Error(String(err))));
  });
}

async function jenkinsFetchWithCrumb(
  jCfg: { url: string; user: string; token: string },
  path: string,
  init: RequestInit = {}
) {
  const auth = Buffer.from(`${jCfg.user}:${jCfg.token}`).toString('base64');
  const headers: Record<string, string> = {
    Authorization: `Basic ${auth}`,
    ...(init.headers as Record<string, string> | undefined),
  };
  if (init.method && init.method.toUpperCase() !== 'GET') {
    try {
      const crumbResp = await fetch(`${jCfg.url}/crumbIssuer/api/json`, {
        headers: { Authorization: `Basic ${auth}` },
      });
      if (crumbResp.ok) {
        const c = (await crumbResp.json()) as { crumbRequestField?: string; crumb?: string };
        if (c.crumbRequestField && c.crumb) {
          headers[c.crumbRequestField] = c.crumb;
        }
      }
    } catch {
      // Crumb issuer optional
    }
  }
  return fetch(`${jCfg.url}${path}`, { ...init, headers });
}

async function syncConnectorToJenkinsController(
  jCfg: { url: string; user: string; token: string },
  row: any,
  secret: Record<string, any>
): Promise<{ ok: boolean; status: string; error: string | null }> {
  if (row.connector_type === 'email_smtp') {
    if (!row.is_active_smtp) {
      return { ok: true, status: 'Synced', error: null };
    }
    const useSsl = String(row.security_mode || '').toUpperCase() === 'SSL';
    const useTls = String(row.security_mode || '').toUpperCase() === 'STARTTLS';
    const smtpPass = row.auth_type === 'None' ? '' : String(secret.smtp_password || '');
    const smtpUser = row.auth_type === 'None' ? '' : String(row.smtp_username || '');
    const smtpCredId =
      row.auth_type !== 'None' ? String(row.jenkins_credential_id || `smtp-${row.identifier}`).slice(0, 64) : '';
    const extUseTls = useTls || (Boolean(smtpCredId) && !useSsl);
    const adminAddr = row.from_name
      ? `${row.from_name} <${row.from_email || 'cicd@example.com'}>`
      : String(row.from_email || 'cicd@example.com');

    if (smtpCredId && smtpPass) {
      const smtpCredXml = `<com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
  <scope>GLOBAL</scope>
  <id>${sanitizeXmlText(smtpCredId)}</id>
  <description>${sanitizeXmlText(`Platform managed SMTP credential for ${row.name}`)}</description>
  <username>${sanitizeXmlText(smtpUser)}</username>
  <password>${sanitizeXmlText(smtpPass)}</password>
</com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>`;
      const existingCred = await jenkinsFetchWithCrumb(
        jCfg,
        `/credentials/store/system/domain/_/credential/${encodeURIComponent(smtpCredId)}/api/json`
      );
      if (existingCred.ok) {
        const updCred = await jenkinsFetchWithCrumb(
          jCfg,
          `/credentials/store/system/domain/_/credential/${encodeURIComponent(smtpCredId)}/config.xml`,
          { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: smtpCredXml }
        );
        if (!updCred.ok) {
          return { ok: false, status: 'Failed', error: `Failed updating Jenkins SMTP credential (${updCred.status}).` };
        }
      } else {
        const crtCred = await jenkinsFetchWithCrumb(
          jCfg,
          '/credentials/store/system/domain/_/createCredentials',
          { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: smtpCredXml }
        );
        if (!crtCred.ok) {
          return { ok: false, status: 'Failed', error: `Failed creating Jenkins SMTP credential (${crtCred.status}).` };
        }
      }
    }

    const payloadB64 = Buffer.from(
      JSON.stringify({
        smtp_host: String(row.smtp_host || '').trim(),
        smtp_port: String(Number(row.smtp_port || 587)),
        use_ssl: useSsl,
        use_tls: extUseTls,
        ext_use_tls: extUseTls,
        debug_mode: true,
        smtp_username: smtpUser,
        smtp_password: smtpPass,
        smtp_credential_id: smtpCredId,
        admin_addr: adminAddr,
        from_email: String(row.from_email || '').trim(),
      }),
      'utf8'
    ).toString('base64');

    const groovy = `
import groovy.json.JsonSlurper
import jenkins.model.*
import hudson.tasks.Mailer
import hudson.util.Secret

def cfg = new JsonSlurper().parseText(new String('${payloadB64}'.decodeBase64(), 'UTF-8'))
def j = Jenkins.get()

def jlc = JenkinsLocationConfiguration.get()
if (jlc != null) {
  jlc.setAdminAddress(cfg.admin_addr as String)
  jlc.save()
}

def mailer = j.getDescriptorByType(Mailer.DescriptorImpl)
if (mailer != null) {
  mailer.setSmtpHost(cfg.smtp_host as String)
  mailer.setSmtpPort(cfg.smtp_port as String)
  mailer.setUseSsl((boolean) cfg.use_ssl)
  if (mailer.metaClass.respondsTo(mailer, 'setUseTls', boolean)) {
    mailer.setUseTls((boolean) cfg.use_tls)
  }
  mailer.setReplyToAddress(cfg.from_email as String)
  if (cfg.smtp_username) {
    mailer.setSmtpAuth(cfg.smtp_username as String, cfg.smtp_password as String)
  } else {
    mailer.setSmtpAuth(null, null)
  }
  mailer.save()
}

def ext = j.getDescriptor('hudson.plugins.emailext.ExtendedEmailPublisher')
if (ext != null) {
  if (ext.metaClass.respondsTo(ext, 'setDebugMode', boolean)) {
    ext.setDebugMode((boolean) cfg.debug_mode)
  }
  if (ext.metaClass.respondsTo(ext, 'getMailAccount')) {
    def ma = ext.getMailAccount()
    if (ma != null) {
      if (ma.metaClass.respondsTo(ma, 'setSmtpHost', String)) {
        ma.setSmtpHost(cfg.smtp_host as String)
      }
      if (ma.metaClass.respondsTo(ma, 'setSmtpPort', String)) {
        ma.setSmtpPort(cfg.smtp_port as String)
      }
      if (ma.metaClass.respondsTo(ma, 'setUseSsl', boolean)) {
        ma.setUseSsl((boolean) cfg.use_ssl)
      }
      if (ma.metaClass.respondsTo(ma, 'setUseTls', boolean)) {
        ma.setUseTls((boolean) cfg.ext_use_tls)
      }
      if (ma.metaClass.respondsTo(ma, 'setCredentialsId', String)) {
        ma.setCredentialsId(cfg.smtp_credential_id ? (cfg.smtp_credential_id as String) : null)
      }
      if (cfg.from_email && ma.metaClass.respondsTo(ma, 'setAddress', String)) {
        ma.setAddress(cfg.from_email as String)
      }
    }
  }
  if (ext.metaClass.respondsTo(ext, 'setSmtpServer', String)) {
    ext.setSmtpServer(cfg.smtp_host as String)
  }
  if (ext.metaClass.respondsTo(ext, 'setSmtpHost', String)) {
    ext.setSmtpHost(cfg.smtp_host as String)
  }
  if (ext.metaClass.respondsTo(ext, 'setSmtpPort', String)) {
    ext.setSmtpPort(cfg.smtp_port as String)
  }
  if (ext.metaClass.respondsTo(ext, 'setUseSsl', boolean)) {
    ext.setUseSsl((boolean) cfg.use_ssl)
  }
  if (ext.metaClass.respondsTo(ext, 'setUseTls', boolean)) {
    ext.setUseTls((boolean) cfg.ext_use_tls)
  }
  if (ext.metaClass.respondsTo(ext, 'setDefaultContentType', String)) {
    ext.setDefaultContentType('text/html')
  }
  if (ext.metaClass.respondsTo(ext, 'setDefaultReplyTo', String)) {
    ext.setDefaultReplyTo(cfg.from_email as String)
  }
  if (ext.metaClass.respondsTo(ext, 'setCharset', String)) {
    ext.setCharset('UTF-8')
  }
  if (ext.metaClass.respondsTo(ext, 'setSmtpUsername', String)) {
    ext.setSmtpUsername((cfg.smtp_username ?: '') as String)
  }
  if (ext.metaClass.respondsTo(ext, 'setSmtpPassword', Secret)) {
    ext.setSmtpPassword(cfg.smtp_password ? Secret.fromString(cfg.smtp_password as String) : null)
  } else if (ext.metaClass.respondsTo(ext, 'setSmtpPassword', String)) {
    ext.setSmtpPassword((cfg.smtp_password ?: '') as String)
  }
  if (cfg.smtp_credential_id && ext.metaClass.respondsTo(ext, 'setSmtpAuthCredentialsId', String)) {
    ext.setSmtpAuthCredentialsId(cfg.smtp_credential_id as String)
  }
  ext.save()
}
j.save()
println('DEVFORGE_SMTP_SYNC_OK')
`.trim();

    const resp = await jenkinsFetchWithCrumb(jCfg, '/scriptText', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ script: groovy }).toString(),
    });
    if (!resp.ok) {
      const txt = await resp.text().catch(() => '');
      return {
        ok: false,
        status: 'Failed',
        error: `Jenkins returned HTTP ${resp.status} configuring SMTP: ${txt.slice(0, 200)}`,
      };
    }
    return { ok: true, status: 'Synced', error: null };
  }

  // Microsoft Teams: ensure Jenkins Secret Text credential (StringCredentialsImpl)
  const credId = row.jenkins_credential_id || `teams-${row.identifier}`;
  const webhookUrl = String(secret.webhook_url || '').trim();
  if (!webhookUrl) {
    return { ok: false, status: 'Failed', error: 'Teams webhook secret missing.' };
  }
  const xml = `<org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>
  <scope>GLOBAL</scope>
  <id>${sanitizeXmlText(credId)}</id>
  <description>${sanitizeXmlText(`Microsoft Teams Webhook - ${row.name}`)}</description>
  <secret>${sanitizeXmlText(webhookUrl)}</secret>
</org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>`;

  const getExisting = await jenkinsFetchWithCrumb(
    jCfg,
    `/credentials/store/system/domain/_/credential/${encodeURIComponent(credId)}/api/json`
  );
  if (getExisting.ok) {
    const upd = await jenkinsFetchWithCrumb(
      jCfg,
      `/credentials/store/system/domain/_/credential/${encodeURIComponent(credId)}/config.xml`,
      { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: xml }
    );
    if (!upd.ok) {
      return { ok: false, status: 'Failed', error: `Failed updating Jenkins credential (${upd.status}).` };
    }
  } else {
    const crt = await jenkinsFetchWithCrumb(
      jCfg,
      '/credentials/store/system/domain/_/createCredentials',
      { method: 'POST', headers: { 'Content-Type': 'application/xml' }, body: xml }
    );
    if (!crt.ok) {
      return { ok: false, status: 'Failed', error: `Failed creating Jenkins credential (${crt.status}).` };
    }
  }
  return { ok: true, status: 'Synced', error: null };
}

function stripBranchPrefix(value: string): string {
  let clean = String(value || '').trim();
  for (const prefix of ['refs/heads/', 'origin/']) {
    if (clean.startsWith(prefix) && clean.length > prefix.length) {
      clean = clean.slice(prefix.length);
    }
  }
  return clean;
}

function lookupBranchEntry(branchConfigs: Record<string, any> | undefined, branch: string): any {
  if (!branchConfigs || typeof branchConfigs !== 'object') return {};
  const raw = String(branch || '').trim();
  const stripped = stripBranchPrefix(raw);
  for (const cand of [raw, stripped]) {
    if (cand && branchConfigs[cand] && typeof branchConfigs[cand] === 'object') {
      return branchConfigs[cand];
    }
  }
  const lowerMap = new Map<string, any>();
  for (const [k, v] of Object.entries(branchConfigs)) {
    if (v && typeof v === 'object') {
      lowerMap.set(k.trim().toLowerCase(), v);
    }
  }
  for (const cand of [raw, stripped]) {
    if (cand && lowerMap.has(cand.toLowerCase())) {
      return lowerMap.get(cand.toLowerCase());
    }
  }
  return {};
}

function resolveStagesFromBranchEntry(branchCfg: any, sharedStages: any[]): any[] {
  if (Array.isArray(branchCfg?.stages) && branchCfg.stages.length > 0) {
    return branchCfg.stages;
  }
  if (Array.isArray(branchCfg?.nodes) && branchCfg.nodes.length > 0) {
    const sharedById = new Map<string, any>();
    for (const st of sharedStages || []) {
      if (st?.id) sharedById.set(String(st.id), st);
    }
    const resolved: any[] = [];
    for (const node of branchCfg.nodes) {
      if (!node || node.enabled === false) continue;
      if (node.kind === 'local' && node.stage) {
        resolved.push(node.stage);
      } else if (node.sharedStageId && sharedById.has(String(node.sharedStageId))) {
        resolved.push(sharedById.get(String(node.sharedStageId)));
      }
    }
    if (resolved.length > 0) return resolved;
  }
  return [];
}

function extractApprovalGatesFromPipeline(pRow: any, branch: string) {
  const pipeCfg = JSON.parse(pRow.pipeline_configuration || '{}');
  const branchCfgAll = JSON.parse(pRow.branch_configuration || '{}');
  const mergedBranchConfigs: Record<string, any> = {
    ...(pipeCfg.multibranchConfig?.branchConfigs || {}),
    ...(branchCfgAll.branchConfigs || {}),
  };
  const sharedStages =
    branchCfgAll.sharedStages ||
    pipeCfg.multibranchConfig?.sharedStages ||
    [];
  const branchCfg = lookupBranchEntry(mergedBranchConfigs, branch);
  const singleBranchStages =
    pipeCfg.stages ||
    branchCfgAll.stages ||
    pipeCfg.singleBranchRepo?.stages ||
    [];
  let stages: any[] = [];
  if (pRow.pipeline_type && pRow.pipeline_type !== 'Multibranch') {
    stages = singleBranchStages.length
      ? singleBranchStages
      : resolveStagesFromBranchEntry(branchCfg, sharedStages);
    if (!stages.length) stages = sharedStages;
  } else {
    stages = resolveStagesFromBranchEntry(branchCfg, sharedStages);
    if (!stages.length) {
      stages = sharedStages.length ? sharedStages : singleBranchStages;
    }
  }
  if (!stages.length && Object.keys(mergedBranchConfigs).length === 1) {
    const onlyEntry = Object.values(mergedBranchConfigs)[0];
    stages = resolveStagesFromBranchEntry(onlyEntry, sharedStages);
  }
  const gates: any[] = [];
  for (const st of stages) {
    for (const s of st.steps || []) {
      if (
        s.enabled !== false &&
        (s.type === 'ManualApproval' || s.type === 'EnvironmentApproval' || s.type === 'DeploymentApproval')
      ) {
        const c = s.config || {};
        const detailMap = new Map<string, any>();
        for (const item of c.approverDetails || []) {
          if (item && typeof item === 'object') {
            for (const k of [item.jenkinsUsername, item.username, item.fullName, item.email, item.userId]) {
              if (k) {
                detailMap.set(String(k), item);
                detailMap.set(String(k).toLowerCase(), item);
              }
            }
          }
        }
        const approvers = (c.approvers || [])
          .map((raw: string) => String(raw || '').trim())
          .filter(Boolean)
          .map((raw: string) => {
            const detail = detailMap.get(raw) || detailMap.get(raw.toLowerCase());
            return {
              user_id: detail?.userId || null,
              username: detail?.username || raw,
              full_name: detail?.fullName || null,
              email: detail?.email || null,
              jenkins_username: resolveJenkinsUsername(raw, detailMap),
            };
          });
        const unit = String(c.timeoutUnit || 'HOURS').toUpperCase();
        const val = Math.max(1, Number(c.timeoutValue) || 24);
        const mins = unit.startsWith('DAY') ? val * 1440 : unit.startsWith('MIN') ? val : val * 60;
        gates.push({
          stage_name: st.name || s.name || 'Approval',
          step_name: s.name || c.approvalName || 'Manual Approval',
          approval_name: c.approvalName || s.name || st.name || 'Manual Approval',
          approval_message: c.approvalMessage || `Approve ${c.approvalName || s.name || 'Approval'}?`,
          access_mode: c.accessMode || 'native_jenkins',
          approval_channel: String(c.approvalChannel || 'email').toLowerCase(),
          approval_policy: c.approvalPolicy || (Number(c.minApprovals) > 1 ? 'MinimumN' : 'Any'),
          min_approvals: Math.max(1, Number(c.minApprovals) || 1),
          authorized_approvers: approvers,
          rejection_strategy: c.rejectionStrategy || 'Abort',
          timeout_behavior: c.timeoutBehavior || 'Abort',
          timeout_minutes: mins,
        });
      }
    }
  }
  return gates;
}

function formatApprovalRow(rec: any) {
  const approvals = JSON.parse(rec.approvals_json || '[]');
  const authorized = JSON.parse(rec.authorized_approvers_json || '[]');
  const approvedCount = approvals.filter((a: any) => a.decision === 'approved').length;
  const required =
    rec.approval_policy === 'All' && authorized.length > 0
      ? authorized.length
      : Math.max(1, Number(rec.min_approvals) || 1);
  return {
    id: rec.id,
    subscription_id: rec.subscription_id,
    pipeline_id: rec.pipeline_id,
    branch: rec.branch,
    build_number: rec.build_number,
    stage_name: rec.stage_name,
    approval_name: rec.approval_name,
    jenkins_input_id: rec.jenkins_input_id || null,
    access_mode: rec.access_mode || 'native_jenkins',
    approval_channel: rec.approval_channel || 'email',
    approval_policy: rec.approval_policy || 'Any',
    min_approvals: rec.min_approvals || 1,
    required_approvals: required,
    approved_count: approvedCount,
    authorized_approvers: authorized,
    approvals,
    notification_status: JSON.parse(rec.notification_status_json || '{}'),
    rejection_strategy: rec.rejection_strategy || 'Abort',
    timeout_behavior: rec.timeout_behavior || 'Abort',
    timeout_minutes: rec.timeout_minutes || 1440,
    status: rec.status || 'WaitingApproval',
    jenkins_proceed_url: rec.jenkins_proceed_url || null,
    jenkins_abort_url: rec.jenkins_abort_url || null,
    decided_by: rec.decided_by || null,
    decided_at: rec.decided_at || null,
    created_at: rec.created_at,
    updated_at: rec.updated_at,
  };
}

export function registerApprovalAndConnectorRoutes(app: Express, deps: ApprovalRoutesDeps) {
  const {
    db,
    makeId,
    nowIso,
    authenticateRequest,
    requireActiveSubscription,
    resolveApprovalSubscription,
    signApprovalActionToken,
    verifyApprovalToken,
    revokeApprovalJti,
    approvalLinkExpireMinutes,
    storeSecret,
    retrieveSecret,
    validateExternalHttpUrl,
    resolveJenkinsConfig,
    addAuditLog,
    HttpError,
  } = deps;

  // ---------------------------------------------------------------------------
  // Workspace Users for Authorized Approvers Picker
  // ---------------------------------------------------------------------------
  app.get('/api/workspace/users', requireActiveSubscription, (req: any, res: Response) => {
    const current = req.authUser;
    const rows = db
      .prepare('SELECT id, username, full_name, email, role, organization FROM users WHERE is_active = 1 ORDER BY username ASC')
      .all() as any[];
    const scoped = rows.filter(
      (u) =>
        u.id === current.id ||
        (current.organization && u.organization === current.organization) ||
        u.role === 'admin'
    );
    res.json({
      users: scoped.map((u) => ({
        id: u.id,
        username: u.username,
        full_name: u.full_name,
        email: u.email,
        role: u.role,
        jenkins_username: resolveJenkinsUsername(u.username),
      })),
    });
  });

  // ---------------------------------------------------------------------------
  // Notification Connectors (Email SMTP & Microsoft Teams)
  // ---------------------------------------------------------------------------
  app.get('/api/connectors/notifications', requireActiveSubscription, (req: any, res: Response, next: NextFunction) => {
    try {
      const filterType = req.query.connector_type ? normalizeConnectorType(String(req.query.connector_type)) : null;
      const rows = filterType
        ? db
            .prepare(
              'SELECT * FROM notification_connectors WHERE subscription_id = ? AND connector_type = ? ORDER BY updated_at DESC'
            )
            .all(req.activeSub.id, filterType)
        : db
            .prepare('SELECT * FROM notification_connectors WHERE subscription_id = ? ORDER BY updated_at DESC')
            .all(req.activeSub.id);
      res.json((rows as any[]).map(formatConnectorRow));
    } catch (err) {
      next(err);
    }
  });

  const upsertNotificationHandler = async (req: any, res: Response, next: NextFunction, connectorId?: string) => {
    try {
      const body = req.body || {};
      const cType = normalizeConnectorType(body.connector_type);
      if (!cType) {
        throw new HttpError(400, 'connector_type must be email_smtp or microsoft_teams.');
      }
      const name = String(body.name || '').trim();
      if (!name) {
        throw new HttpError(400, 'Connector name is required.');
      }

      const existing = connectorId
        ? (db
            .prepare('SELECT * FROM notification_connectors WHERE id = ? AND subscription_id = ?')
            .get(connectorId, req.activeSub.id) as any)
        : null;
      if (connectorId && !existing) {
        throw new HttpError(404, 'Notification connector not found.');
      }

      const existingSecret = existing?.credential_reference
        ? retrieveSecret(req.activeSub.id, existing.credential_reference)
        : {};
      const identifier = existing?.identifier || slugify(body.identifier || name);
      const now = nowIso();

      let credRef = existing?.credential_reference || null;
      let smtpHost: string | null = null;
      let smtpPort: number | null = null;
      let authType = 'None';
      let smtpUsername: string | null = null;
      let fromEmail: string | null = null;
      let fromName: string | null = null;
      let securityMode = 'STARTTLS';
      let testRecipient: string | null = null;
      let isActiveSmtp = 0;

      let teamName: string | null = null;
      let channelName: string | null = null;
      let webhookHostHint: string | null = null;
      let customHeaderName: string | null = null;
      let jenkinsCredId: string | null = existing?.jenkins_credential_id || null;

      if (cType === 'email_smtp') {
        smtpHost = String(body.smtp_host || '').trim();
        smtpPort = Number(body.smtp_port || 587);
        authType = String(body.auth_type || 'UsernamePassword');
        smtpUsername = body.smtp_username ? String(body.smtp_username).trim() : null;
        fromEmail = body.from_email ? String(body.from_email).trim() : null;
        fromName = body.from_name ? String(body.from_name).trim() : null;
        securityMode = String(body.security_mode || 'STARTTLS');
        testRecipient = body.test_recipient ? String(body.test_recipient).trim() : null;

        if (!smtpHost) throw new HttpError(400, 'SMTP Host is required.');
        if (!fromEmail) throw new HttpError(400, 'From Email address is required.');

        const otherActive = db
          .prepare(
            "SELECT * FROM notification_connectors WHERE subscription_id = ? AND connector_type = 'email_smtp' AND is_active_smtp = 1 AND id != ?"
          )
          .get(req.activeSub.id, existing?.id || '') as any;

        const requestedActive =
          body.is_active_smtp !== undefined && body.is_active_smtp !== null
            ? Boolean(body.is_active_smtp)
            : !otherActive || Boolean(existing?.is_active_smtp);

        if (requestedActive && otherActive && !body.confirm_overwrite_active_smtp) {
          throw new HttpError(
            409,
            `Active Jenkins SMTP server '${otherActive.name}' is already configured. Confirm overwrite to replace the active Jenkins SMTP settings.`
          );
        }
        isActiveSmtp = requestedActive ? 1 : 0;
        if (isActiveSmtp && otherActive) {
          db.prepare('UPDATE notification_connectors SET is_active_smtp = 0, updated_at = ? WHERE id = ?').run(
            now,
            otherActive.id
          );
        }

        const rawPwd = String(body.smtp_password || '').trim() || String(existingSecret.smtp_password || '');
        if (authType !== 'None' && !rawPwd) {
          throw new HttpError(400, 'SMTP password or App password is required when authentication is enabled.');
        }
        if (authType !== 'None' && rawPwd) {
          credRef = storeSecret(req.activeSub.id, 'notification_email_smtp', { smtp_password: rawPwd });
        }
      } else {
        teamName = body.team_name ? String(body.team_name).trim() : null;
        channelName = body.channel_name ? String(body.channel_name).trim() : null;
        customHeaderName = body.custom_header_name ? String(body.custom_header_name).trim() : null;
        const rawWebhook = String(body.webhook_url || '').trim() || String(existingSecret.webhook_url || '');
        if (!rawWebhook) {
          throw new HttpError(400, 'Microsoft Teams Webhook URL is required.');
        }
        const safeWebhook = validateExternalHttpUrl(rawWebhook);
        if (!safeWebhook.startsWith('https://')) {
          throw new HttpError(400, 'Microsoft Teams Webhook URL must use HTTPS.');
        }
        webhookHostHint = extractWebhookHint(safeWebhook);
        const authSecret = String(body.auth_secret || '').trim() || String(existingSecret.auth_secret || '');
        credRef = storeSecret(req.activeSub.id, 'notification_teams', {
          webhook_url: safeWebhook,
          ...(authSecret ? { auth_secret: authSecret } : {}),
        });
        jenkinsCredId = jenkinsCredId || `teams-${identifier}`;
      }

      const id = existing?.id || makeId('nc');
      if (existing) {
        db.prepare(
          `UPDATE notification_connectors SET
            name = ?, description = ?, smtp_host = ?, smtp_port = ?, auth_type = ?, smtp_username = ?,
            from_email = ?, from_name = ?, security_mode = ?, test_recipient = ?, is_active_smtp = ?,
            team_name = ?, channel_name = ?, webhook_host_hint = ?, custom_header_name = ?,
            credential_reference = ?, jenkins_credential_id = ?, updated_at = ?
           WHERE id = ?`
        ).run(
          name,
          String(body.description || ''),
          smtpHost,
          smtpPort,
          authType,
          smtpUsername,
          fromEmail,
          fromName,
          securityMode,
          testRecipient,
          isActiveSmtp,
          teamName,
          channelName,
          webhookHostHint,
          customHeaderName,
          credRef,
          jenkinsCredId,
          now,
          id
        );
      } else {
        db.prepare(
          `INSERT INTO notification_connectors (
            id, subscription_id, jenkins_instance_id, name, identifier, connector_type, description,
            smtp_host, smtp_port, auth_type, smtp_username, from_email, from_name, security_mode, test_recipient, is_active_smtp,
            team_name, channel_name, webhook_host_hint, custom_header_name, credential_reference, jenkins_credential_id,
            status, jenkins_sync_status, created_at, updated_at
          ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Unverified', 'Pending', ?, ?)`
        ).run(
          id,
          req.activeSub.id,
          name,
          identifier,
          cType,
          String(body.description || ''),
          smtpHost,
          smtpPort,
          authType,
          smtpUsername,
          fromEmail,
          fromName,
          securityMode,
          testRecipient,
          isActiveSmtp,
          teamName,
          channelName,
          webhookHostHint,
          customHeaderName,
          credRef,
          jenkinsCredId,
          now,
          now
        );
      }

      let row = db.prepare('SELECT * FROM notification_connectors WHERE id = ?').get(id) as any;
      if (body.sync_to_jenkins !== false) {
        const jCfg = resolveJenkinsConfig(req.activeSub.id);
        if (jCfg) {
          const sec = credRef ? retrieveSecret(req.activeSub.id, credRef) : {};
          const syncRes = await syncConnectorToJenkinsController(jCfg, row, sec).catch((e) => ({
            ok: false,
            status: 'Failed',
            error: String(e?.message || e),
          }));
          db.prepare(
            'UPDATE notification_connectors SET jenkins_sync_status = ?, jenkins_sync_error = ?, last_synced_at = ?, updated_at = ? WHERE id = ?'
          ).run(syncRes.status, syncRes.error, syncRes.ok ? nowIso() : null, nowIso(), id);
          row = db.prepare('SELECT * FROM notification_connectors WHERE id = ?').get(id);
        }
      }

      addAuditLog({
        subscriptionId: req.activeSub.id,
        userId: req.authUser.id,
        actor: req.authUser.username,
        category: 'Connector',
        action: `${existing ? 'Updated' : 'Created'} ${cType} notification connector '${name}'`,
        target: id,
      });

      res.status(existing ? 200 : 201).json(formatConnectorRow(row));
    } catch (err) {
      next(err);
    }
  };

  app.post('/api/connectors/notifications', requireActiveSubscription, (req, res, next) => {
    void upsertNotificationHandler(req, res, next);
  });

  app.put('/api/connectors/notifications/:connectorId', requireActiveSubscription, (req, res, next) => {
    void upsertNotificationHandler(req, res, next, req.params.connectorId);
  });

  app.delete('/api/connectors/notifications/:connectorId', requireActiveSubscription, (req: any, res: Response, next: NextFunction) => {
    try {
      const existing = db
        .prepare('SELECT * FROM notification_connectors WHERE id = ? AND subscription_id = ?')
        .get(req.params.connectorId, req.activeSub.id) as any;
      if (!existing) throw new HttpError(404, 'Notification connector not found.');
      db.prepare('DELETE FROM notification_connectors WHERE id = ?').run(existing.id);
      addAuditLog({
        subscriptionId: req.activeSub.id,
        userId: req.authUser.id,
        actor: req.authUser.username,
        category: 'Connector',
        action: `Deleted ${existing.connector_type} connector '${existing.name}'`,
        target: existing.id,
      });
      res.json({ status: 'deleted', id: existing.id });
    } catch (err) {
      next(err);
    }
  });

  const testConnectorHandler = async (req: any, res: Response, next: NextFunction, connectorId?: string) => {
    try {
      const body = req.body || {};
      const existing = connectorId
        ? (db
            .prepare('SELECT * FROM notification_connectors WHERE id = ? AND subscription_id = ?')
            .get(connectorId, req.activeSub.id) as any)
        : null;
      if (connectorId && !existing) throw new HttpError(404, 'Notification connector not found.');

      const cType = existing?.connector_type || normalizeConnectorType(body.connector_type);
      if (!cType) throw new HttpError(400, 'connector_type is required.');
      const sec = existing?.credential_reference
        ? retrieveSecret(req.activeSub.id, existing.credential_reference)
        : {};
      const sendTest = Boolean(body.send_test_message);

      if (cType === 'email_smtp') {
        const host = String(body.smtp_host || existing?.smtp_host || '').trim();
        const port = Number(body.smtp_port || existing?.smtp_port || 587);
        const securityMode = String(body.security_mode || existing?.security_mode || 'STARTTLS');
        const authType = String(body.auth_type || existing?.auth_type || 'UsernamePassword');
        const username = String(body.smtp_username || existing?.smtp_username || '').trim();
        const password = String(body.smtp_password || sec.smtp_password || '').trim();
        const fromEmail = String(body.from_email || existing?.from_email || 'cicd@example.com').trim();
        const fromName = String(body.from_name || existing?.from_name || 'DevForge CI/CD').trim();
        const recipient = String(
          body.recipient_email || body.test_recipient || existing?.test_recipient || fromEmail
        ).trim();
        if (!host) throw new HttpError(400, 'SMTP Host is required.');

        const result = await verifyAndOptionallySendSmtp({
          host,
          port,
          securityMode,
          authType,
          username,
          password,
          fromEmail,
          fromName,
          recipientEmail: recipient,
          sendTestMessage: sendTest,
        });

        if (existing) {
          db.prepare('UPDATE notification_connectors SET status = ?, last_tested_at = ?, updated_at = ? WHERE id = ?').run(
            result.ok ? 'Connected' : 'Failed',
            nowIso(),
            nowIso(),
            existing.id
          );
        }
        return res.json(result);
      }

      // Microsoft Teams test
      const rawWebhook = String(body.webhook_url || sec.webhook_url || '').trim();
      if (!rawWebhook) throw new HttpError(400, 'Microsoft Teams Webhook URL is required.');
      const safeUrl = validateExternalHttpUrl(rawWebhook);
      if (!safeUrl.startsWith('https://')) {
        throw new HttpError(400, 'Microsoft Teams Webhook URL must use HTTPS.');
      }

      if (sendTest) {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        const hdrName = body.custom_header_name || existing?.custom_header_name;
        const hdrVal = body.auth_secret || sec.auth_secret;
        if (hdrName && hdrVal) {
          headers[String(hdrName)] = String(hdrVal);
        }
        const cardPayload = {
          type: 'message',
          attachments: [
            {
              contentType: 'application/vnd.microsoft.card.adaptive',
              contentUrl: null,
              content: {
                $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
                type: 'AdaptiveCard',
                version: '1.4',
                body: [
                  { type: 'TextBlock', text: 'DevForge CI/CD - Teams Connector Test', weight: 'Bolder', size: 'Medium' },
                  {
                    type: 'TextBlock',
                    text: `Channel ${body.channel_name || existing?.channel_name || 'Workflows'} connected successfully.`,
                    wrap: true,
                  },
                ],
              },
            },
          ],
        };
        const resp = await fetch(safeUrl, {
          method: 'POST',
          headers,
          body: JSON.stringify(cardPayload),
        });
        if (!resp.ok) {
          const text = await resp.text().catch(() => '');
          throw new HttpError(502, `Teams webhook returned HTTP ${resp.status}: ${text.slice(0, 200)}`);
        }
      }

      if (existing) {
        db.prepare('UPDATE notification_connectors SET status = ?, last_tested_at = ?, updated_at = ? WHERE id = ?').run(
          'Connected',
          nowIso(),
          nowIso(),
          existing.id
        );
      }
      res.json({
        ok: true,
        message: sendTest
          ? 'Adaptive Card test notification delivered to Microsoft Teams.'
          : 'Microsoft Teams Workflow Webhook URL validated (HTTPS & SSRF check passed).',
      });
    } catch (err) {
      if (connectorId) {
        try {
          db.prepare('UPDATE notification_connectors SET status = ?, last_tested_at = ?, updated_at = ? WHERE id = ?').run(
            'Failed',
            nowIso(),
            nowIso(),
            connectorId
          );
        } catch {
          // ignore
        }
      }
      next(err);
    }
  };

  app.post('/api/connectors/notifications/test', requireActiveSubscription, (req, res, next) => {
    void testConnectorHandler(req, res, next);
  });

  app.post('/api/connectors/notifications/:connectorId/test', requireActiveSubscription, (req, res, next) => {
    void testConnectorHandler(req, res, next, req.params.connectorId);
  });

  app.post('/api/connectors/notifications/:connectorId/sync-jenkins', requireActiveSubscription, async (req: any, res: Response, next: NextFunction) => {
    try {
      const existing = db
        .prepare('SELECT * FROM notification_connectors WHERE id = ? AND subscription_id = ?')
        .get(req.params.connectorId, req.activeSub.id) as any;
      if (!existing) throw new HttpError(404, 'Notification connector not found.');

      const jCfg = resolveJenkinsConfig(req.activeSub.id);
      if (!jCfg) {
        throw new HttpError(400, 'No Jenkins controller configured to sync.');
      }
      const sec = existing.credential_reference
        ? retrieveSecret(req.activeSub.id, existing.credential_reference)
        : {};
      const syncRes = await syncConnectorToJenkinsController(jCfg, existing, sec);
      db.prepare(
        'UPDATE notification_connectors SET jenkins_sync_status = ?, jenkins_sync_error = ?, last_synced_at = ?, updated_at = ? WHERE id = ?'
      ).run(syncRes.status, syncRes.error, syncRes.ok ? nowIso() : null, nowIso(), existing.id);
      const updated = db.prepare('SELECT * FROM notification_connectors WHERE id = ?').get(existing.id);
      res.json(formatConnectorRow(updated));
    } catch (err) {
      next(err);
    }
  });

  // ---------------------------------------------------------------------------
  // Build-Specific Approval State & Decisions (Observing Jenkins Input API)
  // ---------------------------------------------------------------------------
  function buildJobSegments(jobIdentifier: string, branch: string, isMb: boolean): string[] {
    const cleanRaw = String(jobIdentifier || '').trim().replace(/^\/+|\/+$/g, '');
    const basePaths = [`/job/${encodeURIComponent(cleanRaw)}`];
    if (cleanRaw.includes('/')) {
      const parts = cleanRaw.split('/').filter(Boolean);
      if (parts.length > 1) {
        basePaths.push(`/job/${parts.map((p) => encodeURIComponent(p)).join('/job/')}`);
        const leaf = parts[parts.length - 1];
        basePaths.push(`/job/${encodeURIComponent(leaf)}`);
        if (isMb && !leaf.startsWith('mb-')) {
          basePaths.push(`/job/${encodeURIComponent(`mb-${leaf}`)}`);
        }
      }
    } else if (isMb && cleanRaw && !cleanRaw.startsWith('mb-')) {
      basePaths.push(`/job/${encodeURIComponent(`mb-${cleanRaw}`)}`);
    }
    if (!isMb) return Array.from(new Set(basePaths));

    const cleanBranch = String(branch || 'main').trim() || 'main';
    const strippedBranch = stripBranchPrefix(cleanBranch);
    const branchCandidates = Array.from(new Set([cleanBranch, strippedBranch].filter(Boolean)));
    const segments: string[] = [];
    for (const base of basePaths) {
      for (const br of branchCandidates) {
        segments.push(`${base}/job/${encodeURIComponent(br)}`);
        if (br.includes('/')) {
          segments.push(`${base}/job/${encodeURIComponent(encodeURIComponent(br))}`);
        }
      }
    }
    return Array.from(new Set(segments));
  }

  async function fetchJenkinsBuildContext(
    jCfg: { url: string; user: string; token: string },
    jobIdentifier: string,
    branch: string,
    buildNumber: number,
    isMb: boolean
  ): Promise<{
    pendingInputs: any[];
    wfStages: Map<string, any>;
    buildDetails: any;
  }> {
    const segments = buildJobSegments(jobIdentifier, branch, isMb);
    let pendingInputs: any[] = [];
    const wfStages = new Map<string, any>();
    let buildDetails: any = null;

    for (const seg of segments) {
      try {
        const resp = await jenkinsFetchWithCrumb(jCfg, `${seg}/${buildNumber}/wfapi/pendingInputActions`);
        if (resp.status === 404) continue;
        if (resp.ok) {
          const parsed = await resp.json();
          if (Array.isArray(parsed)) pendingInputs = parsed;
        }
        try {
          const descResp = await jenkinsFetchWithCrumb(jCfg, `${seg}/${buildNumber}/wfapi/describe`);
          if (descResp.ok) {
            const descJson = (await descResp.json()) as any;
            for (const st of descJson?.stages || []) {
              if (st?.name) wfStages.set(String(st.name), st);
            }
          }
        } catch {
          // ignore wfapi/describe error
        }
        try {
          const bResp = await jenkinsFetchWithCrumb(jCfg, `${seg}/${buildNumber}/api/json`);
          if (bResp.ok) {
            buildDetails = await bResp.json();
          }
        } catch {
          // ignore build api/json error
        }
        break;
      } catch {
        // try next segment or fall back
      }
    }
    return { pendingInputs, wfStages, buildDetails };
  }

  function lookupWfStage(wfStages: Map<string, any>, stageName: string): any {
    if (wfStages.has(stageName)) return wfStages.get(stageName);
    const norm = String(stageName || '').trim().toLowerCase();
    for (const [k, v] of wfStages.entries()) {
      if (k.trim().toLowerCase() === norm) return v;
    }
    return undefined;
  }

  function matchPendingInputForGate(
    gate: any,
    gateIdx: number,
    totalGates: number,
    pendingInputs: any[],
    wfStages: Map<string, any>
  ): any | null {
    if (!pendingInputs.length) return null;
    const wfSt = lookupWfStage(wfStages, gate.stage_name);
    if (wfSt) {
      const wfStatus = String(wfSt.status || '').toUpperCase();
      if (wfStatus && wfStatus !== 'PAUSED_PENDING_INPUT' && wfStatus !== 'IN_PROGRESS') {
        return null;
      }
    }

    const keys = new Set(
      [gate.approval_message, gate.approval_name, gate.stage_name, gate.step_name]
        .filter(Boolean)
        .map((v) => String(v).trim().toLowerCase())
    );
    for (const pi of pendingInputs) {
      const piStage = String(pi.stage || '').trim().toLowerCase();
      const piMsg = String(pi.message || '').trim().toLowerCase();
      if ((piStage && keys.has(piStage)) || (piMsg && keys.has(piMsg))) {
        return pi;
      }
    }
    if (wfSt && ['PAUSED_PENDING_INPUT', 'IN_PROGRESS'].includes(String(wfSt.status || '').toUpperCase())) {
      return pendingInputs[0];
    }
    if (totalGates === 1 && pendingInputs.length === 1) {
      return pendingInputs[0];
    }
    if (totalGates === 1 && !wfSt && gateIdx === 0) {
      return pendingInputs[0];
    }
    return null;
  }

  function computeGateExpiry(
    rec: any,
    wfSt: any,
    buildDetails: any
  ): { expiresAt: Date; isExpired: boolean } {
    const gateMin = Math.max(1, Number(rec.timeout_minutes) || 1440);
    const linkMin = Math.max(1, Number(approvalLinkExpireMinutes) || 1440);
    const effectiveMin = Math.min(gateMin, linkMin);

    let anchorMs = Date.parse(rec.created_at || '');
    if (wfSt?.startTimeMillis) {
      anchorMs = Number(wfSt.startTimeMillis);
    } else if (buildDetails?.timestamp) {
      anchorMs = Number(buildDetails.timestamp);
    }
    if (!Number.isFinite(anchorMs) || anchorMs <= 0) {
      anchorMs = Date.now();
    }
    const expiresAt = new Date(anchorMs + effectiveMin * 60_000);
    const isExpired =
      Date.now() > expiresAt.getTime() ||
      rec.status === 'Expired' ||
      rec.status === 'TimedOut';
    return { expiresAt, isExpired };
  }

  function findTargetGate(
    rows: any[],
    stageName?: string | null,
    gateSlug?: string | null,
    allowSingleFallback = false
  ): any | null {
    if (!rows.length) return null;
    const normStage = String(stageName || '').trim();
    if (normStage) {
      const lowerStage = normStage.toLowerCase();
      const exact = rows.find(
        (r) =>
          String(r.stage_name || '').trim().toLowerCase() === lowerStage ||
          String(r.approval_name || '').trim().toLowerCase() === lowerStage
      );
      if (exact) return exact;
      const slugNorm = slugify(normStage);
      const bySlug = rows.find(
        (r) => slugify(r.stage_name) === slugNorm || slugify(r.approval_name) === slugNorm
      );
      if (bySlug) return bySlug;
    }
    const normGate = String(gateSlug || '').trim();
    if (normGate) {
      const gSlug = slugify(normGate);
      const byGate = rows.find(
        (r) => slugify(r.approval_name) === gSlug || slugify(r.stage_name) === gSlug
      );
      if (byGate) return byGate;
    }
    if (!normStage && !normGate) {
      return rows.find((r) => r.status === 'WaitingApproval') || rows[0];
    }
    if (allowSingleFallback && rows.length === 1) {
      return rows[0];
    }
    if (rows.length === 1 && String(rows[0].stage_name || '').trim().toLowerCase() === 'manual approval') {
      return rows[0];
    }
    return null;
  }

  function userIsAuthorizedApprover(u: any, authList: any[]): boolean {
    if (u.role === 'admin') return true;
    if (!authList || authList.length === 0) return true;
    const uKeys = [u.id, u.username, u.email, resolveJenkinsUsername(u.username)]
      .filter(Boolean)
      .map((v) => String(v).toLowerCase());
    return authList.some((entry) => {
      if (typeof entry === 'string') {
        return uKeys.includes(entry.trim().toLowerCase());
      }
      const eKeys = [entry.user_id, entry.username, entry.email, entry.jenkins_username]
        .filter(Boolean)
        .map((v) => String(v).toLowerCase());
      return uKeys.some((uk) => eKeys.includes(uk));
    });
  }

  function updateExecutionStatusAfterDecision(
    subId: string,
    pipelineId: string,
    branch: string,
    buildNumber: number,
    gateStatus: string,
    rejectionStrategy: string,
    now: string
  ) {
    if (gateStatus === 'Approved') {
      db.prepare(
        'UPDATE pipeline_executions SET status = ? WHERE subscription_id = ? AND pipeline_id = ? AND branch = ? AND build_number = ?'
      ).run('Running', subId, pipelineId, branch, buildNumber);
    } else if (gateStatus === 'Rejected') {
      const nextExecStatus = rejectionStrategy === 'Fail' ? 'Failed' : 'Aborted';
      db.prepare(
        'UPDATE pipeline_executions SET status = ?, ended_at = COALESCE(ended_at, ?) WHERE subscription_id = ? AND pipeline_id = ? AND branch = ? AND build_number = ?'
      ).run(nextExecStatus, now, subId, pipelineId, branch, buildNumber);
    }
  }

  function resolveTargetBranchForPipeline(
    subId: string,
    pRow: any,
    buildNumber: number,
    branch?: string
  ): string {
    const bCfgAll = JSON.parse(pRow.branch_configuration || '{}');
    const pipeCfg = JSON.parse(pRow.pipeline_configuration || '{}');
    const cleanBranch = String(branch || '').trim();
    const raw = ['null', 'none', 'undefined', 'head', 'detached', 'detached-head'].includes(cleanBranch.toLowerCase()) ? '' : cleanBranch;
    const stripped = stripBranchPrefix(raw);

    const known: string[] = [];
    for (const candidateList of [
      bCfgAll.selectedBranches || [],
      Object.keys(bCfgAll.branchConfigs || {}),
      pipeCfg.multibranchConfig?.selectedBranches || [],
      Object.keys(pipeCfg.multibranchConfig?.branchConfigs || {}),
      [bCfgAll.branch, pipeCfg.singleBranch, pipeCfg.singleBranchRepo?.branch],
    ]) {
      for (const b of candidateList) {
        const bStr = String(b || '').trim();
        if (bStr && !known.includes(bStr)) known.push(bStr);
      }
    }

    if (raw) {
      if (known.includes(raw)) return raw;
      if (known.includes(stripped)) return stripped;
      const lowerMap = new Map(known.map((k) => [k.toLowerCase(), k]));
      if (lowerMap.has(raw.toLowerCase())) return lowerMap.get(raw.toLowerCase())!;
      if (lowerMap.has(stripped.toLowerCase())) return lowerMap.get(stripped.toLowerCase())!;
    }

    const existingRows = db
      .prepare(
        'SELECT branch FROM build_approval_records WHERE subscription_id = ? AND pipeline_id = ? AND build_number = ?'
      )
      .all(subId, pRow.id, buildNumber) as Array<{ branch: string }>;
    if (existingRows.length > 0) {
      if (!raw) return existingRows[0].branch;
      for (const r of existingRows) {
        const rb = String(r.branch || '').trim();
        if (
          rb === raw ||
          rb === stripped ||
          stripBranchPrefix(rb).toLowerCase() === stripped.toLowerCase()
        ) {
          return rb;
        }
      }
    }

    const execRow = db
      .prepare(
        'SELECT branch FROM pipeline_executions WHERE subscription_id = ? AND pipeline_id = ? AND build_number = ? ORDER BY started_at DESC LIMIT 1'
      )
      .get(subId, pRow.id, buildNumber) as { branch?: string } | undefined;
    if (execRow?.branch) {
      const eb = execRow.branch.trim();
      if (!raw || eb === raw || eb === stripped || stripBranchPrefix(eb).toLowerCase() === stripped.toLowerCase()) {
        return eb;
      }
    }

    if (stripped) return stripped;
    return known[0] || 'main';
  }

  async function syncAndListBuildApprovalsInternal(
    subId: string,
    pipelineId: string,
    buildNumber: number,
    branch?: string
  ) {
    const pRow = db
      .prepare('SELECT * FROM pipelines WHERE id = ? AND subscription_id = ?')
      .get(pipelineId, subId) as any;
    if (!pRow) throw new HttpError(404, 'Pipeline not found.');

    const isMb = pRow.pipeline_type === 'Multibranch';
    const targetBranch = resolveTargetBranchForPipeline(subId, pRow, buildNumber, branch);
    const configuredGates = extractApprovalGatesFromPipeline(pRow, targetBranch);

    let pendingInputs: any[] = [];
    let wfStages = new Map<string, any>();
    let buildDetails: any = null;
    const jCfg = resolveJenkinsConfig(subId);
    if (jCfg) {
      const ctx = await fetchJenkinsBuildContext(
        jCfg,
        pRow.jenkins_job_path || pRow.identifier,
        targetBranch,
        buildNumber,
        isMb
      );
      pendingInputs = ctx.pendingInputs;
      wfStages = ctx.wfStages;
      buildDetails = ctx.buildDetails;
    }

    const existingForBuild = db
      .prepare(
        'SELECT * FROM build_approval_records WHERE subscription_id = ? AND pipeline_id = ? AND branch = ? AND build_number = ?'
      )
      .all(subId, pipelineId, targetBranch, buildNumber) as any[];
    const existingByLower = new Map<string, any>(
      existingForBuild.map((r) => [String(r.stage_name || '').trim().toLowerCase(), r])
    );

    const now = nowIso();
    for (let idx = 0; idx < configuredGates.length; idx++) {
      const gate = configuredGates[idx];
      const rec =
        existingForBuild.find((r) => r.stage_name === gate.stage_name) ||
        existingByLower.get(String(gate.stage_name || '').trim().toLowerCase());

      const matchedInput = matchPendingInputForGate(
        gate,
        idx,
        configuredGates.length,
        pendingInputs,
        wfStages
      );
      const wfSt = lookupWfStage(wfStages, gate.stage_name);
      const wfStatus = String(wfSt?.status || '').toUpperCase();

      if (!rec) {
        const recId = makeId('apr');
        const initialStatus =
          matchedInput || wfStatus === 'PAUSED_PENDING_INPUT'
            ? 'WaitingApproval'
            : wfStatus === 'SUCCESS'
            ? 'Approved'
            : wfStatus === 'FAILED'
            ? 'Rejected'
            : wfStatus === 'ABORTED'
            ? 'Aborted'
            : 'Pending';
        db.prepare(
          `INSERT INTO build_approval_records (
            id, subscription_id, pipeline_id, branch, build_number, stage_name, approval_name,
            jenkins_input_id, access_mode, approval_channel, approval_policy, min_approvals,
            authorized_approvers_json, approvals_json, notification_status_json,
            rejection_strategy, timeout_behavior, timeout_minutes, status,
            jenkins_proceed_url, jenkins_abort_url, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          recId,
          subId,
          pipelineId,
          targetBranch,
          buildNumber,
          gate.stage_name,
          gate.approval_name,
          matchedInput?.id || null,
          gate.access_mode,
          gate.approval_channel,
          gate.approval_policy,
          gate.min_approvals,
          JSON.stringify(gate.authorized_approvers),
          JSON.stringify({
            email: gate.approval_channel === 'email' || gate.approval_channel === 'both' ? 'Configured' : 'Disabled',
            teams: gate.approval_channel === 'teams' || gate.approval_channel === 'both' ? 'Configured' : 'Disabled',
          }),
          gate.rejection_strategy,
          gate.timeout_behavior,
          gate.timeout_minutes,
          initialStatus,
          matchedInput?.proceedUrl || null,
          matchedInput?.abortUrl || null,
          now,
          now
        );
      } else if (
        matchedInput &&
        !['Approved', 'Rejected', 'Aborted', 'Expired', 'TimedOut'].includes(rec.status)
      ) {
        db.prepare(
          `UPDATE build_approval_records SET jenkins_input_id = ?, jenkins_proceed_url = ?, jenkins_abort_url = ?, status = 'WaitingApproval', updated_at = ? WHERE id = ?`
        ).run(
          matchedInput.id || rec.jenkins_input_id,
          matchedInput.proceedUrl || rec.jenkins_proceed_url,
          matchedInput.abortUrl || rec.jenkins_abort_url,
          now,
          rec.id
        );
      } else if (wfStatus === 'SUCCESS' && (rec.status === 'WaitingApproval' || rec.status === 'Pending')) {
        db.prepare(
          `UPDATE build_approval_records SET status = 'Approved', decided_at = COALESCE(decided_at, ?), updated_at = ? WHERE id = ?`
        ).run(now, now, rec.id);
      }
    }

    const currentAfterSync = db
      .prepare(
        'SELECT * FROM build_approval_records WHERE subscription_id = ? AND pipeline_id = ? AND branch = ? AND build_number = ?'
      )
      .all(subId, pipelineId, targetBranch, buildNumber) as any[];
    const hasWaiting = currentAfterSync.some((r) => r.status === 'WaitingApproval');
    const recordedInputIds = new Set(currentAfterSync.map((r) => r.jenkins_input_id).filter(Boolean));
    const unmatchedInputs = pendingInputs.filter(
      (pi) => pi && typeof pi === 'object' && !recordedInputIds.has(String(pi.id || ''))
    );
    if (!hasWaiting && unmatchedInputs.length > 0) {
      const inp = unmatchedInputs[0];
      let pausedWf: string | null = null;
      for (const [stName, stObj] of wfStages.entries()) {
        if (String(stObj?.status || '').toUpperCase() === 'PAUSED_PENDING_INPUT') {
          pausedWf = stName;
          break;
        }
      }
      const fallbackStage = String(inp.stage || pausedWf || 'Manual Approval');
      const existingFb = currentAfterSync.find(
        (r) => String(r.stage_name || '').trim().toLowerCase() === fallbackStage.trim().toLowerCase()
      );
      if (existingFb) {
        if (!['Approved', 'Rejected', 'Expired', 'TimedOut'].includes(existingFb.status)) {
          db.prepare(
            `UPDATE build_approval_records SET jenkins_input_id = ?, jenkins_proceed_url = ?, jenkins_abort_url = ?, status = 'WaitingApproval', updated_at = ? WHERE id = ?`
          ).run(
            String(inp.id || '') || existingFb.jenkins_input_id,
            String(inp.proceedUrl || '') || existingFb.jenkins_proceed_url,
            String(inp.abortUrl || '') || existingFb.jenkins_abort_url,
            now,
            existingFb.id
          );
        }
      } else {
        db.prepare(
          `INSERT INTO build_approval_records (
            id, subscription_id, pipeline_id, branch, build_number, stage_name, approval_name,
            jenkins_input_id, access_mode, approval_channel, approval_policy, min_approvals,
            authorized_approvers_json, approvals_json, notification_status_json,
            rejection_strategy, timeout_behavior, timeout_minutes, status,
            jenkins_proceed_url, jenkins_abort_url, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'native_jenkins', 'email', 'Any', 1, '[]', '[]', '{}', 'Abort', 'Abort', 1440, 'WaitingApproval', ?, ?, ?, ?)`
        ).run(
          makeId('apr'),
          subId,
          pipelineId,
          targetBranch,
          buildNumber,
          fallbackStage,
          String(inp.message || fallbackStage),
          String(inp.id || ''),
          String(inp.proceedUrl || ''),
          String(inp.abortUrl || ''),
          now,
          now
        );
      }
    }

    const rows = db
      .prepare(
        'SELECT * FROM build_approval_records WHERE subscription_id = ? AND pipeline_id = ? AND branch = ? AND build_number = ? ORDER BY created_at ASC'
      )
      .all(subId, pipelineId, targetBranch, buildNumber) as any[];

    return { pRow, targetBranch, rows, wfStages, buildDetails };
  }

  async function syncAndListBuildApprovals(
    subId: string,
    pipelineId: string,
    buildNumber: number,
    branch?: string
  ) {
    const { rows } = await syncAndListBuildApprovalsInternal(subId, pipelineId, buildNumber, branch);
    return rows.map(formatApprovalRow);
  }

  async function decideBuildGateCore(params: {
    subId: string;
    user: any;
    pipelineId: string;
    buildNumber: number;
    approved: boolean;
    branch?: string | null;
    stageName?: string | null;
    comment?: string;
  }) {
    const { subId, user: u, pipelineId, buildNumber, approved, branch, stageName, comment } = params;
    const { pRow, targetBranch, rows, wfStages, buildDetails } =
      await syncAndListBuildApprovalsInternal(subId, pipelineId, buildNumber, branch || undefined);

    const rawTarget = findTargetGate(rows, stageName, null, rows.length === 1);
    if (!rawTarget) {
      throw new HttpError(404, 'Approval gate not found for this build.');
    }

    const wfSt = lookupWfStage(wfStages, rawTarget.stage_name);
    const { isExpired } = computeGateExpiry(rawTarget, wfSt, buildDetails);
    if (isExpired && rawTarget.status === 'WaitingApproval') {
      const nowExp = nowIso();
      db.prepare(
        "UPDATE build_approval_records SET status = 'Expired', decided_at = COALESCE(decided_at, ?), updated_at = ? WHERE id = ?"
      ).run(nowExp, nowExp, rawTarget.id);
      throw new HttpError(410, 'This approval gate has expired and can no longer be approved.');
    }
    if (rawTarget.status === 'Expired' || rawTarget.status === 'TimedOut') {
      throw new HttpError(410, `Approval gate is '${rawTarget.status}' and can no longer accept decisions.`);
    }
    if (rawTarget.status !== 'WaitingApproval') {
      throw new HttpError(409, `Approval gate is already in '${rawTarget.status}' state.`);
    }

    const target = formatApprovalRow(rawTarget);
    const authList: any[] = target.authorized_approvers || [];
    if (!userIsAuthorizedApprover(u, authList)) {
      throw new HttpError(403, 'You are not an authorized approver for this gate.');
    }

    const decisions: any[] = target.approvals || [];
    if (decisions.some((d) => d.user_id === u.id || d.username === u.username)) {
      throw new HttpError(409, 'You have already submitted a decision for this approval gate.');
    }

    const now = nowIso();
    decisions.push({
      user_id: u.id,
      username: u.username,
      full_name: u.full_name,
      decision: approved ? 'approved' : 'rejected',
      comment: String(comment || '').trim(),
      decided_at: now,
    });

    let nextStatus = target.status;
    let decidedBy: string | null = null;
    let decidedAt: string | null = null;
    let quorumMet = false;

    if (!approved) {
      nextStatus = 'Rejected';
      decidedBy = u.username;
      decidedAt = now;
    } else {
      const approvedCount = decisions.filter((d) => d.decision === 'approved').length;
      const required =
        target.approval_policy === 'All' && authList.length > 0
          ? authList.length
          : target.approval_policy === 'MinimumN'
          ? Math.max(1, Number(target.min_approvals) || 1)
          : 1;
      if (approvedCount >= required) {
        quorumMet = true;
        nextStatus = 'Approved';
        decidedBy = u.username;
        decidedAt = now;
      } else {
        nextStatus = 'WaitingApproval';
      }
    }

    if (!approved || quorumMet) {
      const jCfg = resolveJenkinsConfig(subId);
      if (!jCfg) {
        throw new HttpError(502, 'Jenkins controller configuration is unavailable for this subscription.');
      }
      const isMb = pRow.pipeline_type === 'Multibranch';
      let inputId = target.jenkins_input_id;
      const segments = buildJobSegments(pRow.jenkins_job_path || pRow.identifier, target.branch, isMb);
      if (!inputId) {
        const ctx = await fetchJenkinsBuildContext(
          jCfg,
          pRow.jenkins_job_path || pRow.identifier,
          target.branch,
          buildNumber,
          isMb
        );
        if (ctx.pendingInputs.length > 0) {
          inputId = String(ctx.pendingInputs[0].id || '');
        }
      }
      if (!inputId) {
        throw new HttpError(
          409,
          'Jenkins build is not currently waiting on an active input step for this stage.'
        );
      }

      let submitted = false;
      let lastErrMsg = '';
      for (const seg of segments) {
        const actionPath = approved
          ? `${seg}/${buildNumber}/input/${encodeURIComponent(inputId)}/proceedEmpty`
          : `${seg}/${buildNumber}/input/${encodeURIComponent(inputId)}/abort`;
        const jResp = await jenkinsFetchWithCrumb(jCfg, actionPath, { method: 'POST' });
        if (jResp.ok || jResp.status === 302) {
          submitted = true;
          break;
        }
        lastErrMsg = `Jenkins returned HTTP ${jResp.status} submitting input action.`;
        if (jResp.status !== 404) break;
      }
      if (!submitted) {
        throw new HttpError(502, lastErrMsg || 'Failed to submit Jenkins input gate decision.');
      }

      updateExecutionStatusAfterDecision(
        subId,
        pipelineId,
        target.branch,
        buildNumber,
        nextStatus,
        target.rejection_strategy || 'Abort',
        now
      );
    }

    db.prepare(
      `UPDATE build_approval_records SET approvals_json = ?, status = ?, decided_by = ?, decided_at = ?, updated_at = ? WHERE id = ?`
    ).run(JSON.stringify(decisions), nextStatus, decidedBy, decidedAt, now, target.id);

    addAuditLog({
      subscriptionId: subId,
      userId: u.id,
      actor: u.username,
      category: 'PipelineApproval',
      action: `${approved ? 'Approved' : 'Rejected'} stage '${target.stage_name}' on build #${buildNumber}`,
      target: `${pRow.identifier}@${target.branch}#${buildNumber}`,
    });

    const updated = db.prepare('SELECT * FROM build_approval_records WHERE id = ?').get(target.id);
    return { pRow, rec: updated, formatted: formatApprovalRow(updated) };
  }

  function formatPublicReviewPayload(
    pRow: any,
    rec: any,
    u: any,
    expiresAt: Date,
    isExpired: boolean,
    approvalToken: string | null
  ) {
    const formatted = formatApprovalRow(rec);
    const alreadyDecided = formatted.approvals.some(
      (a: any) => a.user_id === u.id || a.username === u.username
    );
    const isAuthorized = userIsAuthorizedApprover(u, formatted.authorized_approvers || []);
    const effectiveStatus = isExpired && formatted.status === 'WaitingApproval' ? 'Expired' : formatted.status;
    const canAct =
      formatted.status === 'WaitingApproval' && !isExpired && isAuthorized && !alreadyDecided;

    let denialReason: string | null = null;
    if (!isAuthorized) {
      denialReason = 'You are not an authorized approver for this approval stage.';
    } else if (alreadyDecided) {
      denialReason = 'You have already submitted your decision for this approval stage.';
    } else if (isExpired || formatted.status === 'Expired' || formatted.status === 'TimedOut') {
      denialReason = 'This approval link has expired.';
    } else if (formatted.status === 'Pending') {
      denialReason =
        'This approval stage is pending in Jenkins and not yet waiting on the interactive approval step. Click Refresh Status once Jenkins reaches this stage.';
    } else if (formatted.status !== 'WaitingApproval') {
      denialReason = `This approval stage is already '${formatted.status}'.`;
    }

    return {
      id: formatted.id,
      pipeline_id: pRow.id,
      pipeline_name: pRow.pipeline_name,
      pipeline_type: pRow.pipeline_type,
      branch: formatted.branch,
      build_number: formatted.build_number,
      stage_name: formatted.stage_name,
      approval_name: formatted.approval_name,
      status: effectiveStatus,
      approval_policy: formatted.approval_policy,
      min_approvals: formatted.min_approvals,
      required_approvals: formatted.required_approvals,
      approved_count: formatted.approved_count,
      authorized_approvers: (formatted.authorized_approvers || []).map((a: any) =>
        typeof a === 'string'
          ? { username: a, full_name: null, jenkins_username: a }
          : {
              username: a.username || '',
              full_name: a.full_name || null,
              jenkins_username: a.jenkins_username || a.username || '',
            }
      ),
      approvals: formatted.approvals,
      decided_by: formatted.decided_by,
      decided_at: formatted.decided_at,
      expires_at: expiresAt.toISOString(),
      is_expired: isExpired || formatted.status === 'Expired' || formatted.status === 'TimedOut',
      already_decided: alreadyDecided,
      can_approve: canAct,
      can_reject: canAct,
      denial_reason: denialReason,
      approval_token: canAct ? approvalToken : null,
    };
  }

  app.get('/api/approvals/pending', requireActiveSubscription, (req: any, res: Response) => {
    const rows = db
      .prepare(
        "SELECT * FROM build_approval_records WHERE subscription_id = ? AND status = 'WaitingApproval' ORDER BY created_at DESC LIMIT 50"
      )
      .all(req.activeSub.id) as any[];
    res.json({ approvals: rows.map(formatApprovalRow) });
  });

  app.get('/api/approvals/review', authenticateRequest, async (req: any, res: Response, next: NextFunction) => {
    try {
      let pipelineId = req.query.pipeline ? String(req.query.pipeline).trim() : '';
      let branch = req.query.branch ? String(req.query.branch).trim() : '';
      let buildNumber = req.query.build ? Number(req.query.build) : 0;
      let stage = req.query.stage ? String(req.query.stage).trim() : '';
      const gate = req.query.gate ? String(req.query.gate).trim() : '';
      const token = req.query.token ? String(req.query.token).trim() : '';
      let expectedSubId = '';

      if (token) {
        const payload = verifyApprovalToken(token, 'approval_link');
        pipelineId = String(payload.pipeline_id || '');
        branch = String(payload.branch || '');
        buildNumber = Number(payload.build_number || 0);
        stage = String(payload.stage_name || '') || stage;
        expectedSubId = String(payload.subscription_id || '');
      }

      if (!pipelineId || !Number.isFinite(buildNumber) || buildNumber < 1) {
        throw new HttpError(400, 'Missing pipeline or build_number in approval link.');
      }

      const sub = resolveApprovalSubscription(req.authUser, pipelineId);
      if (expectedSubId && sub.id !== expectedSubId) {
        throw new HttpError(404, 'Approval gate not found.');
      }

      const cleanBranch = ['null', 'none', 'undefined', 'head', 'detached', 'detached-head'].includes(branch.toLowerCase()) ? '' : branch;
      const { pRow, rows, wfStages, buildDetails } = await syncAndListBuildApprovalsInternal(
        sub.id,
        pipelineId,
        buildNumber,
        cleanBranch || undefined
      );

      let rec = findTargetGate(rows, stage || null, gate || null, rows.length === 1);
      if (!rec) {
        throw new HttpError(404, 'Approval gate not found for this pipeline build and stage.');
      }

      const wfSt = lookupWfStage(wfStages, rec.stage_name);
      const { expiresAt, isExpired } = computeGateExpiry(rec, wfSt, buildDetails);
      if (isExpired && rec.status === 'WaitingApproval') {
        const nowExp = nowIso();
        db.prepare(
          "UPDATE build_approval_records SET status = 'Expired', decided_at = COALESCE(decided_at, ?), updated_at = ? WHERE id = ?"
        ).run(nowExp, nowExp, rec.id);
        rec = db.prepare('SELECT * FROM build_approval_records WHERE id = ?').get(rec.id);
      }

      const formatted = formatApprovalRow(rec);
      const alreadyDecided = formatted.approvals.some(
        (a: any) => a.user_id === req.authUser.id || a.username === req.authUser.username
      );
      const isAuthorized = userIsAuthorizedApprover(
        req.authUser,
        formatted.authorized_approvers || []
      );
      let actionToken: string | null = null;
      if (rec.status === 'WaitingApproval' && !isExpired && isAuthorized && !alreadyDecided) {
        const remSecs = Math.max(60, Math.floor((expiresAt.getTime() - Date.now()) / 1000));
        actionToken = signApprovalActionToken({
          userId: req.authUser.id,
          subscriptionId: sub.id,
          pipelineId: pRow.id,
          branch: rec.branch,
          buildNumber: rec.build_number,
          stageName: rec.stage_name,
          jenkinsInputId: rec.jenkins_input_id,
          ttlSeconds: Math.min(900, remSecs),
        }).token;
      }

      res.json(
        formatPublicReviewPayload(pRow, rec, req.authUser, expiresAt, isExpired, actionToken)
      );
    } catch (err) {
      next(err);
    }
  });

  app.post(
    '/api/approvals/review/decision',
    authenticateRequest,
    async (req: any, res: Response, next: NextFunction) => {
      try {
        const body = req.body || {};
        const approvalToken = String(body.approval_token || '').trim();
        const decision = String(body.decision || '').trim().toLowerCase();
        const comment = String(body.comment || '');
        if (!approvalToken || (decision !== 'approve' && decision !== 'reject')) {
          throw new HttpError(400, 'approval_token and valid decision (approve|reject) are required.');
        }

        const payload = verifyApprovalToken(approvalToken, 'approval_action');
        if (payload.sub !== req.authUser.id) {
          throw new HttpError(403, 'Approval token does not belong to the authenticated user.');
        }

        const pipelineId = String(payload.pipeline_id || '');
        const sub = resolveApprovalSubscription(req.authUser, pipelineId);
        if (payload.subscription_id && sub.id !== payload.subscription_id) {
          throw new HttpError(403, 'Tenant mismatch for approval token.');
        }

        const approved = decision === 'approve';
        const { pRow, rec } = await decideBuildGateCore({
          subId: sub.id,
          user: req.authUser,
          pipelineId,
          buildNumber: Number(payload.build_number),
          approved,
          branch: String(payload.branch || ''),
          stageName: String(payload.stage_name || ''),
          comment,
        });

        revokeApprovalJti(String(payload.jti || ''), Number(payload.exp || 0));
        const { expiresAt, isExpired } = computeGateExpiry(rec, null, null);
        res.json({
          approval: formatPublicReviewPayload(pRow, rec, req.authUser, expiresAt, isExpired, null),
        });
      } catch (err) {
        next(err);
      }
    }
  );

  app.get(
    '/api/pipelines/:pipelineId/builds/:buildNumber/approvals',
    authenticateRequest,
    async (req: any, res: Response, next: NextFunction) => {
      try {
        const sub = resolveApprovalSubscription(req.authUser, req.params.pipelineId);
        const buildNumber = Number(req.params.buildNumber);
        const branch = req.query.branch ? String(req.query.branch) : undefined;
        const approvals = await syncAndListBuildApprovals(
          sub.id,
          req.params.pipelineId,
          buildNumber,
          branch
        );
        res.json({ pipeline_id: req.params.pipelineId, build_number: buildNumber, approvals });
      } catch (err) {
        next(err);
      }
    }
  );

  const handleDecision = async (req: any, res: Response, next: NextFunction, approved: boolean) => {
    try {
      const sub = resolveApprovalSubscription(req.authUser, req.params.pipelineId);
      const buildNumber = Number(req.params.buildNumber);
      const branch = req.query.branch ? String(req.query.branch) : undefined;
      const { stage_name, comment } = req.body || {};
      const { formatted } = await decideBuildGateCore({
        subId: sub.id,
        user: req.authUser,
        pipelineId: req.params.pipelineId,
        buildNumber,
        approved,
        branch,
        stageName: stage_name,
        comment,
      });
      res.json({ approval: formatted });
    } catch (err) {
      next(err);
    }
  };

  app.post(
    '/api/pipelines/:pipelineId/builds/:buildNumber/approvals/approve',
    authenticateRequest,
    (req, res, next) => {
      void handleDecision(req, res, next, true);
    }
  );

  app.post(
    '/api/pipelines/:pipelineId/builds/:buildNumber/approvals/reject',
    authenticateRequest,
    (req, res, next) => {
      void handleDecision(req, res, next, false);
    }
  );
}

