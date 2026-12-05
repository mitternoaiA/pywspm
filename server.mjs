#!/usr/bin/env node
// The app's server, run directly by the platform on its JavaScript runtime
// (Bun). It serves the same surface as before: the index page, the
// subscription endpoint, and the WebSocket proxy paths, listening on the
// reserved service port, which arrives in the PORT variable, on 0.0.0.0.
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { exec } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));

// 环境变量
const UUID = process.env.UUID || 'e6385190-340d-4191-8de9-f94a541a3d31';   // 节点UUID
const NEZHA_SERVER = process.env.NEZHA_SERVER || '';    // 哪吒v0填写格式: nezha.xxx.com  哪吒v1填写格式: nezha.xxx.com:8008
const NEZHA_PORT = process.env.NEZHA_PORT || '';        // 哪吒v1请留空，哪吒v0 agent端口
const NEZHA_KEY = process.env.NEZHA_KEY || '';          // 哪吒v0或v1密钥，哪吒面板后台命令里获取
const DOMAIN = process.env.DOMAIN || '';                // 项目分配的域名或反代后的域名,不包含https://前缀,例如: domain.xxx.com
const SUB_PATH = process.env.SUB_PATH || 'lol';         // 节点订阅token
const NAME = process.env.NAME || '';                    // 节点名称
const WSPATH = process.env.WSPATH || UUID.slice(0, 8);  // 节点路径
const PORT = parseInt(process.env.SERVER_PORT || process.env.PORT || '3000', 10);  // http和ws端口
const AUTO_ACCESS = (process.env.AUTO_ACCESS || '').toLowerCase() === 'true'; // 自动访问保活
const DEBUG = (process.env.DEBUG || '').toLowerCase() === 'true'; // 调试使用

// 全局变量
let CurrentDomain = DOMAIN;
let CurrentPort = 443;
let Tls = 'tls';
let ISP = '';

// 日志
function log(level, message) {
  console.log(`${new Date().toISOString().replace('T', ' ').slice(0, 19)} - ${level} - ${message}`);
}
function logError(message) {
  if (DEBUG) log('ERROR', message);
}

const DNS_SERVERS = ['8.8.4.4', '1.1.1.1'];
const BLOCKED_DOMAINS = [
  'speedtest.net', 'fast.com', 'speedtest.cn', 'speed.cloudflare.com', 'speedof.me',
  'testmy.net', 'bandwidth.place', 'speed.io', 'librespeed.org', 'speedcheck.org'
];

function isBlockedDomain(host) {
  if (!host) return false;
  const hostLower = host.toLowerCase();
  return BLOCKED_DOMAINS.some(
    (blocked) => hostLower === blocked || hostLower.endsWith('.' + blocked)
  );
}

function isIp(host) {
  return net.isIP(host) !== 0;
}

async function fetchWithTimeout(url, options = {}, ms = 5000) {
  return fetch(url, { ...options, signal: AbortSignal.timeout(ms) });
}

async function getIsp() {
  try {
    const resp = await fetchWithTimeout('https://api.ip.sb/geoip',
      { headers: { 'User-Agent': 'Mozilla/5.0' } }, 3000);
    if (resp.status === 200) {
      const data = await resp.json();
      ISP = `${data.country_code || ''}-${data.isp || ''}`.replace(/ /g, '_');
      return;
    }
  } catch {}

  try {
    const resp = await fetchWithTimeout('http://ip-api.com/json',
      { headers: { 'User-Agent': 'Mozilla/5.0' } }, 3000);
    if (resp.status === 200) {
      const data = await resp.json();
      ISP = `${data.countryCode || ''}-${data.org || ''}`.replace(/ /g, '_');
      return;
    }
  } catch {}

  ISP = 'Unknown';
}

async function getIp() {
  if (!DOMAIN || DOMAIN === 'your-domain.com') {
    try {
      const resp = await fetchWithTimeout('https://api-ipv4.ip.sb/ip', {}, 5000);
      if (resp.status === 200) {
        const ip = (await resp.text()).trim();
        CurrentDomain = ip;
        Tls = 'none';
        CurrentPort = PORT;
        return;
      }
    } catch (e) {
      logError(`Failed to get IP: ${e}`);
    }
    CurrentDomain = 'change-your-domain.com';
    Tls = 'tls';
    CurrentPort = 443;
  } else {
    CurrentDomain = DOMAIN;
    Tls = 'tls';
    CurrentPort = 443;
  }
}

async function resolveHost(host) {
  if (isIp(host)) return host;

  for (const dnsServer of DNS_SERVERS) {
    try {
      const resp = await fetchWithTimeout(
        `https://dns.google/resolve?name=${host}&type=A`, {}, 5000);
      if (resp.status === 200) {
        const data = await resp.json();
        if (data.Status === 0 && data.Answer) {
          for (const answer of data.Answer) {
            if (answer.type === 1) return answer.data;
          }
        }
      }
    } catch {
      continue;
    }
  }

  return host; // 如果解析失败，返回原始域名
}

function sha224Hex(text) {
  return crypto.createHash('sha224').update(text, 'utf8').digest('hex');
}

function formatIpv6(bytes) {
  const groups = [];
  for (let j = 0; j < 16; j += 2) {
    groups.push(((bytes[j] << 8) + bytes[j + 1]).toString(16).padStart(4, '0'));
  }
  return groups.join(':');
}

// 解析地址。atyp 表示地址类型；domainAtyp 是该协议里代表域名的值
// (VLESS 用 2，Trojan 和 Shadowsocks 用 3)。返回 { host, offset } 或 null。
function parseAddress(atyp, msg, offset, domainAtyp) {
  if (atyp === 1) { // IPv4
    if (offset + 4 > msg.length) return null;
    const host = `${msg[offset]}.${msg[offset + 1]}.${msg[offset + 2]}.${msg[offset + 3]}`;
    return { host, offset: offset + 4 };
  } else if (atyp === domainAtyp) { // 域名
    if (offset >= msg.length) return null;
    const hostLen = msg[offset];
    offset += 1;
    if (offset + hostLen > msg.length) return null;
    return { host: msg.subarray(offset, offset + hostLen).toString('utf8'), offset: offset + hostLen };
  } else if (atyp === 3 || atyp === 4) { // IPv6
    if (offset + 16 > msg.length) return null;
    return { host: formatIpv6(msg.subarray(offset, offset + 16)), offset: offset + 16 };
  }
  return null;
}

// Minimal RFC 6455 server-side WebSocket over a raw socket: enough for the
// binary proxy protocol the clients speak (masked client frames in, binary
// frames out, plus ping/pong and close).
class WebSocketSession {
  constructor(socket, head) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.fragments = null;
    this.fragmentOpcode = 0;
    this.closed = false;
    this.onMessage = null;
    this.onClose = null;
    socket.on('data', (chunk) => this.#feed(chunk));
    socket.on('error', () => this.close());
    socket.on('end', () => this.close());
    socket.on('close', () => {
      if (!this.closed) {
        this.closed = true;
        if (this.onClose) this.onClose();
      }
    });
    if (head && head.length > 0) this.#feed(head);
  }

  #feed(chunk) {
    if (this.closed) return;
    this.buffer = Buffer.concat([this.buffer, chunk]);
    try {
      while (true) {
        const frame = this.#readFrame();
        if (!frame) break;
        this.#handleFrame(frame);
        if (this.closed) break;
      }
    } catch (e) {
      logError(`WebSocket frame error: ${e}`);
      this.close();
    }
  }

  #readFrame() {
    const buf = this.buffer;
    if (buf.length < 2) return null;
    const fin = (buf[0] & 0x80) !== 0;
    const opcode = buf[0] & 0x0f;
    const masked = (buf[1] & 0x80) !== 0;
    let length = buf[1] & 0x7f;
    let offset = 2;
    if (length === 126) {
      if (buf.length < offset + 2) return null;
      length = buf.readUInt16BE(offset);
      offset += 2;
    } else if (length === 127) {
      if (buf.length < offset + 8) return null;
      const big = buf.readBigUInt64BE(offset);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('frame too large');
      length = Number(big);
      offset += 8;
    }
    let mask = null;
    if (masked) {
      if (buf.length < offset + 4) return null;
      mask = buf.subarray(offset, offset + 4);
      offset += 4;
    }
    if (buf.length < offset + length) return null;
    const payload = Buffer.from(buf.subarray(offset, offset + length));
    if (mask) {
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
    }
    this.buffer = buf.subarray(offset + length);
    return { fin, opcode, payload };
  }

  #handleFrame({ fin, opcode, payload }) {
    if (opcode === 0x8) { // close
      this.sendFrame(0x8, payload.subarray(0, Math.min(payload.length, 2)));
      this.close();
      return;
    }
    if (opcode === 0x9) { // ping
      this.sendFrame(0xA, payload);
      return;
    }
    // pong (0xA) and anything else unexpected: ignore

    if (opcode === 0x1 || opcode === 0x2) {
      if (fin) {
        if (this.onMessage) this.onMessage(opcode, payload);
        else (this.early ??= []).push([opcode, payload]);
      } else {
        this.fragments = [payload];
        this.fragmentOpcode = opcode;
      }
      return;
    }
    if (opcode === 0x0) { // continuation
      if (this.fragments) {
        this.fragments.push(payload);
        if (fin) {
          const message = Buffer.concat(this.fragments);
          const msgOpcode = this.fragmentOpcode;
          this.fragments = null;
          if (this.onMessage) this.onMessage(msgOpcode, message);
        }
      }
    }
  }

  sendFrame(opcode, payload) {
    if (this.closed || this.socket.destroyed) return;
    const length = payload.length;
    let header;
    if (length < 126) {
      header = Buffer.from([0x80 | opcode, length]);
    } else if (length < 65536) {
      header = Buffer.alloc(4);
      header[0] = 0x80 | opcode;
      header[1] = 126;
      header.writeUInt16BE(length, 2);
    } else {
      header = Buffer.alloc(10);
      header[0] = 0x80 | opcode;
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(length), 2);
    }
    try {
      this.socket.write(Buffer.concat([header, payload]));
    } catch (e) {
      logError(`WebSocket send error: ${e}`);
    }
  }

  sendBinary(payload) {
    this.sendFrame(0x2, payload);
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    try {
      this.sendFrame(0x8, Buffer.alloc(0));
    } catch {}
    this.socket.end();
    if (this.onClose) this.onClose();
  }
}

// Connects to the proxy target and pipes both ways until either side ends.
// Messages from the client that arrive while the target is connecting are
// sent once it is up.
function startProxy(ws, host, port, remaining, sendResponse) {
  let socket = null;
  let finished = false;
  const pending = remaining && remaining.length > 0 ? [remaining] : [];

  ws.onMessage = (opcode, payload) => {
    if (socket) socket.write(payload);
    else pending.push(payload);
  };
  ws.onClose = () => {
    finished = true;
    pending.length = 0;
    if (socket) socket.destroy();
  };

  if (sendResponse) ws.sendBinary(Buffer.from([0, 0]));

  resolveHost(host)
    .then((resolvedHost) => {
      if (finished) return;
      socket = net.connect(port, resolvedHost);
      socket.setNoDelay(true);
      socket.on('connect', () => {
        for (const chunk of pending) socket.write(chunk);
        pending.length = 0;
      });
      socket.on('data', (data) => ws.sendBinary(data));
      socket.on('end', () => ws.close());
      socket.on('error', (e) => {
        logError(`Connection error: ${e}`);
        ws.close();
      });
    })
    .catch((e) => {
      logError(`Connection error: ${e}`);
      ws.close();
    });
}

function handleVless(ws, msg) {
  if (msg.length < 18 || msg[0] !== 0) return null;

  const uuidBytes = Buffer.from(UUID.replace(/-/g, ''), 'hex');
  if (!msg.subarray(1, 17).equals(uuidBytes)) return null;

  let i = msg[17] + 19;
  if (i + 3 > msg.length) return null;

  const port = msg.readUInt16BE(i);
  i += 2;
  const atyp = msg[i];
  i += 1;

  const parsed = parseAddress(atyp, msg, i, 2);
  if (!parsed) return null;
  const { host } = parsed;
  const remaining = msg.subarray(parsed.offset);

  if (isBlockedDomain(host)) {
    ws.close();
    return true;
  }

  startProxy(ws, host, port, remaining, true);
  return true;
}

function handleTrojan(ws, msg) {
  if (msg.length < 58) return null;

  const receivedHashHex = msg.subarray(0, 56).toString('latin1');

  // 验证密码 - 支持标准UUID和无短横线UUID
  const expectedHashHex1 = sha224Hex(UUID.replace(/-/g, ''));
  const expectedHashHex2 = sha224Hex(UUID);

  if (receivedHashHex !== expectedHashHex1 && receivedHashHex !== expectedHashHex2) return null;

  let offset = 56;
  if (msg[offset] === 0x0d && msg[offset + 1] === 0x0a) offset += 2;

  if (offset >= msg.length) return null;
  const cmd = msg[offset];
  if (cmd !== 1) return null;
  offset += 1;

  if (offset >= msg.length) return null;
  const atyp = msg[offset];
  offset += 1;

  const parsed = parseAddress(atyp, msg, offset, 3);
  if (!parsed) return null;
  offset = parsed.offset;

  if (offset + 2 > msg.length) return null;
  const port = msg.readUInt16BE(offset);
  offset += 2;

  if (msg[offset] === 0x0d && msg[offset + 1] === 0x0a) offset += 2;

  const { host } = parsed;
  const remaining = msg.subarray(offset);

  if (isBlockedDomain(host)) {
    ws.close();
    return true;
  }

  startProxy(ws, host, port, remaining, false);
  return true;
}

function handleShadowsocks(ws, msg) {
  if (msg.length < 7) return null;

  const atyp = msg[0];
  const parsed = parseAddress(atyp, msg, 1, 3);
  if (!parsed) return null;
  let offset = parsed.offset;

  if (offset + 2 > msg.length) return null;
  const port = msg.readUInt16BE(offset);
  offset += 2;

  const { host } = parsed;
  const remaining = msg.subarray(offset);

  if (isBlockedDomain(host)) {
    ws.close();
    return true;
  }

  startProxy(ws, host, port, remaining, false);
  return true;
}

// The first message decides the protocol, exactly as before: VLESS first,
// then Trojan, then Shadowsocks; anything else closes the connection.
function dispatchProtocol(ws, msg) {
  let handled = false;
  if (msg.length > 17 && msg[0] === 0) {
    handled = handleVless(ws, msg);
  }
  if (!handled && msg.length >= 58) {
    handled = handleTrojan(ws, msg);
  }
  if (!handled && msg.length > 0 && (msg[0] === 1 || msg[0] === 3 || msg[0] === 4)) {
    handled = handleShadowsocks(ws, msg);
  }
  if (!handled) {
    ws.close();
  }
}

function acceptWebSocket(request, socket, head) {
  const key = request.headers['sec-websocket-key'];
  if (!key || (request.headers.upgrade || '').toLowerCase() !== 'websocket') {
    socket.destroy();
    return;
  }
  const accept = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  const ws = new WebSocketSession(socket, head);

  // 等待第一条消息，超时关闭
  const firstMessageTimer = setTimeout(() => ws.close(), 5000);
  let gotFirst = false;
  ws.onMessage = (opcode, payload) => {
    if (gotFirst) return;
    gotFirst = true;
    clearTimeout(firstMessageTimer);
    if (opcode !== 0x2) {
      // 不是二进制帧
      ws.close();
      return;
    }
    try {
      dispatchProtocol(ws, payload);
    } catch (e) {
      logError(`WebSocket handler error: ${e}`);
      ws.close();
    }
  };
  // 递送在 onMessage 赋值之前到达的帧（例如随升级头一起到达的第一帧）
  const early = ws.early ?? [];
  ws.early = null;
  for (const [opcode, payload] of early) ws.onMessage(opcode, payload);
}

function buildSubscription() {
  const namePart = NAME ? `${NAME}-${ISP}` : ISP;
  const tlsParam = Tls === 'tls' ? 'tls' : 'none';
  const ssTlsParam = Tls === 'tls' ? 'tls;' : '';

  // 生成配置链接
  const vlessUrl = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;
  const trojanUrl = `trojan://${UUID}@${CurrentDomain}:${CurrentPort}?security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;

  const ssMethodPassword = Buffer.from(`none:${UUID}`).toString('base64');
  const ssUrl = `ss://${ssMethodPassword}@${CurrentDomain}:${CurrentPort}?plugin=v2ray-plugin;mode%3Dwebsocket;host%3D${CurrentDomain};path%3D%2F${WSPATH};${ssTlsParam}sni%3D${CurrentDomain};skip-cert-verify%3Dtrue;mux%3D0#${namePart}`;

  const subscription = `${vlessUrl}\n${trojanUrl}\n${ssUrl}`;
  return Buffer.from(subscription).toString('base64') + '\n';
}

function getDownloadUrl() {
  const arch = process.arch;

  if (arch.includes('arm')) {
    if (!NEZHA_PORT) {
      return 'https://arm64.eooce.com/v1';
    } else {
      return 'https://arm64.eooce.com/agent';
    }
  } else {
    if (!NEZHA_PORT) {
      return 'https://amd64.eooce.com/v1';
    } else {
      return 'https://amd64.eooce.com/agent';
    }
  }
}

async function downloadFile() {
  if (!NEZHA_SERVER && !NEZHA_KEY) return;

  try {
    const resp = await fetch(getDownloadUrl());
    if (resp.status === 200) {
      const content = Buffer.from(await resp.arrayBuffer());
      fs.writeFileSync(path.join(here, 'npm'), content);
      fs.chmodSync(path.join(here, 'npm'), 0o755);
      log('INFO', '✅ npm downloaded successfully');
    }
  } catch (e) {
    logError(`Download failed: ${e}`);
  }
}

async function runNezha() {
  try {
    const result = await new Promise((resolve, reject) => {
      exec('ps aux', { timeout: 10000 }, (err, stdout) => (err ? reject(err) : resolve(stdout)));
    });
    if (result.includes('./npm') && result.includes('[n]pm')) {
      log('INFO', 'npm is already running, skip...');
      return;
    }
  } catch {}

  // 等待文件下载完成
  await downloadFile();

  let command = '';
  const tlsPorts = ['443', '8443', '2096', '2087', '2083', '2053'];
  if (NEZHA_SERVER && NEZHA_PORT && NEZHA_KEY) {
    const nezhaTls = tlsPorts.includes(NEZHA_PORT) ? '--tls' : '';
    command = `nohup ./npm -s ${NEZHA_SERVER}:${NEZHA_PORT} -p ${NEZHA_KEY} ${nezhaTls} --disable-auto-update --report-delay 4 --skip-conn --skip-procs >/dev/null 2>&1 &`;
  } else if (NEZHA_SERVER && NEZHA_KEY) {
    if (!NEZHA_PORT) {
      const port = NEZHA_SERVER.includes(':') ? NEZHA_SERVER.split(':').pop() : '';
      const nzTls = tlsPorts.includes(port) ? 'true' : 'false';
      const config = `client_secret: ${NEZHA_KEY}
debug: false
disable_auto_update: true
disable_command_execute: false
disable_force_update: true
disable_nat: false
disable_send_query: false
gpu: false
insecure_tls: true
ip_report_period: 1800
report_delay: 4
server: ${NEZHA_SERVER}
skip_connection_count: true
skip_procs_count: true
temperature: false
tls: ${nzTls}
use_gitee_to_upgrade: false
use_ipv6_country_code: false
uuid: ${UUID}`;

      fs.writeFileSync(path.join(here, 'config.yaml'), config);
    }

    command = `nohup ./npm -c config.yaml >/dev/null 2>&1 &`;
  } else {
    return;
  }

  try {
    exec(command, { cwd: here, shell: '/bin/bash' }, () => {});
    log('INFO', '✅ nz started successfully');
  } catch (e) {
    logError(`Error running nz: ${e}`);
  }
}

async function addAccessTask() {
  if (!AUTO_ACCESS || !DOMAIN) return;

  const fullUrl = `https://${DOMAIN}/${SUB_PATH}`;
  try {
    await fetch('https://oooo.serv00.net/add-url', {
      method: 'POST',
      body: JSON.stringify({ url: fullUrl }),
      headers: { 'Content-Type': 'application/json' },
    });
    log('INFO', 'Automatic Access Task added successfully');
  } catch {}
}

function cleanupFiles() {
  for (const file of ['npm', 'config.yaml']) {
    try {
      const full = path.join(here, file);
      if (fs.existsSync(full)) fs.unlinkSync(full);
    } catch {}
  }
}

function serveIndex() {
  try {
    const content = fs.readFileSync(path.join(here, 'index.html'), 'utf8');
    return { body: content, type: 'text/html' };
  } catch {
    return { body: 'Hello world!', type: 'text/html' };
  }
}

async function handleRequest(request, response) {
  const requestPath = request.url.split('?')[0];

  if (requestPath === '/') {
    const { body, type } = serveIndex();
    response.writeHead(200, { 'Content-Type': `${type}; charset=utf-8` });
    response.end(body);
    return;
  }

  if (requestPath === `/${SUB_PATH}`) {
    await getIsp();
    await getIp();
    response.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end(buildSubscription());
    return;
  }

  if (requestPath === `/${WSPATH}`) {
    // 该路径只提供 WebSocket 连接
    response.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end('Invalid WebSocket handshake request\n');
    return;
  }

  response.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  response.end('Not Found\n');
}

function isPortAvailable(port, host = '0.0.0.0') {
  return new Promise((resolve) => {
    const probe = net.createServer();
    probe.once('error', () => resolve(false));
    probe.once('listening', () => probe.close(() => resolve(true)));
    probe.listen(port, host);
  });
}

async function findAvailablePort(startPort, maxAttempts = 100) {
  for (let port = startPort; port < startPort + maxAttempts; port++) {
    if (await isPortAvailable(port)) return port;
  }
  return null;
}

async function main() {
  let actualPort = PORT;

  // 检查端口是否可用，如果不可用则查找可用端口
  if (!(await isPortAvailable(actualPort))) {
    log('WARNING', `Port ${actualPort} is already in use, finding available port...`);
    const newPort = await findAvailablePort(actualPort + 1);
    if (newPort) {
      actualPort = newPort;
      log('INFO', `Using port ${actualPort} instead of ${PORT}`);
    } else {
      log('ERROR', 'No available ports found');
      process.exit(1);
    }
  }

  const server = http.createServer((request, response) => {
    handleRequest(request, response).catch((e) => {
      logError(`HTTP handler error: ${e}`);
      try {
        response.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        response.end('Internal Server Error\n');
      } catch {}
    });
  });

  server.on('upgrade', (request, socket, head) => {
    try {
      const requestPath = request.url.split('?')[0];
      if (!requestPath.includes(`/${WSPATH}`)) {
        socket.destroy();
        return;
      }
      acceptWebSocket(request, socket, head);
    } catch (e) {
      logError(`WebSocket handler error: ${e}`);
      socket.destroy();
    }
  });

  server.listen(actualPort, '0.0.0.0', () => {
    log('INFO', `✅ server is running on port ${actualPort}`);
  });

  // 后台任务
  runNezha();
  const cleanupTimer = setTimeout(cleanupFiles, 180000);

  await addAccessTask();

  function shutdown() {
    clearTimeout(cleanupTimer);
    cleanupFiles();
    server.close();
    process.exit(0);
  }
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);

  await new Promise(() => {});
}

main().catch((e) => {
  logError(`Fatal: ${e}`);
  process.exit(1);
});
