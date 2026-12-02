// Chai Lounge shop backend
// -------------------------------------------------------------
// LOGIN
// "Login with Discord" (OAuth2). Buyers are identified by their Discord
// account, and only members of your server can log in. Buying requires login.
//
// MANUAL UPI CHECKOUT
// 1. Logged-in buyer picks an item and sees your UPI QR.
// 2. After paying, they upload a screenshot via POST /api/payment-proof.
// 3. The order goes to status "proof_submitted" and shows in /admin.
// 4. You press Mark paid (grants the Discord role, or posts a note for
//    non-role items) or Reject.
//
// ADMIN
// GET /admin serves public/admin.html. Log in with ADMIN_PASSWORD. It shows
// accounts, orders with proof screenshots, and blocked buy attempts
// (visitors who clicked Buy without being logged in).
//
// MEMBERS LIST
// GET /api/members returns everyone currently online, grouped under their
// highest "hoisted" Discord role.
// -------------------------------------------------------------

require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const crypto = require('crypto');
const { Client, GatewayIntentBits, AttachmentBuilder, PermissionFlagsBits } = require('discord.js');

const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'orders.json');
const USERS_FILE = path.join(__dirname, 'users.json');
const SESSIONS_FILE = path.join(__dirname, 'sessions.json');
const ATTEMPTS_FILE = path.join(__dirname, 'attempts.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const DISCORD_API = 'https://discord.com/api';

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// ---------- shop catalogue (single source of truth, server-side) ----------
// Prices are in paise (₹1 = 100 paise).
const SHOP_ITEMS = {
  custom_role_colour: { name: 'Custom Role Colour', amount: 4900, type: 'role', roleEnv: 'DISCORD_ROLE_CUSTOM_COLOUR' },
  regulars_badge:     { name: "Regular's Badge",     amount: 9900, type: 'role', roleEnv: 'DISCORD_ROLE_REGULAR_BADGE' },
  vip_voice_access:   { name: 'VIP Voice Access',     amount: 14900, type: 'role', roleEnv: 'DISCORD_ROLE_VIP_VOICE' },
  pin_message:        { name: 'Pin a Message — 24hrs', amount: 2900, type: 'notify' },
};

// ---------- tiny JSON storage helpers ----------
function readJson(file, fallback) {
  if (!fs.existsSync(file)) return fallback;
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJson(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}
const loadOrders = () => readJson(DB_FILE, {});
const saveOrders = (o) => writeJson(DB_FILE, o);
const loadUsers = () => readJson(USERS_FILE, {}); // keyed by Discord user ID
const saveUsers = (u) => writeJson(USERS_FILE, u);
const loadSessions = () => readJson(SESSIONS_FILE, {});
const saveSessions = (s) => writeJson(SESSIONS_FILE, s);
const loadAttempts = () => readJson(ATTEMPTS_FILE, []);
const saveAttempts = (a) => writeJson(ATTEMPTS_FILE, a);

// ---------- sessions (random bearer tokens) ----------
function bearerToken(req) {
  const header = req.headers.authorization || '';
  return header.startsWith('Bearer ') ? header.slice(7) : null;
}
function createSession(data) {
  const token = crypto.randomBytes(32).toString('hex');
  const sessions = loadSessions();
  const now = Date.now();
  for (const t of Object.keys(sessions)) if (sessions[t].expiresAt < now) delete sessions[t];
  sessions[token] = { ...data, expiresAt: now + SESSION_TTL_MS };
  saveSessions(sessions);
  return token;
}
function getSession(req) {
  const token = bearerToken(req);
  if (!token) return null;
  const s = loadSessions()[token];
  if (!s || s.expiresAt < Date.now()) return null;
  return s;
}
function destroySession(req) {
  const token = bearerToken(req);
  if (!token) return;
  const sessions = loadSessions();
  delete sessions[token];
  saveSessions(sessions);
}
function currentUser(req) {
  const s = getSession(req);
  return s && s.role === 'user' ? loadUsers()[s.discordUserId] || null : null;
}

// buyer must be logged in with Discord
function requireUser(req, res, next) {
  const user = currentUser(req);
  if (!user) return res.status(401).json({ error: 'login_required' });
  req.user = user;
  next();
}

// admin must be logged in with the admin password
function requireAdmin(req, res, next) {
  const s = getSession(req);
  if (!s || s.role !== 'admin') return res.status(401).json({ error: 'admin login required' });
  next();
}

// ---------- Discord bot ----------
// Server Members Intent + Presence Intent must be ON in the Developer Portal.
const discord = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildPresences,
  ],
});
discord.once('clientReady', () => {
  console.log(`Discord bot logged in as ${discord.user.tag}`);
  checkOrdersChannel();
  ensureGuildCache().catch((err) => console.warn('Initial member cache warm failed:', err.message));
});

// Warns in the logs if the bot can't post proofs in the orders channel.
async function checkOrdersChannel() {
  const channelId = process.env.ORDERS_CHANNEL_ID;
  if (!channelId) return console.warn('WARNING: ORDERS_CHANNEL_ID is not set — payment proofs will not reach Discord.');
  try {
    const channel = await discord.channels.fetch(channelId);
    const guild = channel.guild;
    const me = await guild.members.fetchMe();
    const perms = channel.permissionsFor(me);
    const needed = { ViewChannel: 'View Channel', SendMessages: 'Send Messages', AttachFiles: 'Attach Files' };
    const missing = Object.keys(needed).filter((k) => !perms?.has(PermissionFlagsBits[k]));
    if (missing.length) {
      console.warn(`WARNING: the bot is missing ${missing.map((k) => needed[k]).join(', ')} in the orders channel. Fix this in the channel's permissions.`);
    } else {
      console.log('Orders channel check OK — the bot can post payment proofs.');
    }
  } catch (err) {
    console.error(`WARNING: the bot cannot access ORDERS_CHANNEL_ID (${channelId}): ${err.message}. Check the ID and that the bot is in the server.`);
  }
}
discord.login(process.env.DISCORD_BOT_TOKEN).catch((err) => {
  console.error('Discord login failed — role granting/member list will not work until this is fixed:', err.message);
});

async function getTargetGuild() {
  const id = process.env.DISCORD_GUILD_ID;
  return discord.guilds.cache.get(id) || discord.guilds.fetch(id);
}

// True only if this Discord user ID is a member of your server.
async function isGuildMember(discordUserId) {
  try {
    const guild = await getTargetGuild();
    if (guild.members.cache.has(discordUserId)) return true;
    await guild.members.fetch(discordUserId);
    return true;
  } catch {
    return false;
  }
}

async function grantRole(discordUserId, roleId) {
  const guild = await getTargetGuild();
  const member = await guild.members.fetch(discordUserId);
  await member.roles.add(roleId);
}

// Fire-and-forget Discord notice for login / authorisation results.
function notifyAuthorization(text) {
  notifyOrdersChannel(text).catch((err) => console.error('authorization notice failed:', err.message));
}

async function notifyOrdersChannel(text, files) {
  const channelId = process.env.ORDERS_CHANNEL_ID;
  if (!channelId) {
    console.log('ORDERS_CHANNEL_ID not set — notification skipped:', text);
    return;
  }
  const channel = await discord.channels.fetch(channelId);
  await channel.send(files ? { content: text, files } : text);
}

// ---------- app ----------
const app = express();

// Render sits in front of the app, so use the forwarded visitor IP for rate limits.
app.set('trust proxy', 1);

// Security headers. The admin page and the site use inline <script>/<style>
// blocks, so the CSP allows those explicitly (blob: is needed for proof previews).
app.use(
  helmet({
    contentSecurityPolicy: {
      useDefaults: true,
      directives: {
        'script-src': ["'self'", "'unsafe-inline'"],
        'style-src': ["'self'", "'unsafe-inline'", 'https:'],
        'img-src': ["'self'", 'data:', 'blob:', 'https:'],
        'connect-src': ["'self'", 'https://discord.com', 'https://api.chailounge.fun', 'http://localhost:3000', 'http://127.0.0.1:3000'],
        'upgrade-insecure-requests': null,
      },
    },
  })
);

// Only failed admin logins count toward the limit, so a logged-in admin is never locked out.
const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 failed password attempts per IP per window
  skipSuccessfulRequests: true,
  message: { error: 'Too many failed login attempts. Try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});
app.use('/api/admin/login', adminLoginLimiter);

const allowedOrigins = new Set(
  [process.env.FRONTEND_ORIGIN, process.env.FRONTEND_URL]
    .filter(Boolean)
    .map((u) => { try { return new URL(u).origin; } catch { return u; } })
);
app.use(
  cors({
    origin(origin, cb) {
      if (!origin || origin === 'null') return cb(null, true);
      if (allowedOrigins.size === 0 || allowedOrigins.has(origin)) return cb(null, true);
      if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) return cb(null, true);
      return cb(null, false);
    },
  })
);

// 8mb so a phone screenshot fits in the proof upload
app.use(express.json({ limit: '8mb' }));

// ---------- public website pages (for local / single-server hosting) ----------
for (const route of ['/', '/index.html']) {
  app.get(route, (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
}
for (const asset of ['chai-lounge.html', 'shop.html', 'chai-lounge-banner.gif']) {
  app.get(`/${asset}`, (req, res) => res.sendFile(path.join(__dirname, asset)));
}

// ---------- login with Discord (OAuth2) ----------
const oauthStates = new Map(); // state -> { expiresAt, redirectUri, returnTo }

function isLocalRequest(req) {
  const host = String(req.hostname || '').toLowerCase();
  return host === 'localhost' || host === '127.0.0.1';
}

function resolveRedirectUri(req) {
  if (isLocalRequest(req) && req.get('host')) {
    return `${req.protocol}://${req.get('host')}/api/auth/discord/callback`;
  }
  return normalizeRedirectUri(process.env.DISCORD_REDIRECT_URI);
}

// DISCORD_REDIRECT_URI must be the callback URL itself, e.g.
// https://api.chailounge.fun/api/auth/discord/callback. If the whole Discord
// authorize link is pasted instead, pull the real redirect_uri out of it.
function normalizeRedirectUri(raw) {
  const value = String(raw || '').trim();
  if (!value) return '';
  if (/discord\.com\/oauth2\/authorize/i.test(value)) {
    try {
      const inner = new URL(value).searchParams.get('redirect_uri');
      if (inner) return inner.trim();
    } catch {}
  }
  return value;
}

function isAllowedReturnOrigin(origin) {
  if (allowedOrigins.has(origin)) return true;
  return /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
}

function resolveReturnUrl(req, candidate) {
  const fallback = isLocalRequest(req) && req.get('host')
    ? `${req.protocol}://${req.get('host')}/`
    : (process.env.FRONTEND_URL || 'http://localhost:3000/');
  if (!candidate) return fallback;
  try {
    const parsed = new URL(String(candidate));
    if ((parsed.protocol === 'http:' || parsed.protocol === 'https:') && isAllowedReturnOrigin(parsed.origin)) {
      parsed.hash = '';
      return parsed.toString();
    }
  } catch {}
  return fallback;
}

app.get('/api/auth/discord/login', (req, res) => {
  const clientId = String(process.env.DISCORD_CLIENT_ID || '').trim();
  const redirectUri = resolveRedirectUri(req);
  if (!clientId || !redirectUri) {
    return res.status(503).send('Discord OAuth2 is not configured on the server (missing DISCORD_CLIENT_ID or DISCORD_REDIRECT_URI).');
  }

  const now = Date.now();
  for (const [k, v] of oauthStates) if (v.expiresAt < now) oauthStates.delete(k);

  const state = crypto.randomBytes(16).toString('hex');
  const returnTo = resolveReturnUrl(req, req.query.return_to || req.get('referer'));
  oauthStates.set(state, { expiresAt: now + 10 * 60 * 1000, redirectUri, returnTo });

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'identify',
    state,
  });
  res.redirect(`https://discord.com/oauth2/authorize?${params}`);
});

app.get('/api/auth/discord/callback', async (req, res) => {
  const { code, state, error } = req.query;
  const stateEntry = oauthStates.get(String(state || ''));
  oauthStates.delete(String(state || ''));

  const front = stateEntry?.returnTo || resolveReturnUrl(req, null);
  const fail = (reason) => res.redirect(`${front}#auth_error=${reason}`);

  if (error) return fail('denied');
  if (!code || !stateEntry || stateEntry.expiresAt < Date.now()) return fail('expired');

  try {
    const tokenRes = await fetch(`${DISCORD_API}/oauth2/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code: String(code),
        redirect_uri: stateEntry.redirectUri,
      }),
    });
    if (!tokenRes.ok) return fail('token');
    const { access_token } = await tokenRes.json();

    const meRes = await fetch(`${DISCORD_API}/users/@me`, {
      headers: { Authorization: `Bearer ${access_token}` },
    });
    if (!meRes.ok) return fail('profile');
    const me = await meRes.json();

    if (!(await isGuildMember(me.id))) {
      notifyAuthorization(`❌ **Unauthorised** — <@${me.id}> (${me.username}) logged in with Discord but is **not** a member of the server.`);
      return fail('not_member');
    }

    const users = loadUsers();
    const now = new Date().toISOString();
    users[me.id] = {
      discordUserId: me.id,
      username: me.username,
      displayName: me.global_name || me.username,
      avatar: me.avatar || null,
      createdAt: users[me.id]?.createdAt || now,
      lastLoginAt: now,
    };
    saveUsers(users);

    notifyAuthorization(`✅ **Authorised** — <@${me.id}> (${me.global_name || me.username}) logged in with Discord and is verified as a server member.`);

    const token = createSession({ role: 'user', discordUserId: me.id });
    res.redirect(`${front}#chai_token=${token}`);
  } catch (err) {
    console.error('discord login failed:', err);
    fail('server');
  }
});

app.post('/api/auth/logout', (req, res) => {
  destroySession(req);
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const user = currentUser(req);
  if (!user) return res.json({ user: null });
  res.json({ user: { displayName: user.displayName, discordUserId: user.discordUserId, avatar: user.avatar } });
});

// ---------- checkout ----------
// Logged-out visitors who click Buy get 401 and the attempt is logged for the
// admin page. Logged-in buyers get an order that waits for payment proof.
app.post('/api/create-order', (req, res) => {
  const itemId = req.body?.itemId;
  const item = SHOP_ITEMS[itemId];
  const user = currentUser(req);

  if (!user) {
    const attempts = loadAttempts();
    attempts.push({
      createdAt: new Date().toISOString(),
      itemId: item ? itemId : String(itemId || ''),
      itemName: item ? item.name : null,
      userAgent: String(req.headers['user-agent'] || '').slice(0, 200),
    });
    saveAttempts(attempts.slice(-2000));
    notifyAuthorization(`⚠️ **Unauthorised buy attempt** — a visitor who is not logged in clicked Buy on **${item ? item.name : String(itemId || 'unknown item')}**.`);
    return res.status(401).json({ error: 'login_required' });
  }

  if (!item) return res.status(400).json({ error: 'unknown item' });

  const orderId = 'order_' + crypto.randomBytes(8).toString('hex');
  const orders = loadOrders();
  orders[orderId] = {
    orderId,
    type: 'manual',
    itemId,
    itemName: item.name,
    username: user.displayName,
    discordUserId: user.discordUserId,
    amount: item.amount,
    status: 'awaiting_payment',
    createdAt: new Date().toISOString(),
  };
  saveOrders(orders);

  res.json({ orderId, itemName: item.name, amount: item.amount, currency: 'INR' });
});

// Buyer uploads the payment screenshot for an order they created.
app.post('/api/payment-proof', requireUser, async (req, res) => {
  try {
    const { orderId, mimeType, data } = req.body || {};
    const orders = loadOrders();
    const order = orders[orderId];

    if (!order || order.discordUserId !== req.user.discordUserId) {
      return res.status(404).json({ error: 'order not found' });
    }
    if (!String(mimeType || '').startsWith('image/')) return res.status(400).json({ error: 'proof must be an image' });
    if (!data) return res.status(400).json({ error: 'missing file data' });

    const buffer = Buffer.from(String(data), 'base64');
    if (buffer.length === 0 || buffer.length > 5 * 1024 * 1024) {
      return res.status(400).json({ error: 'file must be between 1 byte and 5 MB' });
    }

    const ext = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif' }[String(mimeType)] || 'img';
    const storedFile = `${orderId}.${ext}`;
    fs.writeFileSync(path.join(UPLOAD_DIR, storedFile), buffer);

    order.status = 'proof_submitted';
    order.proofFile = storedFile;
    order.proofSubmittedAt = new Date().toISOString();
    orders[orderId] = order;
    saveOrders(orders);

    // The proof is already saved and visible in /admin, so a Discord failure
    // should not make the buyer think their upload failed.
    let discordNotified = true;
    try {
      await notifyOrdersChannel(
        `🧾 Payment proof: **${order.itemName}** (₹${(order.amount / 100).toLocaleString('en-IN')}) from <@${order.discordUserId}> (${order.username}) — order ${orderId}`,
        [new AttachmentBuilder(buffer, { name: storedFile })]
      );
    } catch (err) {
      discordNotified = false;
      console.error('Proof saved, but posting to the orders channel failed:', err.message);
    }

    res.json({ ok: true, status: order.status, discordNotified });
  } catch (err) {
    console.error('payment-proof failed:', err);
    res.status(500).json({ error: 'could not send proof' });
  }
});

app.get('/api/order-status/:orderId', (req, res) => {
  const order = loadOrders()[req.params.orderId];
  if (!order) return res.status(404).json({ error: 'not found' });
  res.json({ status: order.status });
});

// Admin marks a manual order as paid (grants role / notifies).
async function markFulfilled(orderId) {
  const orders = loadOrders();
  const order = orders[orderId];
  if (!order || order.status === 'fulfilled') return;

  const item = SHOP_ITEMS[order.itemId];
  if (item.type === 'role') {
    await grantRole(order.discordUserId, process.env[item.roleEnv]);
  } else if (item.type === 'notify') {
    await notifyOrdersChannel(
      `🧾 Paid: **${item.name}** by <@${order.discordUserId}> (${order.username}) — needs manual action.`
    );
  }

  const latest = loadOrders();
  latest[orderId] = { ...latest[orderId], status: 'fulfilled', fulfilledAt: new Date().toISOString() };
  saveOrders(latest);
}

// ---------- admin ----------
app.get('/admin', (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, 'admin.html'));
});

app.post('/api/admin/login', (req, res) => {
  // trim() guards against stray spaces/newlines from copy-pasting into Render's env settings
  const real = Buffer.from(String(process.env.ADMIN_PASSWORD || '').trim());
  if (!real.length) {
    console.error('Admin login blocked: ADMIN_PASSWORD is not set in the server environment.');
    return res.status(503).json({
      error: 'Admin is not configured yet. Set ADMIN_PASSWORD in the server environment and restart it.',
    });
  }
  const given = Buffer.from(String(req.body?.password || '').trim());
  if (given.length !== real.length || !crypto.timingSafeEqual(given, real)) {
    return res.status(401).json({ error: 'Wrong password.' });
  }
  res.json({ token: createSession({ role: 'admin' }) });
});

app.get('/api/admin/overview', requireAdmin, (req, res) => {
  const users = loadUsers();
  const orders = Object.values(loadOrders());
  const attempts = loadAttempts();

  const isPaid = (o) => o.status === 'fulfilled' || o.status === 'proof_submitted' || !!o.paymentId;

  const orderRows = orders
    .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1))
    .map((o) => ({
      orderId: o.orderId,
      type: o.type,
      username: o.username,
      discordUserId: o.discordUserId,
      itemName: o.itemName,
      amount: o.amount,
      status: o.status,
      createdAt: o.createdAt,
      paymentId: o.paymentId || null,
      proofUrl: o.proofFile ? `/api/admin/proof/${o.orderId}` : null,
      authenticated: true,
      paid: isPaid(o),
    }));

  const accounts = Object.values(users).map((u) => {
    const mine = orders.filter((o) => o.discordUserId === u.discordUserId);
    const paid = mine.filter(isPaid);
    return {
      username: u.displayName,
      discordUserId: u.discordUserId,
      createdAt: u.createdAt,
      lastLoginAt: u.lastLoginAt,
      orderCount: mine.length,
      paidCount: paid.length,
      spentPaise: paid.reduce((sum, o) => sum + (o.amount || 0), 0),
    };
  });

  const paidOrders = orderRows.filter((o) => o.paid);
  res.json({
    stats: {
      accounts: accounts.length,
      authenticatedBuyers: new Set(paidOrders.map((o) => o.discordUserId)).size,
      paidOrders: paidOrders.length,
      revenuePaise: paidOrders.reduce((sum, o) => sum + (o.amount || 0), 0),
      unauthenticatedAttempts: attempts.length,
    },
    orders: orderRows,
    accounts,
    unauthenticatedAttempts: [...attempts].reverse(),
  });
});

// Admin confirms payment (or rejects) a manual order.
app.post('/api/admin/orders/:orderId/mark-paid', requireAdmin, async (req, res) => {
  try {
    await markFulfilled(req.params.orderId);
    res.json({ ok: true });
  } catch (err) {
    console.error('mark-paid failed:', err);
    res.status(500).json({ error: 'could not fulfil order' });
  }
});

app.post('/api/admin/orders/:orderId/reject', requireAdmin, (req, res) => {
  const orders = loadOrders();
  const order = orders[req.params.orderId];
  if (!order) return res.status(404).json({ error: 'not found' });
  order.status = 'rejected';
  saveOrders(orders);
  res.json({ ok: true });
});

app.get('/api/admin/proof/:orderId', requireAdmin, (req, res) => {
  const order = loadOrders()[req.params.orderId];
  if (!order || !order.proofFile) return res.status(404).json({ error: 'no proof' });
  const file = path.join(UPLOAD_DIR, path.basename(order.proofFile));
  if (!fs.existsSync(file)) return res.status(404).json({ error: 'file missing' });
  res.sendFile(file);
});

// ---------- live members, grouped by their highest hoisted role ----------
// GatewayIntents (GuildMembers + GuildPresences) keep guild.members.cache and
// presences updated automatically after the initial fetch. Never call
// guild.members.fetch() on every /api/members poll or Discord rate-limits Opcode 8.
const MEMBER_SYNC_MS = 10 * 60 * 1000;
const ROLE_SYNC_MS = 60 * 1000;
const MEMBERS_RESPONSE_TTL_MS = 5000;

let lastMembersFetchAt = 0;
let lastRolesFetchAt = 0;
let memberSyncInFlight = null;
let cachedMembersPayload = null;
let cachedMembersAt = 0;

async function ensureGuildCache() {
  if (!discord.isReady()) return null;
  const guild = await getTargetGuild();
  const now = Date.now();

  if (now - lastRolesFetchAt > ROLE_SYNC_MS || guild.roles.cache.size === 0) {
    await guild.roles.fetch();
    lastRolesFetchAt = Date.now();
  }

  if (now - lastMembersFetchAt > MEMBER_SYNC_MS) {
    if (!memberSyncInFlight) {
      memberSyncInFlight = guild.members
        .fetch()
        .then(() => {
          lastMembersFetchAt = Date.now();
        })
        .catch((err) => {
          // If Discord rate-limits Opcode 8, back off and still serve cached members.
          lastMembersFetchAt = Date.now() - MEMBER_SYNC_MS + 60 * 1000;
          console.warn('guild.members.fetch skipped (using cache):', err.message);
        })
        .finally(() => {
          memberSyncInFlight = null;
        });
    }
    await memberSyncInFlight;
  }

  return guild;
}

app.get('/api/members', async (req, res) => {
  try {
    const now = Date.now();
    if (cachedMembersPayload && now - cachedMembersAt < MEMBERS_RESPONSE_TTL_MS) {
      return res.json(cachedMembersPayload);
    }

    const guild = await ensureGuildCache();
    if (!guild) return res.status(503).json({ error: 'discord bot starting up' });

    const hoistedRoles = [...guild.roles.cache.values()]
      .filter((r) => r.hoist && r.name !== '@everyone')
      .sort((a, b) => b.position - a.position);

    const groups = hoistedRoles.map((r) => ({
      roleId: r.id,
      roleName: r.name,
      color: r.hexColor === '#000000' ? '#d8a63d' : r.hexColor,
      members: [],
    }));
    const fallback = { roleId: null, roleName: 'Online', color: '#d8a63d', members: [] };

    let onlineCount = 0;

    guild.members.cache.forEach((member) => {
      const status = member.presence?.status;
      if (!status || status === 'offline') return;
      onlineCount++;

      const memberEntry = {
        username: member.displayName,
        avatar: member.user.displayAvatarURL({ extension: 'png', size: 64 }),
        status,
      };

      const topHoisted = hoistedRoles.find((r) => member.roles.cache.has(r.id));
      const bucket = topHoisted ? groups.find((g) => g.roleId === topHoisted.id) : fallback;
      bucket.members.push(memberEntry);
    });

    const result = [...groups, fallback].filter((g) => g.members.length > 0);
    cachedMembersPayload = { groups: result, onlineCount };
    cachedMembersAt = Date.now();
    res.json(cachedMembersPayload);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'could not fetch members' });
  }
});

const configuredRedirect = normalizeRedirectUri(process.env.DISCORD_REDIRECT_URI);
if (!configuredRedirect) {
  console.warn('WARNING: DISCORD_REDIRECT_URI is empty — Discord login will not work.');
} else if (!/^https?:\/\/[^/]+\/api\/auth\/discord\/callback$/.test(configuredRedirect)) {
  console.warn(`WARNING: DISCORD_REDIRECT_URI should be your callback URL (…/api/auth/discord/callback). It is currently "${configuredRedirect}".`);
}

if (!String(process.env.ADMIN_PASSWORD || '').trim()) {
  console.warn('WARNING: ADMIN_PASSWORD is empty — you will not be able to log in at /admin until it is set.');
}

app.listen(PORT, () => console.log(`Shop backend running on http://localhost:${PORT}`));
