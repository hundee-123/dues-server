require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const pool = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

const UPLOAD_DIR = path.join(__dirname, 'uploads');
const CHAPA_SECRET_KEY = process.env.CHAPA_SECRET_KEY;
const APP_BASE_URL = process.env.APP_BASE_URL || `http://localhost:${PORT}`;

const AFROMESSAGE_API_KEY = process.env.AFROMESSAGE_API_KEY || '';
const AFROMESSAGE_SENDER = process.env.AFROMESSAGE_SENDER || '';
const AFROMESSAGE_IDENTIFIER_ID = process.env.AFROMESSAGE_IDENTIFIER_ID || '';

const WHATSAPP_TOKEN = process.env.WHATSAPP_TOKEN || '';
const WHATSAPP_PHONE_NUMBER_ID = process.env.WHATSAPP_PHONE_NUMBER_ID || '';
const WHATSAPP_GROUP_URL = process.env.WHATSAPP_GROUP_URL || '';

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase();
    cb(null, `receipt-${Date.now()}${ext || '.png'}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }
});

const PAYMENT_ACCOUNTS = {
  telebirr: {
    provider: 'Telebirr',
    accountName: 'ADDIS ABABA PROSPORTY PARTY B/OFFICE',
    accountNumber: '1000337399286',
    instructions:
      "Telebirr keessatti lakkoofsa kanaatti ergaa, sana booda Transaction ID fi receipt ol-kaa'aa."
  },
  bank: {
    provider: 'Commercial Bank of Ethiopia',
    accountName: 'ADDIS ABABA PROSPORTY PARTY B/OFFICE',
    accountNumber: '1000337399286',
    instructions:
      "Baankii keessatti account kanaatti dabarsaa, sana booda reference fi receipt ol-kaa'aa."
  }
};

app.use(express.json());
app.use('/uploads', express.static(UPLOAD_DIR));

// --- AUTH & STATIC ---
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '../frontend/login.html'));
});

app.get(/^\/pay\.html\/?$/, (req, res) => {
  res.sendFile(path.join(__dirname, '../frontend/pay.html'));
});

app.use(express.static(path.join(__dirname, '../frontend')));

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

async function ensureDefaultAdmin() {
  const existing = await pool.query('SELECT id FROM users WHERE username = $1', ['admin']);
  if (existing.rows.length === 0) {
    const initialHash = hashPassword('1234');
    await pool.query(
      `INSERT INTO users (username, password_hash, role)
       VALUES ($1, $2, 'admin')`,
      ['admin', initialHash]
    );
  }
}

function calculateMonthlyDues(salary) {
  const s = Number(salary) || 0;
  if (s <= 10000) return 200;
  if (s <= 25000) return 500;
  return 1000;
}

function buildDuesMessage(memberName, month, amount) {
  return `Kabajamoo miseensa keenya ${memberName}, hangi buusii ji'aa (${month}) isin kaffaluu qabdan ${amount} ETB dha.`;
}

function buildGroupDigestMessage(rows, month, onlyUnpaid) {
  const title = `Buusii Ji'aa (${month}) — ${onlyUnpaid ? 'Unpaid' : 'All'}`;
  const lines = rows.map((r, i) => {
    const st = r.payment_status === 'Paid' ? 'Paid' : 'Unpaid';
    return `${i + 1}. ${r.member_name || `Member #${r.member_id}`} (${r.phone || '-'}) — ${Number(r.amount || 0).toFixed(2)} ETB [${st}]`;
  });
  return `${title}\n${lines.join('\n')}`;
}

function mapMember(row) {
  return {
    id: String(row.id),
    name: row.name,
    role: row.role,
    phone: row.phone,
    salary: Number(row.salary) || 0,
    monthlyDues:
      row.monthly_dues !== null && row.monthly_dues !== undefined
        ? Number(row.monthly_dues)
        : null,
    dueDay: Number(row.due_day) || 1,
    createdAt: row.created_at
  };
}

function resolveMemberDues(member) {
  if (
    member.monthly_dues !== null &&
    member.monthly_dues !== undefined &&
    member.monthly_dues !== ''
  ) {
    return Number(member.monthly_dues) || 0;
  }
  return calculateMonthlyDues(member.salary);
}

function mapPayment(row) {
  return {
    id: String(row.id),
    memberId: String(row.member_id),
    memberName: row.member_name || `Member #${row.member_id}`,
    month: row.month,
    amount: Number(row.amount) || 0,
    currency: row.currency || 'ETB',
    method: row.method,
    reference: row.reference,
    providerTxId: row.provider_tx_id || '',
    checkoutUrl: row.checkout_url || null,
    receiptUrl: row.receipt_url || null,
    receiptName: row.receipt_name || null,
    receiptSubmittedAt: row.receipt_submitted_at || null,
    status: row.status,
    confirmationMode:
      row.receipt_submitted_at && row.status === 'Paid' ? 'auto_on_receipt_post' : null,
    createdAt: row.created_at,
    paidAt: row.paid_at || null
  };
}

function computeFileSha256(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function safeUnlink(filePath) {
  if (!filePath) return;
  try {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch (_) {}
}

async function ensurePaymentReceiptColumns() {
  await pool.query(`
    ALTER TABLE payments
    ADD COLUMN IF NOT EXISTS receipt_sha256 TEXT
  `);
}

async function ensureReminderColumns() {
  await pool.query(`
    ALTER TABLE reminders
    ADD COLUMN IF NOT EXISTS error_message TEXT
  `);
}

async function logAudit(action, entityType, entityId, details = {}) {
  try {
    await pool.query(
      `INSERT INTO audit_logs (action, entity_type, entity_id, details)
       VALUES ($1, $2, $3, $4)`,
      [action, entityType, String(entityId), JSON.stringify(details)]
    );
  } catch (err) {
    console.error('Audit log error:', err.message);
  }
}

async function syncReminderOnPaid(memberId, month) {
  if (!memberId || !month) return;
  try {
    await pool.query(
      `UPDATE reminders
       SET status = 'sent', sent_at = COALESCE(sent_at, NOW())
       WHERE member_id = $1 AND month = $2`,
      [memberId, month]
    );
  } catch (err) {
    console.error('Reminder sync on paid failed:', err.message);
  }
}

function normalizePhoneEt(phone) {
  const digits = String(phone || '').replace(/\D/g, '');
  if (digits.startsWith('251') && digits.length === 12) return digits;
  if (digits.length === 10 && (digits.startsWith('09') || digits.startsWith('07'))) {
    return '251' + digits.slice(1);
  }
  if (digits.length === 9 && (digits.startsWith('9') || digits.startsWith('7'))) {
    return '251' + digits;
  }
  return digits;
}

function isValidEtPhone(phone) {
  return /^251[79]\d{8}$/.test(normalizePhoneEt(phone));
}

async function sendWhatsAppCloudMessage(toPhone, message) {
  if (!WHATSAPP_TOKEN || !WHATSAPP_PHONE_NUMBER_ID) {
    throw new Error('WHATSAPP_TOKEN or WHATSAPP_PHONE_NUMBER_ID is not configured in .env');
  }

  const normalized = normalizePhoneEt(toPhone);
  if (!/^251[79]\d{8}$/.test(normalized)) {
    throw new Error(`Invalid Ethiopian phone number for WhatsApp: ${toPhone}`);
  }

  const res = await fetch(
    `https://graph.facebook.com/v21.0/${encodeURIComponent(WHATSAPP_PHONE_NUMBER_ID)}/messages`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${WHATSAPP_TOKEN}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        messaging_product: 'whatsapp',
        recipient_type: 'individual',
        to: normalized,
        type: 'text',
        text: {
          preview_url: false,
          body: message
        }
      })
    }
  );

  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) {
    throw new Error(
      data.error?.message || `WhatsApp Cloud API HTTP ${res.status}`
    );
  }
  return data;
}

async function sendTelegramMessage(chatId, message) {
  const token = process.env.TELEGRAM_BOT_TOKEN || '';
  if (!token) throw new Error('TELEGRAM_BOT_TOKEN is not configured in .env');
  if (!chatId) throw new Error('Member telegram_chat_id is missing');

  const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text: message })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(data.description || `Telegram HTTP ${res.status}`);
  }
  return data;
}

async function sendAfroMessageSms(toPhone, message) {
  if (!AFROMESSAGE_API_KEY) {
    throw new Error('AFROMESSAGE_API_KEY is not configured in .env');
  }
  const normalized = normalizePhoneEt(toPhone);
  if (!/^251[79]\d{8}$/.test(normalized)) {
    throw new Error(`Invalid Ethiopian phone number: ${toPhone}`);
  }

  const body = {
    to: normalized,
    message
  };
  if (AFROMESSAGE_SENDER) body.sender = AFROMESSAGE_SENDER;
  if (AFROMESSAGE_IDENTIFIER_ID) body.from = AFROMESSAGE_IDENTIFIER_ID;

  const res = await fetch('https://api.afromessage.com/api/send', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${AFROMESSAGE_API_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(body)
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.acknowledge === 'error') {
    throw new Error(
      data.response?.errors?.[0] || data.message || `AfroMessage HTTP ${res.status}`
    );
  }
  return data;
}

async function createChapaCheckout({ amount, currency, reference, member, month }) {
  if (!CHAPA_SECRET_KEY) {
    return null;
  }

  const nameParts = String(member.name || 'Member').trim().split(/\s+/);
  const first_name = nameParts[0] || 'Member';
  const last_name = nameParts.slice(1).join(' ') || 'Dues';

  const res = await fetch('https://api.chapa.co/v1/transaction/initialize', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${CHAPA_SECRET_KEY}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      amount: String(amount),
      currency: currency || 'ETB',
      first_name,
      last_name,
      tx_ref: reference,
      callback_url: `${APP_BASE_URL}/api/payments/webhook/chapa`,
      return_url: `${APP_BASE_URL}/dashboard.html?tx_ref=${encodeURIComponent(reference)}`,
      customization: {
        title: 'Monthly Dues',
        description: `Dues for ${month}`
      }
    })
  });

  const payload = await res.json();
  if (!res.ok || payload.status !== 'success') {
    throw new Error(payload.message || 'Chapa initialize failed');
  }
  return payload.data?.checkout_url || null;
}

// --- LOGIN & PASSWORD ---
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const result = await pool.query(
      'SELECT id, username, password_hash, role FROM users WHERE username = $1',
      [String(username || '').trim()]
    );
    const user = result.rows[0];
    if (!user || !verifyPassword(String(password || ''), user.password_hash)) {
      await logAudit('LOGIN_FAILED', 'user', username || 'unknown', { success: false });
      return res.status(401).json({ success: false, message: 'Invalid username or password.' });
    }

    await logAudit('LOGIN_SUCCESS', 'user', user.username, { role: user.role });
    return res.json({
  success: true,
  message: 'Welcome!',
  id: user.id,
  userId: user.id,
  username: user.username,
  role: user.role,
});
  } catch (err) {
    return res.status(500).json({ success: false, message: err.message });
  }
});
// --- USERS / ADMINS ---
app.get('/api/users', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, username, role FROM users ORDER BY id ASC'
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

const PERM_KEYS = [
  'view_records',
  'add_member',
  'edit',
  'delete',
  'export',
  'send_message',
];

async function getUserPermissionsMap(userId) {
  const perms = Object.fromEntries(PERM_KEYS.map((k) => [k, false]));
  const { rows } = await pool.query(
    'SELECT perm_key, allowed FROM user_permissions WHERE user_id = $1',
    [userId]
  );
  for (const r of rows) {
    if (PERM_KEYS.includes(r.perm_key)) {
      perms[r.perm_key] = Boolean(r.allowed);
    }
  }
  return perms;
}

async function resolveCurrentUser(req) {
  if (req.user && req.user.id) return req.user;

  const userId = req.headers['x-user-id'];
  if (!userId) return null;

  const numericId = Number(userId);
  if (!Number.isInteger(numericId) || numericId <= 0) return null;

  const { rows } = await pool.query(
    'SELECT id, username, role FROM users WHERE id = $1',
    [numericId]
  );
  return rows[0] || null;
}

function requireAdminRole() {
  return async (req, res, next) => {
    try {
      const user = await resolveCurrentUser(req);
      if (!user) return res.status(401).json({ message: 'Login required.' });

      req.currentUser = user;
      if (user.username === 'admin' || user.role === 'admin') {
        req.isSuperAdmin = user.username === 'admin';
        return next();
      }

      const perms = await getUserPermissionsMap(user.id);
      req.permissions = perms;
      if (perms.manage_users || perms.can_manage_admins) {
        return next();
      }

      return res.status(403).json({ message: 'Admin access required.' });
    } catch (err) {
      return res.status(500).json({ message: err.message });
    }
  };
}

function requirePermission(permKey) {
  return async (req, res, next) => {
    try {
      const user = await resolveCurrentUser(req);
      if (!user) return res.status(401).json({ message: 'Login required.' });

      req.currentUser = user;
      if (user.username === 'admin') {
        req.isSuperAdmin = true;
        return next();
      }

      const perms = await getUserPermissionsMap(user.id);
      req.permissions = perms;

      if (permKey !== 'view_records' && !perms.view_records && !perms.can_view) {
        return res.status(403).json({ message: 'View permission required.' });
      }
      if (!perms[permKey]) {
        return res.status(403).json({ message: 'Permission denied.' });
      }
      return next();
    } catch (err) {
      return res.status(500).json({ message: err.message });
    }
  };
}

app.post('/api/users', requireAdminRole(), async (req, res) => {
  const { username, password, role, permissions } = req.body;
  const cleanUsername = String(username || '').trim();
  const cleanRole = role === 'staff' ? 'staff' : 'admin';

  if (!cleanUsername || !password || String(password).length < 4) {
    return res.status(400).json({
      message: 'Username and password (min 4 chars) are required.'
    });
  }

  try {
    const existing = await pool.query(
      'SELECT id FROM users WHERE username = $1',
      [cleanUsername]
    );
    if (existing.rows.length > 0) {
      return res.status(409).json({
        message: `Username "${cleanUsername}" duraan jira.`
      });
    }

    const passwordHash = hashPassword(String(password));
    const result = await pool.query(
      `INSERT INTO users (username, password_hash, role)
       VALUES ($1, $2, $3)
       RETURNING id, username, role`,
      [cleanUsername, passwordHash, cleanRole]
    );

    const createdUser = result.rows[0];
    const incoming = permissions && typeof permissions === 'object' ? permissions : {};
    for (const key of PERM_KEYS) {
      const allowed = cleanUsername === 'admin' ? true : Boolean(incoming[key]);
      await pool.query(
        `INSERT INTO user_permissions (user_id, perm_key, allowed)
         VALUES ($1, $2, $3)
         ON CONFLICT (user_id, perm_key)
         DO UPDATE SET allowed = EXCLUDED.allowed`,
        [createdUser.id, key, allowed]
      );
    }

    await logAudit('CREATE_USER', 'user', cleanUsername, {
      role: cleanRole,
      createdBy: req.currentUser?.username || 'admin'
    });
    res.status(201).json(createdUser);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/users/:id', requireAdminRole(), async (req, res) => {
  const { id } = req.params;
  try {
    const target = await pool.query(
      'SELECT id, username FROM users WHERE id = $1',
      [id]
    );
    if (target.rows.length === 0) {
      return res.status(404).json({ message: 'User not found.' });
    }
    if (target.rows[0].username === 'admin') {
      return res.status(400).json({ message: 'Default admin haquun hin danda\'amu.' });
    }

    await pool.query('DELETE FROM user_permissions WHERE user_id = $1', [id]);
    await pool.query('DELETE FROM users WHERE id = $1', [id]);
    await logAudit('DELETE_USER', 'user', target.rows[0].username, { deleted: true });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get('/api/users/:id/permissions', requireAdminRole(), async (req, res) => {
  try {
    const targetId = Number(req.params.id);
    if (!Number.isInteger(targetId) || targetId <= 0) {
      return res.status(400).json({ message: 'Invalid user id.' });
    }

    const target = await pool.query(
      'SELECT id, username, role FROM users WHERE id = $1',
      [targetId]
    );
    if (target.rows.length === 0) {
      return res.status(404).json({ message: 'User not found.' });
    }

    const permissions = await getUserPermissionsMap(targetId);
    return res.json({ user: target.rows[0], permissions });
  } catch (err) {
    return res.status(500).json({ message: err.message });
  }
});

app.put('/api/users/:id/permissions', requireAdminRole(), async (req, res) => {
  try {
    const targetId = Number(req.params.id);
    if (!Number.isInteger(targetId) || targetId <= 0) {
      return res.status(400).json({ message: 'Invalid user id.' });
    }

    const incoming = req.body.permissions || {};
    const target = await pool.query(
      'SELECT id, username, role FROM users WHERE id = $1',
      [targetId]
    );
    if (target.rows.length === 0) {
      return res.status(404).json({ message: 'User not found.' });
    }
    if (target.rows[0].username === 'admin') {
      return res.status(400).json({ message: 'Default admin permissions jijjiiruun hin danda\'amu.' });
    }

    for (const key of PERM_KEYS) {
      const allowed = Boolean(incoming[key]);
      await pool.query(
        `INSERT INTO user_permissions (user_id, perm_key, allowed)
         VALUES ($1, $2, $3)
         ON CONFLICT (user_id, perm_key)
         DO UPDATE SET allowed = EXCLUDED.allowed`,
        [targetId, key, allowed]
      );
    }

    const saved = await getUserPermissionsMap(targetId);
    await logAudit('UPDATE_PERMISSIONS', 'user', target.rows[0].username, saved);
    return res.json({ success: true, user_id: targetId, permissions: saved });
  } catch (err) {
    return res.status(500).json({ message: err.message });
  }
});

// --- AUTH ---
app.get('/api/me', async (req, res) => {
  try {
    const user = await resolveCurrentUser(req);
    if (!user) return res.status(401).json({ message: 'Login required.' });

    const isSuperAdmin = user.username === 'admin';
    const permissions = isSuperAdmin
      ? Object.fromEntries(PERM_KEYS.map((k) => [k, true]))
      : await getUserPermissionsMap(user.id);

    return res.json({
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        isSuperAdmin
      },
      permissions
    });
  } catch (err) {
    return res.status(500).json({ message: err.message });
  }
});

app.post('/api/auth/change-password', async (req, res) => {
  const { username = 'admin', currentPassword, newPassword } = req.body;
  if (!currentPassword || !newPassword || String(newPassword).length < 4) {
    return res.status(400).json({
      message: 'Current password and new password (min 4 chars) are required.'
    });
  }

  try {
    const result = await pool.query(
      'SELECT id, username, password_hash FROM users WHERE username = $1',
      [username]
    );
    const user = result.rows[0];
    if (!user || !verifyPassword(currentPassword, user.password_hash)) {
      return res.status(401).json({ message: 'Current password is incorrect.' });
    }

    const nextHash = hashPassword(newPassword);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [nextHash, user.id]);
    await logAudit('CHANGE_PASSWORD', 'user', user.username, { updated: true });
    return res.json({ success: true, message: 'Password updated in PostgreSQL.' });
  } catch (err) {
    return res.status(500).json({ message: err.message });
  }
});

// --- AUDIT LOGS ---
app.get('/api/audit-logs', requirePermission('view_records'), async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 50, 200);
  try {
    const result = await pool.query(
      `SELECT id, action, entity_type, entity_id, details, created_at
       FROM audit_logs
       ORDER BY id DESC
       LIMIT $1`,
      [limit]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/audit-logs/:id', requireAdminRole(), async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query(
      'DELETE FROM audit_logs WHERE id = $1 RETURNING id',
      [id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Audit log not found.' });
    }
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/audit-logs', requireAdminRole(), async (req, res) => {
  try {
    await pool.query('TRUNCATE TABLE audit_logs RESTART IDENTITY');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});
// --- MEMBER RECORDS (CRUD) ---
app.get('/api/records', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM members ORDER BY id ASC');
    res.json(result.rows.map(mapMember));
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/records', async (req, res) => {
  const { name, role, phone, salary, monthlyDues, dueDay, month } = req.body;
  if (!name || !role || !phone) {
    return res.status(400).json({ message: 'Please fill in all required fields.' });
  }

  const parsedDues =
    monthlyDues !== '' && monthlyDues !== null && monthlyDues !== undefined
      ? Number(monthlyDues)
      : null;
  const parsedDueDay = Math.min(Math.max(Number(dueDay) || 1, 1), 28);

  try {
    const result = await pool.query(
      `INSERT INTO members (name, role, phone, salary, monthly_dues, due_day)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING *`,
      [
        String(name).trim(),
        String(role).trim(),
        String(phone).trim(),
        Number(salary) || 0,
        parsedDues,
        parsedDueDay
      ]
    );
    const created = mapMember(result.rows[0]);
    await logAudit('CREATE', 'member', created.id, created);

    try {
      const now = new Date();
      const fallbackMonth = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
      const targetMonth = /^\d{4}-\d{2}$/.test(String(month || '').trim())
        ? String(month).trim()
        : fallbackMonth;
      const dueDateStr = `${targetMonth}-${String(parsedDueDay).padStart(2, '0')}`;
      const amount = resolveMemberDues(result.rows[0]);
      const message = buildDuesMessage(created.name, targetMonth, amount);

      const existingPay = await pool.query(
        'SELECT id FROM payments WHERE member_id = $1 AND month = $2 LIMIT 1',
        [result.rows[0].id, targetMonth]
      );
      if (existingPay.rows.length === 0) {
        const invoiceRef = `DUE-${result.rows[0].id}-${targetMonth}-${Date.now()}`;
        await pool.query(
          `INSERT INTO payments (member_id, month, amount, currency, method, reference, status)
           VALUES ($1, $2, $3, 'ETB', 'pending_due', $4, 'Unpaid')`,
          [result.rows[0].id, targetMonth, amount, invoiceRef]
        );
        await logAudit('AUTO_INVOICE_UNPAID', 'payment', invoiceRef, {
          memberId: created.id,
          month: targetMonth,
          amount
        });
      }

      const existingRem = await pool.query(
        'SELECT id FROM reminders WHERE member_id = $1 AND month = $2 LIMIT 1',
        [result.rows[0].id, targetMonth]
      );
      if (existingRem.rows.length === 0) {
        await pool.query(
          `INSERT INTO reminders (member_id, month, due_date, amount, channel, message, status)
           VALUES ($1, $2, $3, $4, 'sms', $5, 'queued')`,
          [result.rows[0].id, targetMonth, dueDateStr, amount, message]
        );
      }
    } catch (remErr) {
      console.error('Auto-queue invoice/reminder failed:', remErr.message);
    }

    res.status(201).json(created);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.put('/api/records/:id', async (req, res) => {
  const { id } = req.params;
  const { name, role, phone, salary, monthlyDues, dueDay } = req.body;

  try {
    const existing = await pool.query('SELECT * FROM members WHERE id = $1', [id]);
    if (existing.rows.length === 0) {
      return res.status(404).json({ message: 'Record not found.' });
    }

    const current = existing.rows[0];
    const nextSalary =
      salary !== undefined ? Number(salary) || 0 : Number(current.salary) || 0;
    const nextDues =
      monthlyDues === '' || monthlyDues === null
        ? null
        : monthlyDues !== undefined
          ? Number(monthlyDues)
          : current.monthly_dues;
    const nextDueDay = Math.min(
      Math.max(Number(dueDay !== undefined ? dueDay : current.due_day) || 1, 1),
      28
    );

    const result = await pool.query(
      `UPDATE members
       SET name = $1, role = $2, phone = $3, salary = $4, monthly_dues = $5, due_day = $6
       WHERE id = $7
       RETURNING *`,
      [
        String(name ?? current.name).trim(),
        String(role ?? current.role).trim(),
        String(phone ?? current.phone).trim(),
        nextSalary,
        nextDues,
        nextDueDay,
        id
      ]
    );

    const updated = mapMember(result.rows[0]);
    await logAudit('UPDATE', 'member', updated.id, updated);
    res.json(updated);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/records/:id', async (req, res) => {
  const { id } = req.params;
  try {
    const payments = await pool.query('SELECT receipt_url FROM payments WHERE member_id = $1', [id]);
    for (const row of payments.rows) {
      if (row.receipt_url) {
        safeUnlink(path.join(__dirname, row.receipt_url.replace(/^\/+/, '')));
      }
    }

    const result = await pool.query('DELETE FROM members WHERE id = $1 RETURNING *', [id]);
    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Record not found.' });
    }

    await logAudit('DELETE', 'member', id, { name: result.rows[0].name });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// --- MONTHLY DUES & PAYMENTS ---
app.get('/api/dues', async (req, res) => {
  const { memberId, month } = req.query;
  if (!memberId || !month) {
    return res.status(400).json({ message: 'memberId and month are required.' });
  }

  try {
    const memberRes = await pool.query('SELECT * FROM members WHERE id = $1', [memberId]);
    if (memberRes.rows.length === 0) {
      return res.status(404).json({ message: 'Member not found.' });
    }

    const member = memberRes.rows[0];
    const amount = resolveMemberDues(member);

    const payRes = await pool.query(
      `SELECT * FROM payments
       WHERE member_id = $1 AND month = $2
       ORDER BY id DESC
       LIMIT 1`,
      [memberId, month]
    );
    const existing = payRes.rows[0];

    res.json({
      memberId: String(member.id),
      name: member.name,
      salary: Number(member.salary) || 0,
      month,
      amount,
      currency: 'ETB',
      message: buildDuesMessage(member.name, month, amount),
      status: existing ? existing.status : 'Unpaid',
      reference: existing ? existing.reference : null
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/payments/initiate', async (req, res) => {
  const { memberId, month, method } = req.body;
  if (!memberId || !month) {
    return res.status(400).json({ message: 'memberId and month are required.' });
  }

  try {
    const memberRes = await pool.query('SELECT * FROM members WHERE id = $1', [memberId]);
    if (memberRes.rows.length === 0) {
      return res.status(404).json({ message: 'Member not found.' });
    }

    const member = memberRes.rows[0];
    const amount = resolveMemberDues(member);
    const reference = `DUE-${member.id}-${month}-${Date.now()}`;
    const normalizedMethod = method === 'telebirr' ? 'telebirr' : 'bank';

    let checkoutUrl = null;
    let gatewayWarning = null;
    try {
      checkoutUrl = await createChapaCheckout({
        amount,
        currency: 'ETB',
        reference,
        member,
        month
      });
    } catch (err) {
      gatewayWarning = err.message;
    }

    const existingUnpaid = await pool.query(
      `SELECT id FROM payments
       WHERE member_id = $1 AND month = $2 AND status = 'Unpaid'
       ORDER BY id DESC
       LIMIT 1`,
      [member.id, month]
    );

    if (existingUnpaid.rows.length > 0) {
      await pool.query(
        `UPDATE payments
         SET amount = $1,
             method = $2,
             reference = $3,
             checkout_url = $4,
             status = 'Pending'
         WHERE id = $5`,
        [amount, normalizedMethod, reference, checkoutUrl, existingUnpaid.rows[0].id]
      );
    } else {
      await pool.query(
        `INSERT INTO payments (member_id, month, amount, currency, method, reference, checkout_url, status)
         VALUES ($1, $2, $3, 'ETB', $4, $5, $6, 'Pending')`,
        [member.id, month, amount, normalizedMethod, reference, checkoutUrl]
      );
    }

    await logAudit('INITIATE_PAYMENT', 'payment', reference, {
      memberId: String(member.id),
      month,
      amount,
      method: normalizedMethod
    });

    res.json({
      reference,
      amount,
      currency: 'ETB',
      message: buildDuesMessage(member.name, month, amount),
      checkoutUrl,
      gatewayWarning,
      account: PAYMENT_ACCOUNTS[normalizedMethod]
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/payments/receipt', (req, res) => {
  upload.single('receipt')(req, res, async (err) => {
    const uploadedPath = req.file ? req.file.path : null;

    if (err) {
      safeUnlink(uploadedPath);
      console.error('Receipt upload error:', err.message);
      const statusCode = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
      return res.status(statusCode).json({
        message: `Receipt upload failed: ${err.message}`
      });
    }

    const reference = String(req.body.reference || '').trim();
    const cleanTxId = String(req.body.providerTxId || '').trim();

    if (!reference) {
      safeUnlink(uploadedPath);
      return res.status(400).json({ message: 'Payment reference is required.' });
    }
    if (!cleanTxId) {
      safeUnlink(uploadedPath);
      return res.status(400).json({ message: 'Receipt Transaction ID / Ref is required.' });
    }

    try {
      await ensurePaymentReceiptColumns();

      const dupTx = await pool.query(
        `SELECT reference, member_id, month, status
         FROM payments
         WHERE provider_tx_id IS NOT NULL
           AND TRIM(provider_tx_id) <> ''
           AND LOWER(TRIM(provider_tx_id)) = LOWER($1)
           AND reference <> $2
         LIMIT 1`,
        [cleanTxId, reference]
      );
      if (dupTx.rows.length > 0) {
        safeUnlink(uploadedPath);
        return res.status(409).json({
          message: `Transaction ID "${cleanTxId}" duraan galmaa'eera (Ref: ${dupTx.rows[0].reference}). Duplicate hin fudhatamu.`
        });
      }

      let receiptSha256 = null;
      if (req.file && uploadedPath) {
        receiptSha256 = computeFileSha256(uploadedPath);
        const dupFile = await pool.query(
          `SELECT reference, provider_tx_id, month, status
           FROM payments
           WHERE receipt_sha256 = $1
             AND reference <> $2
           LIMIT 1`,
          [receiptSha256, reference]
        );
        if (dupFile.rows.length > 0) {
          safeUnlink(uploadedPath);
          return res.status(409).json({
            message: `Receipt image/file kun duraan itti fayyadameera (Ref: ${dupFile.rows[0].reference}). Duplicate receipt hin fudhatamu.`
          });
        }
      }

      const receiptUrl = req.file ? `/uploads/${req.file.filename}` : null;
      const receiptName = req.file ? req.file.originalname : null;

      const result = await pool.query(
        `UPDATE payments
         SET provider_tx_id = $1,
             receipt_url = COALESCE($2, receipt_url),
             receipt_name = COALESCE($3, receipt_name),
             receipt_sha256 = COALESCE($4, receipt_sha256),
             receipt_submitted_at = NOW(),
             status = 'Paid',
             paid_at = COALESCE(paid_at, NOW())
         WHERE reference = $5
         RETURNING *`,
        [cleanTxId, receiptUrl, receiptName, receiptSha256, reference]
      );

      if (result.rows.length === 0) {
        safeUnlink(uploadedPath);
        return res.status(404).json({ message: 'Payment reference not found.' });
      }

      const updatedPayment = result.rows[0];
      await syncReminderOnPaid(updatedPayment.member_id, updatedPayment.month);

      await logAudit('SUBMIT_RECEIPT_AUTO_PAID', 'payment', reference, {
        providerTxId: cleanTxId,
        receiptUrl,
        receiptSha256,
        status: 'Paid',
        confirmationMode: 'auto_on_receipt_post'
      });

      return res.json(mapPayment(updatedPayment));
    } catch (dbErr) {
      safeUnlink(uploadedPath);
      console.error('Receipt DB error:', dbErr);
      return res.status(500).json({ message: dbErr.message });
    }
  });
});

app.post('/api/payments/confirm', async (req, res) => {
  const { reference, providerTxId, status } = req.body;
  const nextStatus = status === 'Failed' ? 'Failed' : 'Paid';
  const cleanTxId = String(providerTxId || '').trim();

  try {
    const currentRes = await pool.query(
      'SELECT status FROM payments WHERE reference = $1 LIMIT 1',
      [reference]
    );
    if (currentRes.rows.length === 0) {
      return res.status(404).json({ message: 'Payment reference not found.' });
    }

    if (currentRes.rows[0].status === 'Paid' && nextStatus === 'Paid') {
      return res.status(409).json({
        message: 'Payment kun duraan receipt ergamuun Paid ta’eera.'
      });
    }

    if (cleanTxId) {
      const dupTx = await pool.query(
        `SELECT reference
         FROM payments
         WHERE provider_tx_id IS NOT NULL
           AND TRIM(provider_tx_id) <> ''
           AND LOWER(TRIM(provider_tx_id)) = LOWER($1::text)
           AND reference <> $2::text
         LIMIT 1`,
        [cleanTxId, reference]
      );
      if (dupTx.rows.length > 0) {
        return res.status(409).json({
          message: `Transaction ID "${cleanTxId}" duraan galmaa'eera (Ref: ${dupTx.rows[0].reference}).`
        });
      }
    }

    const result = await pool.query(
      `UPDATE payments
       SET status = $1::text,
           provider_tx_id = COALESCE(NULLIF(TRIM($2::text), ''), provider_tx_id),
           paid_at = CASE WHEN $1::text = 'Paid' THEN COALESCE(paid_at, NOW()) ELSE paid_at END
       WHERE reference = $3::text
       RETURNING *`,
      [nextStatus, cleanTxId, reference]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Payment reference not found.' });
    }

    const updatedPayment = result.rows[0];
    if (nextStatus === 'Paid') {
      await syncReminderOnPaid(updatedPayment.member_id, updatedPayment.month);
    }

    await logAudit('CONFIRM_PAYMENT', 'payment', reference, { status: nextStatus });
    res.json(mapPayment(updatedPayment));
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/payments/webhook/chapa', async (req, res) => {
  try {
    const txRef = req.body?.tx_ref || req.body?.data?.tx_ref;
    if (!txRef) {
      return res.status(400).json({ message: 'Missing tx_ref' });
    }

    if (CHAPA_SECRET_KEY) {
      const verifyRes = await fetch(
        `https://api.chapa.co/v1/transaction/verify/${encodeURIComponent(txRef)}`,
        { headers: { Authorization: `Bearer ${CHAPA_SECRET_KEY}` } }
      );
      const verified = await verifyRes.json();
      if (!verifyRes.ok || verified.data?.status !== 'success') {
        return res.status(400).json({ message: 'Payment not verified' });
      }
    }

    const providerRef = req.body?.data?.reference || txRef;
    const upd = await pool.query(
      `UPDATE payments
       SET status = 'Paid',
           provider_tx_id = COALESCE(NULLIF($1::text, ''), provider_tx_id),
           paid_at = COALESCE(paid_at, NOW())
       WHERE reference = $2::text
       RETURNING member_id, month`,
      [providerRef, txRef]
    );

    if (upd.rows.length > 0) {
      await syncReminderOnPaid(upd.rows[0].member_id, upd.rows[0].month);
    }

    await logAudit('CHAPA_WEBHOOK', 'payment', txRef, { status: 'Paid', providerRef });
    return res.json({ received: true });
  } catch (err) {
    return res.status(500).json({ message: err.message || 'Webhook processing failed' });
  }
});

app.get('/api/payments', async (req, res) => {
  const { month } = req.query;
  try {
    let result;
    if (month) {
      result = await pool.query(
        `SELECT p.*, m.name AS member_name
         FROM payments p
         LEFT JOIN members m ON m.id = p.member_id
         WHERE p.month = $1
         ORDER BY p.id DESC`,
        [month]
      );
    } else {
      result = await pool.query(
        `SELECT p.*, m.name AS member_name
         FROM payments p
         LEFT JOIN members m ON m.id = p.member_id
         ORDER BY p.id DESC`
      );
    }

    res.json(result.rows.map(mapPayment));
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/payments/:reference', async (req, res) => {
  const reference = decodeURIComponent(req.params.reference);
  try {
    const result = await pool.query(
      `DELETE FROM payments
       WHERE reference = $1 OR id::text = $1
       RETURNING *`,
      [reference]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({ message: 'Payment record not found.' });
    }

    const target = result.rows[0];
    if (target.receipt_url) {
      safeUnlink(path.join(__dirname, target.receipt_url.replace(/^\/+/, '')));
    }

    await logAudit('DELETE_PAYMENT', 'payment', target.reference, {
      memberId: String(target.member_id),
      month: target.month
    });

    return res.json({ success: true, deleted: target.reference || target.id });
  } catch (err) {
    return res.status(500).json({ message: err.message });
  }
});

app.get('/api/dues-summary', async (req, res) => {
  const month = req.query.month;
  if (!month) {
    return res.status(400).json({ message: 'month query parameter is required.' });
  }

  try {
    const [membersRes, paymentsRes] = await Promise.all([
      pool.query('SELECT * FROM members ORDER BY id ASC'),
      pool.query('SELECT * FROM payments WHERE month = $1', [month])
    ]);

    const members = membersRes.rows;
    const payments = paymentsRes.rows;

    const summary = members.map((member) => {
      const memberPayments = payments.filter((p) => String(p.member_id) === String(member.id));
      const paidPayment = memberPayments.find((p) => p.status === 'Paid');
      const pendingPayment = memberPayments.find((p) => p.status === 'Pending');
      const amount = resolveMemberDues(member);

      let status = 'Unpaid';
      let activeRef = null;
      let receiptUrl = null;
      let providerTxId = '';

      if (paidPayment) {
        status = 'Paid';
        activeRef = paidPayment.reference;
        receiptUrl = paidPayment.receipt_url || null;
        providerTxId = paidPayment.provider_tx_id || '';
      } else if (pendingPayment) {
        status = 'Pending';
        activeRef = pendingPayment.reference;
        receiptUrl = pendingPayment.receipt_url || null;
        providerTxId = pendingPayment.provider_tx_id || '';
      }

      return {
        memberId: String(member.id),
        name: member.name,
        phone: member.phone,
        salary: Number(member.salary || 0),
        amount,
        month,
        status,
        reference: activeRef,
        providerTxId,
        receiptUrl
      };
    });

    const counts = {
      total: summary.length,
      paid: summary.filter((s) => s.status === 'Paid').length,
      pending: summary.filter((s) => s.status === 'Pending').length,
      unpaid: summary.filter((s) => s.status === 'Unpaid').length
    };

    res.json({ month, counts, members: summary });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/dues-summary/:memberId', async (req, res) => {
  const { memberId } = req.params;
  const month = String(req.query.month || '').trim();
  if (!month) {
    return res.status(400).json({ message: 'month query parameter is required.' });
  }

  try {
    const existing = await pool.query(
      'SELECT * FROM payments WHERE member_id = $1 AND month = $2',
      [memberId, month]
    );
    for (const row of existing.rows) {
      if (row.receipt_url) {
        safeUnlink(path.join(__dirname, row.receipt_url.replace(/^\/+/, '')));
      }
    }

    await pool.query('DELETE FROM payments WHERE member_id = $1 AND month = $2', [memberId, month]);
    await pool.query('DELETE FROM reminders WHERE member_id = $1 AND month = $2', [memberId, month]);

    await logAudit('RESET_DUES_ENTRY', 'payment', `${memberId}:${month}`, {
      memberId,
      month,
      deletedCount: existing.rows.length
    });

    res.json({ success: true, deletedCount: existing.rows.length });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/dues-summary/bulk-delete', async (req, res) => {
  const { month, memberIds = [], mode = 'reset' } = req.body || {};
  const ids = Array.isArray(memberIds)
    ? memberIds.map((x) => String(x).trim()).filter(Boolean)
    : [];

  if (!ids.length) {
    return res.status(400).json({ message: 'memberIds array is required.' });
  }

  try {
    if (mode === 'delete_members') {
      const pays = await pool.query(
        'SELECT receipt_url FROM payments WHERE member_id::text = ANY($1::text[])',
        [ids]
      );
      for (const row of pays.rows) {
        if (row.receipt_url) {
          safeUnlink(path.join(__dirname, row.receipt_url.replace(/^\/+/, '')));
        }
      }
      await pool.query('DELETE FROM members WHERE id::text = ANY($1::text[])', [ids]);
      await logAudit('BULK_DELETE_MEMBERS', 'member', ids.join(','), { count: ids.length });
      return res.json({ success: true, mode, count: ids.length });
    }

    if (!month) {
      return res.status(400).json({ message: 'month is required for reset mode.' });
    }

    const pays = await pool.query(
      'SELECT receipt_url FROM payments WHERE member_id::text = ANY($1::text[]) AND month = $2',
      [ids, month]
    );
    for (const row of pays.rows) {
      if (row.receipt_url) {
        safeUnlink(path.join(__dirname, row.receipt_url.replace(/^\/+/, '')));
      }
    }

    await pool.query(
      'DELETE FROM payments WHERE member_id::text = ANY($1::text[]) AND month = $2',
      [ids, month]
    );
    await pool.query(
      'DELETE FROM reminders WHERE member_id::text = ANY($1::text[]) AND month = $2',
      [ids, month]
    );

    await logAudit('BULK_RESET_DUES', 'payment', `${month}:${ids.length}`, { month, ids });
    return res.json({ success: true, mode: 'reset', month, count: ids.length });
  } catch (err) {
    return res.status(500).json({ message: err.message });
  }
});

// --- REMINDERS QUEUE (SMS / WhatsApp Group Link / Telegram) ---
app.get('/api/reminders', async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 50, 200);
  const statusFilter = String(req.query.status || 'ALL').toUpperCase();
  const month = String(req.query.month || '').trim();

  try {
    await ensureReminderColumns();
    const params = [];
    const where = [];

    if (month) {
      params.push(month);
      where.push(`r.month = $${params.length}`);
    }

    if (statusFilter === 'PAID') {
      where.push(`COALESCE(p.status, 'Unpaid') = 'Paid'`);
    } else if (statusFilter === 'UNPAID') {
      where.push(`COALESCE(p.status, 'Unpaid') <> 'Paid'`);
    }

    params.push(limit);
    const sql = `
      SELECT
        r.*,
        m.name AS member_name,
        m.phone,
        COALESCE(p.status, 'Unpaid') AS payment_status
      FROM reminders r
      LEFT JOIN members m ON m.id = r.member_id
      LEFT JOIN LATERAL (
        SELECT status
        FROM payments
        WHERE member_id = r.member_id AND month = r.month
        ORDER BY id DESC
        LIMIT 1
      ) p ON true
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
      ORDER BY r.id DESC
      LIMIT $${params.length}
    `;

    const result = await pool.query(sql, params);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
  app.post('/api/reminders/whatsapp-group-link', async (req, res) => {
  const { month, onlyUnpaid = false, count = 0, message, whatsappShareUrl } = req.body || {};
  if (!month) {
    return res.status(400).json({ message: 'month is required.' });
  }

  const finalMessage =
    String(message || '').trim() ||
    `Dear members of our party, since your monthly dues (${month}) have not been settled yet, we kindly request you to complete your payment on time.`;

  const shareUrl =
    String(whatsappShareUrl || '').trim() ||
    `https://wa.me/?text=${encodeURIComponent(finalMessage)}`;

  await logAudit('REMINDER_WHATSAPP_GROUP_LINK', 'reminder', month, {
    count: Number(count) || 0,
    onlyUnpaid: Boolean(onlyUnpaid),
    language: 'en',
    message: finalMessage,
    whatsappShareUrl: shareUrl
  });

  res.json({ success: true, message: finalMessage, whatsappShareUrl: shareUrl });
});
});

async function ensureRemindersForMonth(month) {
  if (!/^\d{4}-\d{2}$/.test(String(month || '').trim())) return;
  const membersRes = await pool.query('SELECT * FROM members ORDER BY id ASC');
  for (const m of membersRes.rows) {
    const exists = await pool.query(
      'SELECT id FROM reminders WHERE member_id = $1 AND month = $2 LIMIT 1',
      [m.id, month]
    );
    if (exists.rows.length === 0) {
      const dueDay = Math.min(Math.max(Number(m.due_day) || 1, 1), 28);
      const dueDateStr = `${month}-${String(dueDay).padStart(2, '0')}`;
      const amount = resolveMemberDues(m);
      const message = buildDuesMessage(m.name, month, amount);
      await pool.query(
        `INSERT INTO reminders (member_id, month, due_date, amount, channel, message, status)
         VALUES ($1, $2, $3, $4, 'sms', $5, 'queued')`,
        [m.id, month, dueDateStr, amount, message]
      );
    }
  }
}

async function dispatchReminders({ month, onlyUnpaid, includeAllUnpaid, channel }) {
  await ensureReminderColumns();
  const normalizedChannel = String(channel || 'sms').toLowerCase();

  if (month) {
    await ensureRemindersForMonth(month);
  }

  const params = [];
  let where = '';
  if (month) {
    params.push(month);
    where = `WHERE r.month = $1`;
  }

  const rowsRes = await pool.query(
    `SELECT
       r.*,
       m.name AS member_name,
       m.phone,
       COALESCE(p.status, 'Unpaid') AS payment_status
     FROM reminders r
     LEFT JOIN members m ON m.id = r.member_id
     LEFT JOIN LATERAL (
       SELECT status
       FROM payments
       WHERE member_id = r.member_id AND month = r.month
       ORDER BY id DESC
       LIMIT 1
     ) p ON true
     ${where}
     ORDER BY r.id ASC`,
    params
  );

  let sentCount = 0;
  let failedCount = 0;

  for (const rem of rowsRes.rows) {
    const isPaid = rem.payment_status === 'Paid';
    if ((onlyUnpaid || includeAllUnpaid) && isPaid) continue;

    const msg = rem.message || buildDuesMessage(rem.member_name || 'Member', rem.month, rem.amount);

    try {
      if (normalizedChannel === 'telegram') {
        const tgResp = await sendTelegramMessage(rem.telegram_chat_id, msg);
        await pool.query(
          `UPDATE reminders
           SET channel = 'telegram', status = 'sent', sent_at = NOW(), error_message = NULL
           WHERE id = $1`,
          [rem.id]
        );
        sentCount++;
        await logAudit('REMINDER_TELEGRAM_SENT', 'reminder', rem.id, {
          messageId: tgResp.result?.message_id || null
        });
      } else {
        const smsResp = await sendAfroMessageSms(rem.phone, msg);
        await pool.query(
          `UPDATE reminders
           SET channel = 'sms', status = 'sent', sent_at = NOW(), error_message = NULL
           WHERE id = $1`,
          [rem.id]
        );
        sentCount++;
        await logAudit('REMINDER_SMS_SENT', 'reminder', rem.id, {
          to: normalizePhoneEt(rem.phone),
          response: smsResp
        });
      }
    } catch (err) {
      failedCount++;
      const errText = String(err.message || err).slice(0, 500);
      await pool.query(
        `UPDATE reminders
         SET channel = $1, status = 'failed', error_message = $2
         WHERE id = $3`,
        [normalizedChannel, errText, rem.id]
      );
      await logAudit('REMINDER_SEND_FAILED', 'reminder', rem.id, {
        channel: normalizedChannel,
        error: errText
      });
    }
  }

  return { sentCount, failedCount, channel: normalizedChannel };
}

async function handleWhatsAppGroupDispatch(req, res, { onlyUnpaid }) {
  await ensureReminderColumns();
  const { month } = req.body || {};

  if (month) {
    await ensureRemindersForMonth(month);
  }

  const rowsRes = await pool.query(
    `SELECT
       r.*,
       m.name AS member_name,
       m.phone,
       COALESCE(p.status, 'Unpaid') AS payment_status
     FROM reminders r
     LEFT JOIN members m ON m.id = r.member_id
     LEFT JOIN LATERAL (
       SELECT status
       FROM payments
       WHERE member_id = r.member_id AND month = r.month
       ORDER BY id DESC
       LIMIT 1
     ) p ON true
     ${month ? 'WHERE r.month = $1' : ''}
     ORDER BY r.id ASC`,
    month ? [month] : []
  );

  const filtered = rowsRes.rows.filter((r) => !(onlyUnpaid && r.payment_status === 'Paid'));
  const digestText = buildGroupDigestMessage(filtered, month || 'all', Boolean(onlyUnpaid));
  const whatsappShareUrl = WHATSAPP_GROUP_URL
    ? WHATSAPP_GROUP_URL
    : `https://wa.me/?text=${encodeURIComponent(digestText)}`;

  for (const rem of filtered) {
    await pool.query(
      `UPDATE reminders
       SET channel = 'whatsapp', status = 'queued', error_message = NULL
       WHERE id = $1`,
      [rem.id]
    );
  }

  await logAudit('REMINDER_WHATSAPP_GROUP_LINK', 'reminder', month || 'all', {
    count: filtered.length,
    onlyUnpaid: Boolean(onlyUnpaid),
    whatsappShareUrl
  });

  return res.json({
    sentCount: filtered.length,
    failedCount: 0,
    channel: 'whatsapp',
    digestText,
    whatsappShareUrl
  });
}

app.post('/api/reminders/send-all-sms', async (req, res) => {
  try {
    const { month, onlyUnpaid = true, channel = 'sms' } = req.body || {};
    if (String(channel || '').toLowerCase() === 'whatsapp') {
      return await handleWhatsAppGroupDispatch(req, res, { onlyUnpaid: Boolean(onlyUnpaid) });
    }
    const out = await dispatchReminders({ month, onlyUnpaid, channel });
    await logAudit('SEND_BULK_REMINDERS', 'reminder', month || 'all', out);
    res.json(out);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post('/api/reminders/send-due-soon', async (req, res) => {
  try {
    const { month, includeAllUnpaid = false, channel = 'sms' } = req.body || {};
    if (String(channel || '').toLowerCase() === 'whatsapp') {
      return await handleWhatsAppGroupDispatch(req, res, { onlyUnpaid: true });
    }
    const out = await dispatchReminders({ month, includeAllUnpaid, channel });
    await logAudit('SEND_DUE_REMINDERS', 'reminder', month || 'all', out);
    res.json(out);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/reminders/:id', async (req, res) => {
  try {
    const result = await pool.query('DELETE FROM reminders WHERE id = $1 RETURNING id', [req.params.id]);
    if (result.rows.length === 0) return res.status(404).json({ message: 'Reminder not found.' });
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.delete('/api/reminders', async (req, res) => {
  try {
    await pool.query('TRUNCATE TABLE reminders RESTART IDENTITY');
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

// --- START SERVER ---
(async function start() {
  try {
    await ensureDefaultAdmin();
    await ensurePaymentReceiptColumns();
    await ensureReminderColumns();
    const path = require('path');

app.get('/pay.html', (req, res) => {
  res.sendFile(path.join(__dirname, '../frontend/pay.html'));
});
    app.listen(PORT, () => {
      console.log(`Server running at ${APP_BASE_URL}`);
    });
  } catch (err) {
    console.error('Startup failed:', err.message);
    process.exit(1);
  }
})();