'use strict';

/**
 * Danphe PayGate Core — Shared Multi-Tenant Payment, Webhook & Receipt Engine
 * ═══════════════════════════════════════════════════════════════════════════
 * Single source of truth for:
 *   - Gateway catalog & HMAC-SHA256 webhook/checkout signature verification
 *   - Invoice fee checkout initiation with parent/student `:self` fence
 *   - Idempotent ACID settlement against MariaDB (`fee_invoices`, `payments`,
 *     `ledger_entries`, `audit_logs`, `notifications`)
 *   - Printable A4 & 80mm Thermal HTML receipt rendering
 */

const crypto = require('crypto');

const PROVIDER_CATALOG = Object.freeze({
  esewa: {
    key: 'esewa',
    label: 'eSewa ePay v2',
    envSecret: 'DANPHE_ESEWA_SECRET',
    defaultSecret: 'danphe-esewa-dev-secret',
    checkoutBase: 'https://rc-epay.esewa.com.np/api/epay/main/v2/form'
  },
  khalti: {
    key: 'khalti',
    label: 'Khalti ePayment v2',
    envSecret: 'DANPHE_KHALTI_SECRET',
    defaultSecret: 'danphe-khalti-dev-secret',
    checkoutBase: 'https://a.khalti.com/api/v2/epayment/initiate/'
  },
  connectips: {
    key: 'connectips',
    label: 'ConnectIPS NCHL',
    envSecret: 'DANPHE_CIPS_SECRET',
    defaultSecret: 'danphe-cips-dev-secret',
    checkoutBase: 'https://uat.connectips.com:7443/connectipswebgw/loginpage'
  },
  cash: {
    key: 'cash',
    label: 'Cash / Offline Replay',
    envSecret: 'DANPHE_CASH_SECRET',
    defaultSecret: 'danphe-cash-dev-secret',
    checkoutBase: 'local://cash-counter'
  }
});

const SUPPORTED_PROVIDERS = Object.freeze(Object.keys(PROVIDER_CATALOG));

function escHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function getGatewaySecret(provider) {
  const meta = PROVIDER_CATALOG[String(provider || '').toLowerCase()];
  if (!meta) return '';
  return process.env[meta.envSecret] || meta.defaultSecret;
}

function timingSafeHexEqual(expectedHex, providedHex) {
  const a = Buffer.from(String(expectedHex || '').trim().toLowerCase(), 'utf8');
  const b = Buffer.from(String(providedHex || '').trim().toLowerCase(), 'utf8');
  if (!a.length || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Computes HMAC-SHA256 webhook signature matching Danphe School webhook convention.
 * @param {string} provider
 * @param {Buffer|string} rawBodyBuf
 * @returns {string}
 */
function computeWebhookSignature(provider, rawBodyBuf) {
  const secret = getGatewaySecret(provider);
  const buf = Buffer.isBuffer(rawBodyBuf) ? rawBodyBuf : Buffer.from(String(rawBodyBuf || ''), 'utf8');
  return crypto.createHmac('sha256', secret).update(buf).digest('hex');
}

function verifyWebhookSignature(provider, rawBodyBuf, providedHex) {
  if (!PROVIDER_CATALOG[String(provider || '').toLowerCase()] || !providedHex) return false;
  return timingSafeHexEqual(computeWebhookSignature(provider, rawBodyBuf), providedHex);
}

function computeTxnSignature(schoolId, invoiceId, provider, amount, txnRef, authSecret) {
  const payload = `${Number(schoolId)}|${Number(invoiceId)}|${String(provider).toLowerCase()}|${Number(amount).toFixed(2)}|${String(txnRef)}`;
  const key = `${getGatewaySecret(provider)}:${String(authSecret || '')}`;
  return crypto.createHmac('sha256', key).update(payload).digest('hex');
}

function verifyTxnSignature(schoolId, invoiceId, provider, amount, txnRef, providedSig, authSecret) {
  if (!providedSig) return false;
  return timingSafeHexEqual(computeTxnSignature(schoolId, invoiceId, provider, amount, txnRef, authSecret), providedSig);
}

function currentBsStamp() {
  const d = new Date();
  return `${d.getUTCFullYear() + 57}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`;
}

function canAccessStudent(claims, student) {
  if (!claims || !claims.role) return true;
  if (claims.role === 'student') return Number(student.user_id) === Number(claims.uid);
  if (claims.role === 'parent') return Number(student.guardian_user_id) === Number(claims.uid);
  return true;
}

/**
 * Initiates a signed gateway checkout order after verifying invoice due & ownership.
 */
async function initiateCheckout(db, schoolId, claims, payload, authSecret = '') {
  const provider = String(payload?.provider || 'esewa').toLowerCase();
  const meta = PROVIDER_CATALOG[provider];
  if (!meta) return { ok: false, status: 400, error: `Unsupported provider '${provider}'` };

  const invoiceId = Number(payload?.invoiceId || 0);
  if (!invoiceId) return { ok: false, status: 400, error: 'Valid invoiceId is required' };

  const rows = await db.sql(
    `SELECT f.id, f.invoice_no, f.student_id, f.total_amount, f.paid_amount, f.status,
            s.full_name AS student_name, s.admission_no, s.user_id, s.guardian_user_id
       FROM fee_invoices f
       JOIN students s ON s.id = f.student_id AND s.school_id = f.school_id
      WHERE f.id = ? AND f.school_id = ? LIMIT 1`,
    [invoiceId, Number(schoolId)]
  );
  if (!rows.length) return { ok: false, status: 404, error: 'Invoice not found in tenant' };

  const inv = rows[0];
  if (!canAccessStudent(claims, inv)) {
    return { ok: false, status: 403, error: 'Forbidden: invoice belongs to another student' };
  }
  if (inv.status === 'void') return { ok: false, status: 409, error: 'Cannot pay a void invoice' };

  const due = Number((Number(inv.total_amount) - Number(inv.paid_amount)).toFixed(2));
  if (due <= 0.009) return { ok: false, status: 409, error: 'Invoice is already fully settled' };

  const reqAmt = payload?.amount !== undefined ? Number(payload.amount) : due;
  if (!Number.isFinite(reqAmt) || reqAmt <= 0) {
    return { ok: false, status: 400, error: 'Payment amount must be greater than zero' };
  }
  if (reqAmt > due + 0.01) {
    return { ok: false, status: 400, error: `Payment (${reqAmt}) exceeds remaining due (${due})` };
  }

  const txnRef = `PG-${schoolId}-${invoiceId}-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const signature = computeTxnSignature(schoolId, invoiceId, provider, reqAmt, txnRef, authSecret);

  return {
    ok: true,
    status: 200,
    provider,
    providerLabel: meta.label,
    schoolId: Number(schoolId),
    invoiceId,
    invoiceNo: inv.invoice_no,
    studentId: Number(inv.student_id),
    studentName: inv.student_name,
    admissionNo: inv.admission_no,
    amount: Number(reqAmt.toFixed(2)),
    dueRemaining: due,
    currency: 'NPR',
    txnRef,
    signature,
    checkoutUrl: `${meta.checkoutBase}?txn=${encodeURIComponent(txnRef)}&amt=${reqAmt.toFixed(2)}`,
    fields: {
      transaction_uuid: txnRef,
      total_amount: reqAmt.toFixed(2),
      product_code: `DANPHE-SCH-${schoolId}`,
      signature
    }
  };
}

/**
 * ACID settlement into MariaDB (`payments`, `fee_invoices`, `ledger_entries`, `audit_logs`, `notifications`).
 */
async function settleInvoicePayment(db, schoolId, userId, payload) {
  const invoiceId = Number(payload?.invoiceId || 0);
  const amount = Number(payload?.amount || 0);
  const rawMethod = String(payload?.method || 'cash').toLowerCase();
  const method = ['cash', 'esewa', 'khalti', 'connectips', 'bank'].includes(rawMethod) ? rawMethod : 'cash';
  const gatewayRef = String(payload?.gatewayRef || payload?.txnRef || '').slice(0, 120);
  const idemKey = String(payload?.idempotencyKey || `${method}-${invoiceId}-${gatewayRef || Date.now()}`).slice(0, 96);
  const paidBs = String(payload?.paidBs || currentBsStamp()).slice(0, 16);

  if (!invoiceId || !Number.isFinite(amount) || amount <= 0) {
    return { ok: false, status: 400, error: 'Valid invoiceId and positive amount are required' };
  }

  return db.transaction(async (tx) => {
    const existing = await tx.sql(
      `SELECT id, receipt_no, invoice_id, student_id, amount
         FROM payments WHERE school_id = ? AND idempotency_key = ? LIMIT 1`,
      [Number(schoolId), idemKey]
    );
    if (existing.length) {
      return {
        ok: true,
        status: 200,
        deduplicated: true,
        paymentId: Number(existing[0].id),
        receiptNo: existing[0].receipt_no,
        invoiceId: Number(existing[0].invoice_id),
        studentId: Number(existing[0].student_id),
        amount: Number(existing[0].amount)
      };
    }

    const invRows = await tx.sql(
      `SELECT id, invoice_no, student_id, total_amount, paid_amount, status
         FROM fee_invoices WHERE id = ? AND school_id = ? FOR UPDATE`,
      [invoiceId, Number(schoolId)]
    );
    if (!invRows.length) return { ok: false, status: 404, error: 'Invoice not found' };

    const inv = invRows[0];
    if (inv.status === 'void') return { ok: false, status: 409, error: 'Invoice is void' };

    const total = Number(inv.total_amount);
    const paid = Number(inv.paid_amount);
    const due = Number((total - paid).toFixed(2));
    if (amount > due + 0.01) {
      return { ok: false, status: 400, error: `Payment ${amount} exceeds invoice due ${due}` };
    }

    const newPaid = Number((paid + amount).toFixed(2));
    const newStatus = newPaid >= total - 0.005 ? 'paid' : 'partial';
    const receiptNo = `RCP-${schoolId}-${invoiceId}-${Date.now().toString().slice(-6)}-${crypto.randomBytes(2).toString('hex')}`;

    await tx.sql(
      'UPDATE fee_invoices SET paid_amount = ?, status = ? WHERE id = ? AND school_id = ?',
      [newPaid, newStatus, invoiceId, Number(schoolId)]
    );

    const payRes = await tx.sql(
      `INSERT INTO payments (school_id, receipt_no, invoice_id, student_id, amount, method, idempotency_key, gateway_ref, status, collected_by, paid_bs)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'verified', ?, ?)`,
      [Number(schoolId), receiptNo, invoiceId, Number(inv.student_id), amount, method, idemKey, gatewayRef, userId || null, paidBs]
    );
    const paymentId = Number(payRes.insertId || 0);

    await tx.sql(
      `INSERT INTO ledger_entries (school_id, entry_date_bs, account_type, category, ref_type, ref_id, debit, credit, note, created_by)
       VALUES (?, ?, 'income', 'student_fee', 'payment', ?, 0.00, ?, ?, ?)`,
      [Number(schoolId), paidBs, paymentId, amount, `${method.toUpperCase()} ${inv.invoice_no} (${receiptNo})`, userId || null]
    );

    await tx.sql(
      `INSERT INTO audit_logs (school_id, user_id, action, entity_type, entity_id, detail)
       VALUES (?, ?, 'payment_collect', 'fee_invoice', ?, ?)`,
      [Number(schoolId), userId || null, String(invoiceId), `${method}:${amount}:${receiptNo}`]
    );

    await tx.sql(
      `INSERT INTO notifications (school_id, recipient_user_id, recipient_role, actor_user_id, category, title, body, deep_route, deep_tab, entity_id)
       VALUES (?, NULL, 'admin', ?, 'fee', ?, ?, 'vault', 'fees', ?)`,
      [Number(schoolId), userId || null, `Payment Received (${method.toUpperCase()})`, `NPR ${amount.toFixed(2)} for ${inv.invoice_no} (${receiptNo})`, invoiceId]
    );

    return {
      ok: true,
      status: 200,
      deduplicated: false,
      paymentId,
      receiptNo,
      invoiceId,
      studentId: Number(inv.student_id),
      amount,
      method,
      invoiceStatus: newStatus,
      dueRemaining: Number((total - newPaid).toFixed(2))
    };
  });
}

async function verifyAndSettle(db, ctx, schoolId, actorUserId, payload, authSecret = '', opts = {}) {
  const provider = String(payload?.provider || '').toLowerCase();
  const invoiceId = Number(payload?.invoiceId || 0);
  const amount = Number(payload?.amount || 0);
  const txnRef = String(payload?.txnRef || payload?.gatewayRef || '').trim();
  const signature = String(payload?.signature || '').trim();

  if (!PROVIDER_CATALOG[provider] || !invoiceId || !amount || !txnRef) {
    return { ok: false, status: 400, error: 'provider, invoiceId, amount and txnRef are required' };
  }
  if (!verifyTxnSignature(schoolId, invoiceId, provider, amount, txnRef, signature, authSecret)) {
    return { ok: false, status: 401, error: 'Invalid transaction verification signature' };
  }

  const settler = opts.collectPayment || settleInvoicePayment;
  const result = await settler(db, schoolId, actorUserId || null, {
    invoiceId,
    amount,
    method: provider,
    gatewayRef: txnRef,
    idempotencyKey: payload?.idempotencyKey || `${provider}-verify-${txnRef}`
  });

  if (result && result.ok === false) return result;
  if (typeof opts.onSettled === 'function') {
    await opts.onSettled(result);
  } else if (ctx && typeof ctx.syncLiveKpis === 'function') {
    await ctx.syncLiveKpis(schoolId);
  }
  return result;
}

async function handleSignedWebhook(db, ctx, schoolId, providerRaw, rawBodyBuf, signatureHeader, payload, opts = {}) {
  const provider = String(providerRaw || '').toLowerCase();
  if (!PROVIDER_CATALOG[provider]) {
    return { ok: false, status: 400, error: `Unsupported payment provider '${provider}'` };
  }
  if (!verifyWebhookSignature(provider, rawBodyBuf, signatureHeader)) {
    return { ok: false, status: 401, error: 'Invalid gateway webhook signature' };
  }

  const invoiceId = Number(payload?.invoiceId || payload?.refId || 0);
  const amount = Number(payload?.amount || payload?.total_amount || 0);
  const gatewayRef = String(payload?.gatewayRef || payload?.transaction_uuid || payload?.pidx || '').trim();
  if (!invoiceId || !Number.isFinite(amount) || amount <= 0 || !gatewayRef) {
    return { ok: false, status: 400, error: 'Webhook requires invoiceId, positive amount, and gatewayRef' };
  }

  const settler = opts.collectPayment || settleInvoicePayment;
  const result = await settler(db, schoolId, null, {
    invoiceId,
    amount,
    method: provider,
    gatewayRef,
    idempotencyKey: `${provider}-wh-${gatewayRef}`
  });

  if (result && result.ok === false) return result;
  if (typeof opts.onSettled === 'function') {
    await opts.onSettled(result);
  } else if (ctx && typeof ctx.syncLiveKpis === 'function') {
    await ctx.syncLiveKpis(schoolId);
  }
  return { ...result, provider, verifiedSignature: true };
}

async function buildReceiptHtml(db, schoolId, invoiceId, format = 'a4', claims = null) {
  const rows = await db.sql(
    `SELECT f.*, s.full_name AS student_name, s.admission_no, s.user_id, s.guardian_user_id,
            sc.name AS school_name, sc.address AS school_address, sc.phone AS school_phone
       FROM fee_invoices f
       JOIN students s ON s.id = f.student_id AND s.school_id = f.school_id
       JOIN schools sc ON sc.id = f.school_id
      WHERE f.id = ? AND f.school_id = ? LIMIT 1`,
    [Number(invoiceId), Number(schoolId)]
  );
  if (!rows.length) return { ok: false, status: 404, error: 'Invoice not found' };

  const inv = rows[0];
  if (!canAccessStudent(claims, inv)) {
    return { ok: false, status: 403, error: 'Forbidden: receipt belongs to another student' };
  }

  const items = await db.sql(
    'SELECT description, amount FROM fee_invoice_items WHERE invoice_id = ? AND school_id = ? ORDER BY id',
    [Number(invoiceId), Number(schoolId)]
  );
  const pays = await db.sql(
    'SELECT receipt_no, amount, method, paid_bs FROM payments WHERE invoice_id = ? AND school_id = ? ORDER BY id',
    [Number(invoiceId), Number(schoolId)]
  );

  const isThermal = String(format).toLowerCase() === 'thermal';
  const maxW = isThermal ? '80mm' : '210mm';
  const itemRows = items.map((i) => `<tr><td>${escHtml(i.description)}</td><td style="text-align:right">NPR ${Number(i.amount).toFixed(2)}</td></tr>`).join('');
  const payRows = pays.map((p) => `<tr><td>${escHtml(p.receipt_no)} (${escHtml(p.method)})</td><td style="text-align:right">NPR ${Number(p.amount).toFixed(2)}</td></tr>`).join('');
  const due = Math.max(0, Number(inv.total_amount) - Number(inv.paid_amount));

  const html = `<!doctype html><html><head><meta charset="utf-8"><title>Receipt ${escHtml(inv.invoice_no)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:${maxW};margin:12px auto;padding:12px;color:#0f172a;font-size:${isThermal ? '11px' : '13px'}}table{width:100%;border-collapse:collapse;margin:8px 0}th,td{border-bottom:1px solid #cbd5e1;padding:4px 2px;text-align:left}h2{margin:0 0 4px}.meta{color:#475569;font-size:.9em}@media print{button{display:none}}</style></head>
<body><h2>${escHtml(inv.school_name)}</h2><div class="meta">${escHtml(inv.school_address)} | ${escHtml(inv.school_phone)}</div><hr>
<div><strong>Invoice:</strong> ${escHtml(inv.invoice_no)} | <strong>Month:</strong> ${escHtml(inv.bs_month)}</div>
<div><strong>Student:</strong> ${escHtml(inv.student_name)} (${escHtml(inv.admission_no)})</div>
<table><thead><tr><th>Fee Item</th><th style="text-align:right">Amount</th></tr></thead><tbody>${itemRows || '<tr><td>Tuition/Fee</td><td style="text-align:right">NPR ' + Number(inv.total_amount).toFixed(2) + '</td></tr>'}</tbody></table>
<div>Discount: NPR ${Number(inv.discount).toFixed(2)} | Fine: NPR ${Number(inv.fine).toFixed(2)} | <strong>Total: NPR ${Number(inv.total_amount).toFixed(2)}</strong></div>
<div><strong>Paid:</strong> NPR ${Number(inv.paid_amount).toFixed(2)} | <strong>Due:</strong> NPR ${due.toFixed(2)} (${escHtml(inv.status)})</div>
${pays.length ? `<table><thead><tr><th>Payment</th><th style="text-align:right">Amount</th></tr></thead><tbody>${payRows}</tbody></table>` : ''}
<p class="meta">Format: ${isThermal ? '80mm Thermal' : 'A4 Official'} — Danphe PayGate</p>
<button onclick="window.print()">Print Receipt</button></body></html>`;

  return { ok: true, status: 200, html, invoiceNo: inv.invoice_no };
}

module.exports = {
  PROVIDER_CATALOG,
  SUPPORTED_PROVIDERS,
  getGatewaySecret,
  computeWebhookSignature,
  verifyWebhookSignature,
  computeTxnSignature,
  verifyTxnSignature,
  initiateCheckout,
  settleInvoicePayment,
  verifyAndSettle,
  handleSignedWebhook,
  buildReceiptHtml
};
