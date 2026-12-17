'use strict';

/**
 * D:\danphe-paygate\test\test_paygate_e2e.js
 * Standalone PayGate E2E verification + Live Integration with C++ `.dolp` Driver & MariaDB.
 */

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const { startPayGateHost } = require('../paygate_server');
const { computeWebhookSignature } = require('../paygate_core');
const { createCppSchoolScaleEngine } = require('D:/danphe-school/host/services/cpp_escalation_bridge');

function reqHttp(port, method, reqPath, bodyObj = null, headers = {}) {
  return new Promise((resolve, reject) => {
    const rawBody = bodyObj === null || bodyObj === undefined
      ? null
      : (typeof bodyObj === 'string' ? bodyObj : JSON.stringify(bodyObj));
    const hdrs = { ...headers };
    if (rawBody !== null && !hdrs['Content-Type']) hdrs['Content-Type'] = 'application/json';
    if (rawBody !== null) hdrs['Content-Length'] = Buffer.byteLength(rawBody);

    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers: hdrs }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch (_) {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (rawBody !== null) req.write(rawBody);
    req.end();
  });
}

async function run() {
  console.log('================================================================');
  console.log('   DANPHE PAYGATE — STANDALONE + C++ .DOLP INTEGRATION E2E      ');
  console.log('================================================================');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'danphe-paygate-'));
  const cppPort = 19580 + Math.floor(Math.random() * 400);
  const tcpPort = cppPort + 1000;
  const authSecret = 'paygate-cpp-shared-secret-2083-test';
  const pass = process.env.DANPHE_INIT_PASSWORD || 'Danphe@2083!';

  const cpp = createCppSchoolScaleEngine({
    httpPort: cppPort,
    tcpPort,
    workers: 2,
    walPath: path.join(tmpDir, 'paygate_cpp.wal'),
    mysqlUri: '127.0.0.1:3306/danphe_school',
    mysqlUser: 'root',
    authSecret,
    bootstrapSql: false
  });

  const paygate = await startPayGateHost({ port: 0, authSecret });
  const db = paygate.db;
  let invOwnId = 0;
  let invOtherId = 0;

  try {
    const cppHealth = await cpp.start();
    assert(cppHealth.ok && cppHealth.dls1_mounted && cppHealth.mysql_connected, 'C++ .dolp engine must boot cleanly');

    // 1. PayGate /health
    const h = await reqHttp(paygate.port, 'GET', '/health');
    assert.strictEqual(h.status, 200);
    assert.strictEqual(h.json.service, 'danphe-paygate');
    assert(h.json.providers.includes('esewa') && h.json.providers.includes('khalti'));
    console.log(`[OK] 1. PayGate health verified (port=${paygate.port}, providers=${h.json.providers.join(',')})`);

    // 2. Login admin + parent1 natively via C++ `.dolp` driver (shared token secret!)
    const adminLogin = await reqHttp(cppPort, 'POST', '/t/sch001/api/login', { username: 'admin', password: pass });
    assert.strictEqual(adminLogin.status, 200);
    const parentLogin = await reqHttp(cppPort, 'POST', '/t/sch001/api/login', { username: 'parent1', password: pass });
    assert.strictEqual(parentLogin.status, 200);
    const adminH = { Authorization: `Bearer ${adminLogin.json.token}` };
    const parentH = { Authorization: `Bearer ${parentLogin.json.token}` };

    // Locate parent1's own student & another student in sch001
    const pUid = Number(parentLogin.json.user.id);
    const ownStus = await db.sql('SELECT id FROM students WHERE school_id = 1 AND guardian_user_id = ? LIMIT 1', [pUid]);
    const othStus = await db.sql('SELECT id FROM students WHERE school_id = 1 AND (guardian_user_id IS NULL OR guardian_user_id <> ?) LIMIT 1', [pUid]);
    const sess = await db.sql('SELECT id FROM academic_sessions WHERE school_id = 1 LIMIT 1');
    assert(ownStus.length && othStus.length && sess.length, 'Seed students and session must exist');

    const ownStuId = Number(ownStus[0].id);
    const othStuId = Number(othStus[0].id);
    const sessId = Number(sess[0].id);
    const stamp = Date.now().toString().slice(-6);

    const r1 = await db.sql(
      `INSERT INTO fee_invoices (school_id, invoice_no, student_id, session_id, bs_month, subtotal, discount, fine, total_amount, paid_amount, status)
       VALUES (1, ?, ?, ?, '2083-PG', 1000.00, 0.00, 0.00, 1000.00, 0.00, 'unpaid')`,
      [`INV-PG-OWN-${stamp}`, ownStuId, sessId]
    );
    invOwnId = Number(r1.insertId);
    const r2 = await db.sql(
      `INSERT INTO fee_invoices (school_id, invoice_no, student_id, session_id, bs_month, subtotal, discount, fine, total_amount, paid_amount, status)
       VALUES (1, ?, ?, ?, '2083-PG', 1000.00, 0.00, 0.00, 1000.00, 0.00, 'unpaid')`,
      [`INV-PG-OTH-${stamp}`, othStuId, sessId]
    );
    invOtherId = Number(r2.insertId);

    // 3. /pay/initiate validations + `:self` fence
    const overPay = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/initiate', { invoiceId: invOwnId, provider: 'esewa', amount: 1500 }, parentH);
    assert.strictEqual(overPay.status, 400);

    const crossStu = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/initiate', { invoiceId: invOtherId, provider: 'esewa', amount: 500 }, parentH);
    assert.strictEqual(crossStu.status, 403);

    const initOk = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/initiate', { invoiceId: invOwnId, provider: 'esewa', amount: 500 }, parentH);
    assert.strictEqual(initOk.status, 200);
    assert(initOk.json.txnRef && initOk.json.signature && initOk.json.checkoutUrl.includes('esewa'));
    console.log(`[OK] 2. Signed /pay/initiate verified (overpay=400, cross-student=403, ok=200 txn=${initOk.json.txnRef})`);

    // 4. /pay/verify bad signature -> 401, valid -> 200, replay -> deduplicated
    const badVerify = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/verify', {
      provider: 'esewa', invoiceId: invOwnId, amount: 500, txnRef: initOk.json.txnRef, signature: 'bad_sig'
    }, parentH);
    assert.strictEqual(badVerify.status, 401);

    const okVerify = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/verify', {
      provider: 'esewa', invoiceId: invOwnId, amount: 500, txnRef: initOk.json.txnRef, signature: initOk.json.signature
    }, parentH);
    assert.strictEqual(okVerify.status, 200);
    assert.strictEqual(okVerify.json.deduplicated, false);
    assert.strictEqual(okVerify.json.invoiceStatus, 'partial');

    const replayVerify = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/verify', {
      provider: 'esewa', invoiceId: invOwnId, amount: 500, txnRef: initOk.json.txnRef, signature: initOk.json.signature
    }, parentH);
    assert.strictEqual(replayVerify.status, 200);
    assert.strictEqual(replayVerify.json.deduplicated, true);
    console.log('[OK] 3. Signed /pay/verify + ACID partial settlement + idempotent replay verified');

    // 5. /pay/webhook/khalti invalid -> 401, valid -> 200, replay -> deduplicated
    const whRaw = JSON.stringify({ invoiceId: invOwnId, amount: 300, gatewayRef: `KHL-${stamp}` });
    const badWh = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/webhook/khalti', whRaw, { 'x-danphe-signature': 'deadbeef' });
    assert.strictEqual(badWh.status, 401);

    const whSig = computeWebhookSignature('khalti', Buffer.from(whRaw, 'utf8'));
    const okWh = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/webhook/khalti', whRaw, { 'x-danphe-signature': whSig });
    assert.strictEqual(okWh.status, 200);
    assert.strictEqual(okWh.json.verifiedSignature, true);
    assert.strictEqual(okWh.json.deduplicated, false);

    const replayWh = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/webhook/khalti', whRaw, { 'x-danphe-signature': whSig });
    assert.strictEqual(replayWh.status, 200);
    assert.strictEqual(replayWh.json.deduplicated, true);
    console.log('[OK] 4. Signed Khalti /pay/webhook (401 invalid, 200 valid, idempotent replay) verified');

    // 6. /pay/cash RBAC check + remaining 200 NPR -> invoice fully paid
    const parentCash = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/cash', { invoiceId: invOwnId, amount: 200 }, parentH);
    assert.strictEqual(parentCash.status, 403);

    const adminCash = await reqHttp(paygate.port, 'POST', '/t/sch001/pay/cash', {
      invoiceId: invOwnId, amount: 200, idempotencyKey: `CASH-${stamp}`
    }, adminH);
    assert.strictEqual(adminCash.status, 200);
    assert.strictEqual(adminCash.json.invoiceStatus, 'paid');
    assert.strictEqual(adminCash.json.dueRemaining, 0);
    console.log('[OK] 5. Cashier /pay/cash settled remaining NPR 200 (status=paid, due=0)');

    // 7. Thermal Receipt HTML + `:self` ownership check
    const crossRcpt = await reqHttp(paygate.port, 'GET', `/t/sch001/pay/receipt/${invOtherId}?format=thermal`, null, parentH);
    assert.strictEqual(crossRcpt.status, 403);

    const ownRcpt = await reqHttp(paygate.port, 'GET', `/t/sch001/pay/receipt/${invOwnId}?format=thermal`, null, parentH);
    assert.strictEqual(ownRcpt.status, 200);
    assert(ownRcpt.text.includes('80mm Thermal') && ownRcpt.text.includes(`INV-PG-OWN-${stamp}`));
    console.log('[OK] 6. 80mm Thermal Receipt HTML & cross-student 403 isolation verified');

    // 8. Cross-check directly from C++ `.dolp` server (`/t/sch001/api/fees/invoices`)!
    const cppInvs = await reqHttp(cppPort, 'GET', '/t/sch001/api/fees/invoices', null, adminH);
    assert.strictEqual(cppInvs.status, 200);
    const settledInCpp = cppInvs.json.rows.find((r) => Number(r.id) === invOwnId);
    assert(settledInCpp, 'C++ .dolp driver must see PayGate invoice');
    assert.strictEqual(Number(settledInCpp.paid_amount), 1000);
    assert.strictEqual(settledInCpp.status, 'paid');
    console.log('[OK] 7. Shared MariaDB ACID Ledger synced with C++ .dolp engine (paid_amount=1000, status=paid)');

    console.log('\n✅ DANPHE PAYGATE + C++ .DOLP INTEGRATION TESTS PASSED 100%!');
  } finally {
    if (invOwnId) {
      await db.sql(`DELETE FROM ledger_entries WHERE school_id = 1 AND ref_type = 'payment' AND ref_id IN (SELECT id FROM payments WHERE invoice_id = ?)`, [invOwnId]).catch(() => {});
      await db.sql(`DELETE FROM notifications WHERE school_id = 1 AND category = 'fee' AND entity_id = ?`, [invOwnId]).catch(() => {});
      await db.sql(`DELETE FROM payments WHERE invoice_id = ?`, [invOwnId]).catch(() => {});
      await db.sql(`DELETE FROM fee_invoices WHERE id = ?`, [invOwnId]).catch(() => {});
    }
    if (invOtherId) {
      await db.sql(`DELETE FROM fee_invoices WHERE id = ?`, [invOtherId]).catch(() => {});
    }
    cpp.stop();
    await paygate.close();
    await new Promise((r) => setTimeout(r, 150));
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
}

run().catch((err) => {
  console.error('❌ PAYGATE TEST FAILED:', err);
  process.exit(1);
});
