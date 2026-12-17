'use strict';
const assert = require('assert');
const pg = require('../paygate_core');

async function run() {
  // 1. eSewa v2 Base64 HMAC signing & callback verification
  const esFields = { total_amount: '6500.00', transaction_uuid: 'TX-9001', product_code: 'EPAYTEST', status: 'COMPLETE', transaction_code: 'ESW-99' };
  const esSig = pg.computeEsewaV2Signature(esFields, '8gBm/:&EnhH.1/q', 'total_amount,transaction_uuid,product_code');
  const b64 = Buffer.from(JSON.stringify({ ...esFields, signed_field_names: 'total_amount,transaction_uuid,product_code', signature: esSig })).toString('base64');
  const esOut = pg.verifyEsewaCallbackPayload(b64, '8gBm/:&EnhH.1/q');
  assert.strictEqual(esOut.ok, true);
  assert.strictEqual(esOut.amount, 6500);
  const badStatus = Buffer.from(JSON.stringify({ ...esFields, status: 'PENDING', signed_field_names: 'total_amount,transaction_uuid,product_code', signature: esSig })).toString('base64');
  assert.strictEqual(pg.verifyEsewaCallbackPayload(badStatus, '8gBm/:&EnhH.1/q').ok, false);

  // 2. ConnectIPS token signing
  const cipsTok = pg.signConnectIpsToken({
    MERCHANTID: '100', APPID: 'APP1', APPNAME: 'Test', TXNID: 'TX1',
    TXNDATE: '17-12-2026', TXNCRNCY: 'NPR', TXNAMT: '10000', REFERENCEID: 'REF1', REMARKS: 'R', PARTICULARS: 'P'
  });
  assert(cipsTok && cipsTok.length > 10);

  // 3. Khalti live initiation + lookup verification
  const prep = await pg.prepareProviderCheckout('khalti', { schoolId: 1, invoiceId: 5, amount: 250, txnRef: 'KH-1', danpheSignature: 's' }, {
    env: { DANPHE_KHALTI_SECRET: 'test_secret_123', DANPHE_KHALTI_LIVE: '1' },
    live: true,
    fetchImpl: async () => ({ ok: true, json: async () => ({ pidx: 'PIDX-99', payment_url: 'https://pay.khalti.com/?pidx=PIDX-99' }) })
  });
  assert.strictEqual(prep.mode, 'live-api');
  assert.strictEqual(prep.pidx, 'PIDX-99');

  const lk = await pg.verifyKhaltiLookup('PIDX-99', 250, {
    env: { DANPHE_KHALTI_SECRET: 'test_secret_123' },
    fetchImpl: async () => ({ ok: true, json: async () => ({ status: 'Completed', total_amount: 25000, transaction_id: 'KTX-77' }) })
  });
  assert.strictEqual(lk.ok, true);
  assert.strictEqual(lk.gatewayRef, 'KTX-77');

  // 4. Production secret strict guard
  assert.throws(() => pg.getGatewaySecret('esewa', { DANPHE_ENV: 'production' }), /Missing required production gateway secret/);
  console.log('✅ All PayGate real provider adapter checks passed (eSewa v2, Khalti lookup, ConnectIPS, prod-secret guard)!');
}

run().catch((e) => { console.error(e); process.exit(1); });
