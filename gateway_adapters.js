'use strict';

/**
 * Danphe PayGate — Real Provider Adapters (eSewa ePay v2, Khalti v2, ConnectIPS, Cash)
 * ═══════════════════════════════════════════════════════════════════════════════════
 * Handles canonical provider request signing, callback/lookup verification, and
 * timing-safe HMAC validation. Zero product hardcoding.
 */

const crypto = require('crypto');

const PROVIDER_CATALOG = Object.freeze({
  esewa: {
    key: 'esewa',
    label: 'eSewa ePay v2',
    envSecret: 'DANPHE_ESEWA_SECRET',
    defaultSecret: 'danphe-esewa-dev-secret',
    checkoutBase: 'https://rc-epay.esewa.com.np/api/epay/main/v2/form',
    verifyBase: 'https://rc-epay.esewa.com.np/api/epay/transaction/status/'
  },
  khalti: {
    key: 'khalti',
    label: 'Khalti ePayment v2',
    envSecret: 'DANPHE_KHALTI_SECRET',
    defaultSecret: 'danphe-khalti-dev-secret',
    checkoutBase: 'https://a.khalti.com/api/v2/epayment/initiate/',
    lookupBase: 'https://a.khalti.com/api/v2/epayment/lookup/'
  },
  connectips: {
    key: 'connectips',
    label: 'ConnectIPS NCHL',
    envSecret: 'DANPHE_CIPS_SECRET',
    defaultSecret: 'danphe-cips-dev-secret',
    checkoutBase: 'https://uat.connectips.com:7443/connectipswebgw/loginpage',
    validateBase: 'https://uat.connectips.com:7443/connectipswebws/api/creditor/validatetxn'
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

function getGatewaySecret(provider, env = process.env) {
  const meta = PROVIDER_CATALOG[String(provider || '').toLowerCase()];
  if (!meta) return '';
  const fromEnv = String(env[meta.envSecret] || '').trim();
  if (fromEnv) return fromEnv;
  if (String(env.DANPHE_ENV || '').toLowerCase() === 'production') {
    throw new Error(`Missing required production gateway secret ${meta.envSecret}`);
  }
  return meta.defaultSecret;
}

function timingSafeStrEqual(aStr, bStr) {
  const a = Buffer.from(String(aStr || '').trim(), 'utf8');
  const b = Buffer.from(String(bStr || '').trim(), 'utf8');
  if (!a.length || a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function timingSafeHexEqual(expectedHex, providedHex) {
  return timingSafeStrEqual(
    String(expectedHex || '').trim().toLowerCase(),
    String(providedHex || '').trim().toLowerCase()
  );
}

function computeWebhookSignature(provider, rawBodyBuf, env = process.env) {
  const secret = getGatewaySecret(provider, env);
  const buf = Buffer.isBuffer(rawBodyBuf) ? rawBodyBuf : Buffer.from(String(rawBodyBuf || ''), 'utf8');
  return crypto.createHmac('sha256', secret).update(buf).digest('hex');
}

function verifyWebhookSignature(provider, rawBodyBuf, providedHex, env = process.env) {
  if (!PROVIDER_CATALOG[String(provider || '').toLowerCase()] || !providedHex) return false;
  return timingSafeHexEqual(computeWebhookSignature(provider, rawBodyBuf, env), providedHex);
}

function computeTxnSignature(schoolId, invoiceId, provider, amount, txnRef, authSecret, env = process.env) {
  const payload = `${Number(schoolId)}|${Number(invoiceId)}|${String(provider).toLowerCase()}|${Number(amount).toFixed(2)}|${String(txnRef)}`;
  const key = `${getGatewaySecret(provider, env)}:${String(authSecret || '')}`;
  return crypto.createHmac('sha256', key).update(payload).digest('hex');
}

function verifyTxnSignature(schoolId, invoiceId, provider, amount, txnRef, providedSig, authSecret, env = process.env) {
  if (!providedSig) return false;
  return timingSafeHexEqual(computeTxnSignature(schoolId, invoiceId, provider, amount, txnRef, authSecret, env), providedSig);
}

function buildSignedFieldMessage(obj, signedFieldNamesCsv) {
  const keys = String(signedFieldNamesCsv || '').split(',').map((s) => s.trim()).filter(Boolean);
  return keys.map((k) => `${k}=${obj[k] ?? ''}`).join(',');
}

function computeEsewaV2Signature(fields, secret, signedFieldNames = 'total_amount,transaction_uuid,product_code') {
  const msg = buildSignedFieldMessage(fields, signedFieldNames);
  return crypto.createHmac('sha256', String(secret)).update(msg).digest('base64');
}

function verifyEsewaCallbackPayload(decodedOrB64, secret) {
  let obj = decodedOrB64;
  if (typeof decodedOrB64 === 'string') {
    const raw = Buffer.from(decodedOrB64.trim(), 'base64').toString('utf8');
    obj = JSON.parse(raw);
  }
  if (!obj || typeof obj !== 'object') return { ok: false, error: 'Malformed eSewa callback payload' };
  const fieldNames = String(obj.signed_field_names || '');
  if (!fieldNames || !obj.signature) return { ok: false, error: 'Missing eSewa signed_field_names or signature' };
  const expected = computeEsewaV2Signature(obj, secret, fieldNames);
  if (!timingSafeStrEqual(expected, obj.signature)) {
    return { ok: false, error: 'Invalid eSewa v2 HMAC signature' };
  }
  const status = String(obj.status || '').toUpperCase();
  if (status && status !== 'COMPLETE') {
    return { ok: false, error: `eSewa transaction status '${status}' is not COMPLETE` };
  }
  return {
    ok: true,
    txnRef: String(obj.transaction_uuid || ''),
    gatewayRef: String(obj.transaction_code || obj.transaction_uuid || ''),
    amount: Number(String(obj.total_amount || 0).replace(/,/g, '')),
    productCode: String(obj.product_code || '')
  };
}

function signConnectIpsToken(fields, env = process.env) {
  const msg = [
    `MERCHANTID=${fields.MERCHANTID}`,
    `APPID=${fields.APPID}`,
    `APPNAME=${fields.APPNAME}`,
    `TXNID=${fields.TXNID}`,
    `TXNDATE=${fields.TXNDATE}`,
    `TXNCRNCY=${fields.TXNCRNCY}`,
    `TXNAMT=${fields.TXNAMT}`,
    `REFERENCEID=${fields.REFERENCEID}`,
    `REMARKS=${fields.REMARKS}`,
    `PARTICULARS=${fields.PARTICULARS}`,
    'TOKEN=TOKEN'
  ].join(',');
  const pem = String(env.DANPHE_CIPS_PRIVATE_KEY || '').trim();
  if (pem) {
    return crypto.createSign('RSA-SHA256').update(msg).sign(pem, 'base64');
  }
  const secret = getGatewaySecret('connectips', env);
  return crypto.createHmac('sha256', secret).update(msg).digest('base64');
}

async function prepareProviderCheckout(provider, params, opts = {}) {
  const env = opts.env || process.env;
  const fetchImpl = opts.fetchImpl || (typeof fetch === 'function' ? fetch : null);
  const meta = PROVIDER_CATALOG[provider];
  const secret = getGatewaySecret(provider, env);
  const amountStr = Number(params.amount).toFixed(2);
  const txnRef = params.txnRef;

  if (provider === 'esewa') {
    const productCode = String(params.productCode || env.DANPHE_ESEWA_PRODUCT_CODE || `DANPHE-${params.schoolId}`);
    const signedFieldNames = 'total_amount,transaction_uuid,product_code';
    const baseFields = {
      amount: amountStr,
      tax_amount: '0',
      total_amount: amountStr,
      transaction_uuid: txnRef,
      product_code: productCode,
      product_service_charge: '0',
      product_delivery_charge: '0',
      success_url: String(params.successUrl || ''),
      failure_url: String(params.failureUrl || ''),
      signed_field_names: signedFieldNames
    };
    const esewaSignature = computeEsewaV2Signature(baseFields, secret, signedFieldNames);
    return {
      mode: env.DANPHE_ESEWA_SECRET ? 'live-form' : 'sandbox-form',
      checkoutUrl: `${meta.checkoutBase}?txn=${encodeURIComponent(txnRef)}&amt=${amountStr}`,
      postUrl: meta.checkoutBase,
      fields: { ...baseFields, esewa_signature: esewaSignature, signature: params.danpheSignature }
    };
  }

  if (provider === 'khalti') {
    const amountPaisa = Math.round(Number(params.amount) * 100);
    const liveEnabled = Boolean(fetchImpl && (env.DANPHE_KHALTI_LIVE === '1' || opts.live === true) && env[meta.envSecret]);
    if (liveEnabled) {
      const endpoint = String(env.DANPHE_KHALTI_INITIATE_URL || meta.checkoutBase);
      const resp = await fetchImpl(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Key ${secret}` },
        body: JSON.stringify({
          return_url: String(params.successUrl || env.DANPHE_KHALTI_RETURN_URL || 'https://localhost/pay/khalti/return'),
          website_url: String(params.websiteUrl || env.DANPHE_KHALTI_WEBSITE_URL || 'https://localhost'),
          amount: amountPaisa,
          purchase_order_id: txnRef,
          purchase_order_name: String(params.orderName || params.invoiceNo || txnRef)
        })
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok || !data.payment_url) {
        throw new Error(`Khalti initiate failed (${resp.status}): ${data.detail || 'missing payment_url'}`);
      }
      return {
        mode: 'live-api',
        checkoutUrl: String(data.payment_url),
        pidx: String(data.pidx || ''),
        fields: { pidx: String(data.pidx || ''), total_amount: amountStr, transaction_uuid: txnRef, signature: params.danpheSignature }
      };
    }
    return {
      mode: 'sandbox-api',
      checkoutUrl: `${meta.checkoutBase}?txn=${encodeURIComponent(txnRef)}&amt=${amountStr}&paisa=${amountPaisa}`,
      fields: { transaction_uuid: txnRef, total_amount: amountStr, amount_paisa: amountPaisa, signature: params.danpheSignature }
    };
  }

  if (provider === 'connectips') {
    const now = new Date();
    const dd = String(now.getUTCDate()).padStart(2, '0');
    const mm = String(now.getUTCMonth() + 1).padStart(2, '0');
    const yyyy = String(now.getUTCFullYear());
    const cipsFields = {
      MERCHANTID: String(env.DANPHE_CIPS_MERCHANT_ID || params.schoolId),
      APPID: String(env.DANPHE_CIPS_APP_ID || 'DANPHE-APP'),
      APPNAME: String(env.DANPHE_CIPS_APP_NAME || 'DanphePayGate'),
      TXNID: txnRef.slice(0, 20),
      TXNDATE: `${dd}-${mm}-${yyyy}`,
      TXNCRNCY: 'NPR',
      TXNAMT: String(Math.round(Number(params.amount) * 100)),
      REFERENCEID: String(params.invoiceNo || params.invoiceId).slice(0, 20),
      REMARKS: `INV-${params.invoiceId}`,
      PARTICULARS: `SCH-${params.schoolId}`
    };
    cipsFields.TOKEN = signConnectIpsToken(cipsFields, env);
    return {
      mode: env.DANPHE_CIPS_PRIVATE_KEY ? 'live-rsa-form' : 'sandbox-hmac-form',
      checkoutUrl: `${meta.checkoutBase}?txn=${encodeURIComponent(txnRef)}&amt=${amountStr}`,
      postUrl: meta.checkoutBase,
      fields: { ...cipsFields, transaction_uuid: txnRef, total_amount: amountStr, signature: params.danpheSignature }
    };
  }

  return {
    mode: 'local',
    checkoutUrl: `${meta.checkoutBase}?txn=${encodeURIComponent(txnRef)}&amt=${amountStr}`,
    fields: { transaction_uuid: txnRef, total_amount: amountStr, signature: params.danpheSignature }
  };
}

async function verifyKhaltiLookup(pidx, expectedAmountNpr, opts = {}) {
  const env = opts.env || process.env;
  const fetchImpl = opts.fetchImpl || (typeof fetch === 'function' ? fetch : null);
  if (!fetchImpl) return { ok: false, error: 'fetch unavailable for Khalti lookup' };
  const secret = getGatewaySecret('khalti', env);
  const endpoint = String(env.DANPHE_KHALTI_LOOKUP_URL || PROVIDER_CATALOG.khalti.lookupBase);
  const resp = await fetchImpl(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Key ${secret}` },
    body: JSON.stringify({ pidx: String(pidx) })
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) return { ok: false, error: `Khalti lookup HTTP ${resp.status}` };
  if (String(data.status || '') !== 'Completed') {
    return { ok: false, error: `Khalti status is '${data.status || 'unknown'}'` };
  }
  const expectedPaisa = Math.round(Number(expectedAmountNpr) * 100);
  if (Number(data.total_amount) !== expectedPaisa) {
    return { ok: false, error: `Khalti amount mismatch (${data.total_amount} != ${expectedPaisa})` };
  }
  return { ok: true, gatewayRef: String(data.transaction_id || pidx), amount: Number(expectedAmountNpr) };
}

module.exports = {
  PROVIDER_CATALOG,
  SUPPORTED_PROVIDERS,
  getGatewaySecret,
  timingSafeHexEqual,
  timingSafeStrEqual,
  computeWebhookSignature,
  verifyWebhookSignature,
  computeTxnSignature,
  verifyTxnSignature,
  computeEsewaV2Signature,
  verifyEsewaCallbackPayload,
  signConnectIpsToken,
  prepareProviderCheckout,
  verifyKhaltiLookup
};
