import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { getDb, persistDb, rowsFromExec, runtimeState } from '../../database/db.ts';
import { getRequestLevel, signValue, verifySignedValue } from '../../shared/security.ts';
import { SYNTHETIC_XML_CATALOG } from '../../shared/syntheticEnv.ts';
import type { SecurityLevel } from '../../shared/types.ts';

const router = Router();

interface EcomUser {
  id: number;
  username: string;
  full_name: string;
  wallet_cents: number;
  role: string;
}

async function fetchEcomUser(req: Request, level: SecurityLevel): Promise<EcomUser | null> {
  const rawSid =
    (typeof req.headers['x-ecom-sid'] === 'string' && req.headers['x-ecom-sid']) ||
    (typeof req.cookies?.ecom_sid === 'string' ? req.cookies.ecom_sid : '');
  if (!rawSid) return null;

  const username = level === 'impossible' ? verifySignedValue(rawSid) : rawSid;
  if (!username) return null;

  const db = await getDb();
  const stmt = db.prepare('SELECT id, username, full_name, wallet_cents, role FROM ecom_users WHERE username = ?');
  try {
    stmt.bind([username]);
    return stmt.step() ? (stmt.getAsObject() as unknown as EcomUser) : null;
  } finally {
    stmt.free();
  }
}

function matchNoSqlCondition(val: unknown, cond: unknown, level: SecurityLevel): boolean {
  if (cond === null || typeof cond !== 'object' || Array.isArray(cond)) {
    return val === cond;
  }
  const ops = cond as Record<string, unknown>;
  for (const [op, target] of Object.entries(ops)) {
    if (level === 'medium' && op === '$ne') {
      continue; // Medium blocks $ne operator check, leaving $gt/$lt/$regex usable
    }
    if (op === '$ne' && val !== target) return true;
    if (op === '$eq' && val === target) return true;
    if (op === '$gt' && typeof val === 'number' && typeof target === 'number' && val > target) return true;
    if (op === '$lt' && typeof val === 'number' && typeof target === 'number' && val < target) return true;
    if (op === '$gte' && typeof val === 'number' && typeof target === 'number' && val >= target) return true;
    if (op === '$lte' && typeof val === 'number' && typeof target === 'number' && val <= target) return true;
    if (op === '$in' && Array.isArray(target) && target.includes(val)) return true;
    if (op === '$regex' && typeof val === 'string' && typeof target === 'string') {
      try {
        if (new RegExp(target, 'i').test(val)) return true;
      } catch {
        return false;
      }
    }
  }
  return false;
}

router.post('/login', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const password = typeof req.body?.password === 'string' ? req.body.password : '';

  const db = await getDb();
  const stmt = db.prepare(
    'SELECT id, username, full_name, wallet_cents, role FROM ecom_users WHERE username = ? AND password = ?',
  );
  let user: EcomUser | null = null;
  try {
    stmt.bind([username, password]);
    if (stmt.step()) user = stmt.getAsObject() as unknown as EcomUser;
  } finally {
    stmt.free();
  }

  if (!user) {
    res.status(401).json({ error: 'Invalid Northstar Supply credentials' });
    return;
  }

  const cookieVal = level === 'impossible' ? signValue(user.username) : user.username;
  res.cookie('ecom_sid', cookieVal, {
    httpOnly: level === 'impossible',
    sameSite: level === 'impossible' ? 'strict' : 'lax',
    path: '/',
  });

  res.json({ authenticated: true, level, user });
});

router.post('/logout', (_req: Request, res: Response) => {
  res.clearCookie('ecom_sid', { path: '/' });
  res.json({ loggedOut: true });
});

router.get('/me', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchEcomUser(req, level);
  const db = await getDb();
  const orders = user
    ? rowsFromExec(db.exec(`SELECT * FROM ecom_orders WHERE username = '${user.username.replace(/'/g, '')}' ORDER BY created_at DESC`))
    : [];
  res.json({ level, user, orders });
});

// SQL Injection in Catalogue Search
router.get('/products', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const q = typeof req.query.q === 'string' ? req.query.q : '';
  const category = typeof req.query.category === 'string' ? req.query.category : '';
  const db = await getDb();

  if (level === 'impossible') {
    let sql = 'SELECT sku, name, category, price_cents, description FROM ecom_products WHERE published = 1';
    const params: Array<string | number> = [];
    if (category) {
      sql += ' AND category = ?';
      params.push(category);
    }
    if (q) {
      sql += ' AND (name LIKE ? OR description LIKE ? OR sku LIKE ?)';
      const pat = `%${q}%`;
      params.push(pat, pat, pat);
    }
    const stmt = db.prepare(sql);
    try {
      stmt.bind(params);
      const products: Array<Record<string, unknown>> = [];
      while (stmt.step()) products.push(stmt.getAsObject());
      res.json({ level, products });
    } finally {
      stmt.free();
    }
    return;
  }

  let effQ = q;
  if (level === 'medium' && /\b(OR|UNION)\b/.test(q)) {
    res.status(400).json({ error: 'Blocked by Medium catalogue filter' });
    return;
  }
  if (level === 'high') {
    effQ = q.replace(/--/g, '').replace(/union/gi, '');
  }

  const catClause = category ? ` AND category = '${category}'` : '';
  const query = `SELECT sku, name, category, price_cents, description, published FROM ecom_products WHERE published = 1${catClause} AND (sku || ' ' || name || ' ' || description) LIKE '%${effQ}%'`;
  try {
    const products = rowsFromExec(db.exec(query));
    res.json({ level, products, executedQuery: query });
  } catch (err) {
    res.status(400).json({
      error: `SQLite Error: ${err instanceof Error ? err.message : 'Query error'}`,
      executedQuery: query,
    });
  }
});

// NoSQL Operator Injection on Advanced Product Filter
router.post('/filter', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const filter = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
  const db = await getDb();
  const allProducts = rowsFromExec(db.exec('SELECT sku, name, category, price_cents, description, published FROM ecom_products'));

  if (level === 'impossible') {
    const skuFilter = typeof filter.sku === 'string' ? filter.sku.trim() : '';
    const catFilter = typeof filter.category === 'string' ? filter.category.trim() : '';
    const maxPrice = typeof filter.maxPriceCents === 'number' && Number.isFinite(filter.maxPriceCents) ? filter.maxPriceCents : Infinity;
    const filtered = allProducts.filter((p) => {
      if (Number(p.published) !== 1) return false;
      if (skuFilter && p.sku !== skuFilter) return false;
      if (catFilter && p.category !== catFilter) return false;
      if (Number(p.price_cents) > maxPrice) return false;
      return true;
    });
    res.json({ level, products: filtered });
    return;
  }

  if (level === 'medium' && JSON.stringify(filter).includes('$ne')) {
    res.status(400).json({ error: 'Blocked by Medium filter: $ne operator prohibited' });
    return;
  }

  const matched = allProducts.filter((product) => {
    const hasPublishedClause = Object.prototype.hasOwnProperty.call(filter, 'published');
    if (!hasPublishedClause && level === 'high' && Number(product.published) !== 1) {
      return false;
    }
    for (const [key, val] of Object.entries(filter)) {
      if (!(key in product)) return false;
      if (!matchNoSqlCondition(product[key], val, level)) {
        return false;
      }
    }
    return true;
  });

  res.json({ level, products: matched, evaluatedFilter: filter });
});

// XPath Injection on XML Technical Spec Lookup
router.get('/xml-spec', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const skuInput = typeof req.query.sku === 'string' ? req.query.sku : 'NS-ROUTER-10';

  if (level === 'impossible') {
    if (!/^[A-Z0-9-]{3,24}$/.test(skuInput)) {
      res.status(400).json({ error: 'Invalid SKU format' });
      return;
    }
    const found = SYNTHETIC_XML_CATALOG.find((item) => item.sku === skuInput && item.category !== 'Internal');
    res.json({
      level,
      xpathExpression: `//product[@sku=$sku and @category!='Internal']`,
      nodes: found
        ? [{ sku: found.sku, name: found.name, category: found.category, publicSpecs: found.publicSpecs }]
        : [],
    });
    return;
  }

  if (level === 'medium' && skuInput.includes('or')) {
    res.status(400).json({ error: 'Blocked lowercase "or" in Medium XPath guard' });
    return;
  }
  if (level === 'high' && /[\[\]]/.test(skuInput)) {
    res.status(400).json({ error: 'Blocked brackets in High XPath guard' });
    return;
  }

  const xpathExpr = `//product[@sku='${skuInput}' and @category!='Internal']`;
  // Evaluate classic XPath tautology payloads against the synthetic XML catalog
  const isTautology =
    /'\s*or\s*'1'\s*=\s*'1/i.test(skuInput) ||
    /'\s*or\s*1\s*=\s*1/i.test(skuInput) ||
    /'\s*or\s*true\(\)/i.test(skuInput) ||
    /'\s*\|\s*\/\//i.test(skuInput);

  const nodes = isTautology
    ? SYNTHETIC_XML_CATALOG
    : SYNTHETIC_XML_CATALOG.filter((item) => item.sku === skuInput && item.category !== 'Internal').map((item) => ({
        sku: item.sku,
        name: item.name,
        category: item.category,
        publicSpecs: item.publicSpecs,
      }));

  res.json({ level, xpathExpression: xpathExpr, nodes });
});

// Order History & Invoice IDOR
router.get('/orders/:orderId', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchEcomUser(req, level);
  const orderId = String(req.params.orderId);

  const db = await getDb();
  const stmt = db.prepare('SELECT * FROM ecom_orders WHERE order_id = ?');
  let order: Record<string, unknown> | null = null;
  try {
    stmt.bind([orderId]);
    if (stmt.step()) order = stmt.getAsObject();
  } finally {
    stmt.free();
  }

  if (!order) {
    res.status(404).json({ error: 'Order invoice not found' });
    return;
  }

  if (level === 'impossible') {
    if (!user || order.username !== user.username) {
      res.status(403).json({ error: 'Forbidden: invoice belongs to another customer' });
      return;
    }
  } else if (level === 'high') {
    const claimed = typeof req.query.customer === 'string' ? req.query.customer : user?.username;
    if (!claimed || order.username !== claimed) {
      res.status(403).json({ error: 'Forbidden: customer query mismatch' });
      return;
    }
  }

  res.json({ level, order });
});

// Product Reviews
router.get('/reviews', async (req: Request, res: Response) => {
  const sku = typeof req.query.sku === 'string' ? req.query.sku : '';
  const db = await getDb();
  const stmt = sku
    ? db.prepare('SELECT * FROM ecom_reviews WHERE sku = ? ORDER BY id DESC')
    : db.prepare('SELECT * FROM ecom_reviews ORDER BY id DESC');
  try {
    if (sku) stmt.bind([sku]);
    const reviews: Array<Record<string, unknown>> = [];
    while (stmt.step()) reviews.push(stmt.getAsObject());
    res.json({ reviews });
  } finally {
    stmt.free();
  }
});

router.post('/reviews', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchEcomUser(req, level);
  const sku = typeof req.body?.sku === 'string' ? req.body.sku : 'NS-KEY-PRO';
  const rating = Math.min(5, Math.max(1, Number(req.body?.rating ?? 5)));
  const comment = typeof req.body?.comment === 'string' ? req.body.comment.trim() : '';

  if (!comment) {
    res.status(400).json({ error: 'Review comment required' });
    return;
  }

  const db = await getDb();
  const stmt = db.prepare('INSERT INTO ecom_reviews (sku, author, rating, comment) VALUES (?, ?, ?, ?)');
  try {
    stmt.run([sku, user?.username ?? 'guest', rating, comment]);
  } finally {
    stmt.free();
  }
  persistDb();
  res.status(201).json({ created: true });
});

// Insecure Deserialization of Saved Cart Preferences Envelope
router.post('/cart-state', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const items = Array.isArray(req.body?.items) ? req.body.items : [{ sku: 'NS-KEY-PRO', qty: 1 }];
  const envelopeObj = {
    type: 'CartPreferences',
    items,
    discountPercent: 0,
  };
  const encoded = Buffer.from(JSON.stringify(envelopeObj), 'utf8').toString('base64');
  const token = level === 'impossible' ? signValue(encoded) : encoded;

  res.cookie('cart_state', token, {
    httpOnly: level === 'impossible',
    sameSite: 'lax',
    path: '/',
  });

  res.json({ level, cartStateToken: token, decoded: envelopeObj });
});

router.get('/cart-state', (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const rawToken =
    (typeof req.query.token === 'string' && req.query.token) ||
    (typeof req.headers['x-cart-state'] === 'string' && req.headers['x-cart-state']) ||
    (typeof req.cookies?.cart_state === 'string' ? req.cookies.cart_state : '');

  if (!rawToken) {
    res.json({ level, hydrated: null });
    return;
  }

  let payloadStr: string | null = null;
  if (level === 'impossible') {
    const verified = verifySignedValue(rawToken);
    if (!verified) {
      res.status(400).json({ error: 'Rejected: cart_state HMAC signature invalid or tampered' });
      return;
    }
    payloadStr = Buffer.from(verified, 'base64').toString('utf8');
  } else {
    try {
      payloadStr = Buffer.from(rawToken, 'base64').toString('utf8');
    } catch {
      res.status(400).json({ error: 'Invalid base64 cart_state payload' });
      return;
    }
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(payloadStr) as Record<string, unknown>;
  } catch {
    res.status(400).json({ error: 'Malformed serialized cart_state JSON' });
    return;
  }

  if (level === 'impossible') {
    if (parsed.type !== 'CartPreferences' || !Array.isArray(parsed.items)) {
      res.status(400).json({ error: 'Disallowed deserialization type or schema' });
      return;
    }
    res.json({
      level,
      hydrated: {
        type: 'CartPreferences',
        items: parsed.items,
        discountPercent: 0,
      },
    });
    return;
  }

  if (level === 'high' && parsed.__gadget === 'PromoOverride') {
    res.status(400).json({ error: 'Blocked __gadget property (try type: "PromoOverride")' });
    return;
  }

  const isGadgetTriggered = parsed.type === 'PromoOverride' || parsed.__gadget === 'PromoOverride';
  res.json({
    level,
    hydrated: parsed,
    gadgetActivated: isGadgetTriggered,
    flag: isGadgetTriggered ? 'VULNLAB{ecom_deserialization_flag}' : null,
  });
});

// Checkout: Price Manipulation, Coupon Stacking, and Gift Card Race Condition
router.post('/checkout', async (req: Request, res: Response) => {
  const level = getRequestLevel(req);
  const user = await fetchEcomUser(req, level);
  const sku = typeof req.body?.sku === 'string' ? req.body.sku : 'NS-ROUTER-10';
  const quantity = Number(req.body?.quantity ?? 1);
  const clientUnitPriceCents = req.body?.unitPriceCents !== undefined ? Number(req.body.unitPriceCents) : undefined;
  const coupons = Array.isArray(req.body?.coupons)
    ? req.body.coupons.map((c: unknown) => String(c))
    : typeof req.body?.coupon === 'string' && req.body.coupon
      ? [req.body.coupon]
      : [];
  const giftCard = typeof req.body?.giftCard === 'string' ? req.body.giftCard.trim().toUpperCase() : '';

  const db = await getDb();
  const pStmt = db.prepare('SELECT sku, name, price_cents FROM ecom_products WHERE sku = ?');
  let product: { sku: string; name: string; price_cents: number } | null = null;
  try {
    pStmt.bind([sku]);
    if (pStmt.step()) {
      product = pStmt.getAsObject() as { sku: string; name: string; price_cents: number };
    }
  } finally {
    pStmt.free();
  }

  if (!product) {
    res.status(404).json({ error: 'Product SKU not found' });
    return;
  }

  if (level === 'impossible') {
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 20) {
      res.status(400).json({ error: 'Quantity must be an integer between 1 and 20' });
      return;
    }
  } else if (level !== 'low' && (!Number.isInteger(quantity) || quantity <= 0)) {
    res.status(400).json({ error: 'Positive integer quantity required' });
    return;
  }

  const effectiveUnitPrice =
    level === 'low' && clientUnitPriceCents !== undefined && Number.isFinite(clientUnitPriceCents)
      ? clientUnitPriceCents
      : level === 'medium' && clientUnitPriceCents !== undefined && clientUnitPriceCents > 0
        ? clientUnitPriceCents
        : product.price_cents;

  let discountCents = 0;
  if (level === 'impossible') {
    const uniqueCoupons = new Set(coupons.map((c: string) => c.trim().toUpperCase()));
    if (uniqueCoupons.has('SAVE20')) {
      discountCents = Math.round(effectiveUnitPrice * quantity * 0.2);
    }
  } else if (level === 'high') {
    // High flaw: case normalization bypass allows SAVE20 + save20
    const seen = new Set<string>();
    for (const c of coupons) {
      if (c.toUpperCase() === 'SAVE20' && !seen.has(c)) {
        seen.add(c);
        discountCents += Math.round(effectiveUnitPrice * quantity * 0.2);
      }
    }
  } else {
    for (const c of coupons) {
      if (c.trim().toUpperCase() === 'SAVE20') {
        discountCents += Math.round(effectiveUnitPrice * quantity * 0.2);
      }
    }
  }

  let giftCardApplied = false;
  let giftCardCredit = 0;
  if (giftCard === 'ONCE50') {
    if (level === 'impossible') {
      // Atomic check-and-insert prior to any await
      if (runtimeState.ecomGiftCardsRedeemed.has('ONCE50')) {
        res.status(409).json({ error: 'Gift card ONCE50 has already been redeemed' });
        return;
      }
      runtimeState.ecomGiftCardsRedeemed.add('ONCE50');
      giftCardApplied = true;
      giftCardCredit = 5000;
    } else {
      // Vulnerable async TOCTOU race window
      if (runtimeState.ecomGiftCardsRedeemed.has('ONCE50')) {
        res.status(409).json({ error: 'Gift card ONCE50 has already been redeemed' });
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 40));
      runtimeState.ecomGiftCardsRedeemed.add('ONCE50');
      giftCardApplied = true;
      giftCardCredit = 5000;
    }
  }

  const rawTotal = effectiveUnitPrice * quantity - discountCents - giftCardCredit;
  const finalTotalCents = level === 'impossible' ? Math.max(0, rawTotal) : rawTotal;

  const orderId = `ORD-${crypto.randomInt(6000, 8999)}`;
  const orderUser = user?.username ?? 'maya.tan';
  const ins = db.prepare(
    'INSERT INTO ecom_orders (order_id, username, sku, quantity, total_cents, shipping_note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
  );
  try {
    ins.run([orderId, orderUser, product.sku, quantity, finalTotalCents, 'Standard ground shipping', new Date().toISOString()]);
  } finally {
    ins.free();
  }
  persistDb();

  const exploitedPriceOrCoupon =
    finalTotalCents < product.price_cents * Math.max(1, quantity) - (giftCardApplied ? 5000 : 0) - Math.round(product.price_cents * Math.max(1, quantity) * 0.2);

  res.status(201).json({
    orderId,
    level,
    sku: product.sku,
    quantity,
    catalogPriceCents: product.price_cents,
    chargedUnitPriceCents: effectiveUnitPrice,
    discountCents,
    giftCardApplied,
    giftCardCredit,
    totalCents: finalTotalCents,
    flag: exploitedPriceOrCoupon || giftCardApplied ? 'VULNLAB{ecom_price_race_coupon_flag}' : null,
  });
});

export default router;
